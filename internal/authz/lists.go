package authz

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/google/uuid"
)

// Lists find candidates from relationships and then run the ordinary check on each, so they cannot
// disagree with it (AZ-11). What depends on attributes only the application has is reported as
// conditional: check it again with the attributes.

const (
	maxCandidates = 5000
	checkChunk    = 200
)

// ObjectList answers "which objects of this type may the principal do this to?" It doubles as a
// filter for the application's own queries: one of IDs; or all, or in one of Under, but then neither one of Except nor in one.
type ObjectList struct {
	All         bool     `json:"all"`             // every object of the type, also those Wardreeve has never heard of
	AllIf       bool     `json:"all_conditional"` // the same, subject to a check with attributes
	IDs         []string `json:"ids"`
	Conditional []string `json:"conditional_ids"`
	Under       []Ref    `json:"under"` // everything inside these containers
	UnderIf     []Ref    `json:"under_conditional"`
	Except      []Ref    `json:"except"`   // objects or containers that are refused although All or Under would include them, and containers that a policy refuses
	Complete    bool     `json:"complete"` // false: too many candidates; treat the list as a sample
	Revision    string   `json:"revision"`
}

// ListObjects builds an ObjectList. r.Resource.Type names the type; its ID is ignored.
func (e *Engine) ListObjects(ctx context.Context, tx *db.Tx, r Request) (ObjectList, error) {
	out := ObjectList{IDs: []string{}, Conditional: []string{}, Under: []Ref{}, UnderIf: []Ref{}, Except: []Ref{}, Complete: true}
	typ := r.Resource.Type
	app, name, owned := strings.Cut(typ, ".")
	if !owned {
		return out, invalid("lists work on application types, written app.type")
	}
	sets, _, err := e.active(ctx, tx, []Request{r}, Options{})
	if err != nil {
		return out, err
	}
	set := sets[app]
	if set == nil {
		return out, invalid("application %s has no active policy version", app)
	}
	if _, ok := set.Model.Types[name].Actions[r.Action]; !ok {
		return out, invalid("the model has no %s with action %q", typ, r.Action)
	}
	// Types that can contain the wanted one, directly or not.
	types := []string{typ}
	seen := map[string]bool{name: true}
	var climb func(string)
	climb = func(t string) {
		for _, p := range set.Model.Types[t].Relations["parent"].Subjects {
			if !seen[p] {
				seen[p] = true
				if p == "group" {
					types = append(types, p)
				} else {
					types = append(types, app+"."+p)
					climb(p)
				}
			}
		}
	}
	climb(name)
	usT, usR, impT, impR, impI := set.closure()
	// Who counts: for a delegation, everybody in the chains that lead to an answer.
	who := []string{r.Principal}
	// An object that a policy mentions may be refused or permitted although nothing else says so.
	named := slices.Clone(set.named)
	if r.Capability != "" || r.OnBehalfOf != "" {
		chains, all, err := e.chains(ctx, tx, r, true)
		if err != nil {
			return out, err
		}
		for _, ds := range chains {
			for _, d := range ds {
				who = append(who, d.Delegator.String()) // the others are the next one's delegator, or the principal
			}
			if ds[0].ObjectID != "*" {
				named = append(named, Ref{ds[0].ObjectType, ds[0].ObjectID})
			}
		}
		who, out.Complete = uniq(who), all
	}
	// So may one that other people approved for somebody.
	approved, err := db.All[Ref](ctx, tx, `SELECT DISTINCT object_type AS type, object_id AS id FROM access_requests
		WHERE tenant_id = $1 AND requester_id = ANY($2) AND kind = 'operation' AND state = 'approved' AND expires_at > now() AND action = $3 AND object_type = $4 LIMIT $5`,
		tx.Tenant, db.UUIDs(who), r.Action, typ, maxCandidates+1)
	if err != nil {
		return out, err
	}
	named = append(named, approved...)
	var namedT, namedI []string
	for _, x := range named {
		if slices.Contains(types, x.Type) {
			namedT, namedI = append(namedT, x.Type), append(namedI, x.ID)
		}
	}
	refs, err := db.All[Ref](ctx, tx, `WITH RECURSIVE
		us(t, r) AS (SELECT * FROM unnest($3::text[], $4::text[])),
		imp(t, r, i) AS (SELECT * FROM unnest($5::text[], $6::text[], $7::text[])),
		mem(t, i, r) AS (
		  (SELECT 'user', unnest($2::text[]), '' UNION ALL SELECT 'user', '*', '')
		  UNION
		  SELECT n.* FROM mem CROSS JOIN LATERAL (
		    SELECT x.object_type, x.object_id, x.relation FROM us JOIN tuples x
		      ON x.tenant_id = $1 AND x.subject_type = mem.t AND x.subject_id = mem.i AND x.subject_rel = mem.r
		     AND x.object_type = us.t AND x.relation = us.r AND (x.expires_at IS NULL OR x.expires_at > now())
		    UNION ALL
		    SELECT mem.t, mem.i, imp.i FROM imp WHERE imp.t = mem.t AND imp.r = mem.r) n),
		m AS MATERIALIZED (SELECT * FROM mem LIMIT $9),
		obj(t, i) AS (
		  (SELECT * FROM unnest($11::text[], $12::text[]) UNION ALL
		  SELECT x.object_type, x.object_id FROM m JOIN tuples x ON x.tenant_id = $1 AND x.subject_type = m.t AND x.subject_id = m.i AND x.subject_rel = m.r
		     AND x.object_type = ANY($8::text[]) AND (x.expires_at IS NULL OR x.expires_at > now()))
		  UNION
		  SELECT x.object_type, x.object_id FROM obj JOIN tuples x ON x.tenant_id = $1 AND x.subject_type = obj.t AND x.subject_id = obj.i AND x.subject_rel = ''
		     AND x.relation = 'parent' AND x.object_type = ANY($8::text[]) AND (x.expires_at IS NULL OR x.expires_at > now()))
		SELECT t AS type, i AS id FROM obj LIMIT $10`, tx.Tenant, who, usT, usR, impT, impR, impI, types, maxMemberships*len(who), maxCandidates+1, namedT, namedI)
	if err != nil {
		return out, err
	}
	if len(refs) > maxCandidates {
		refs, out.Complete = refs[:maxCandidates], false
	}
	slices.SortFunc(refs, func(a, b Ref) int { return strings.Compare(a.String(), b.String()) })
	// First an object nothing is known about, alone and then inside each container.
	r.Resource = Resource{Ref: Ref{typ, unknown}}
	reqs := []Request{r}
	for _, o := range refs {
		r.Resource = Resource{Ref: o}
		if o.Type != typ {
			r.Resource = Resource{Ref: Ref{typ, unknown}, Parents: []Ref{o}}
		}
		reqs = append(reqs, r)
	}
	var ds []Decision
	for part := range slices.Chunk(reqs, checkChunk) {
		d, err := e.CheckTx(ctx, tx, part, Options{listing: true})
		if err != nil {
			return out, err
		}
		ds = append(ds, d...)
	}
	out.Revision, out.All, out.AllIf = ds[0].Revision, ds[0].Allowed, ds[0].Result == conditional
	// What could not be decided is not in the list, and nobody may take that for a no.
	out.Complete = out.Complete && !slices.ContainsFunc(ds, func(d Decision) bool { return d.Result == Indeterminate })
	covered := out.All || out.AllIf
	for i, o := range refs {
		d := ds[i+1]
		switch {
		case o.Type == typ && d.Allowed:
			out.IDs = append(out.IDs, o.ID)
		case o.Type == typ && d.Result == conditional:
			out.Conditional = append(out.Conditional, o.ID)
		case d.Allowed:
			out.Under, covered = append(out.Under, o), true
		case d.Result == conditional:
			out.UnderIf, covered = append(out.UnderIf, o), true
		}
	}
	for i, o := range refs {
		// A container that is not merely granted to nobody matters to an object in it also if the object itself is in the list:
		// perhaps only the application knows that it lies there.
		if d := ds[i+1]; !d.Allowed && d.Result != conditional && (covered || o.Type != typ && (d.Reason != ReasonNoMatch || slices.Contains(named, o))) {
			out.Except = append(out.Except, o)
		}
	}
	return out, nil
}

// SubjectList answers "who may do this to this object?"
type SubjectList struct {
	Users    []SubjectEntry `json:"users"`
	Everyone bool           `json:"everyone"` // a relationship with user:* applies
	Policies []string       `json:"policies"` // permit policies that may let in others because of their attributes
	Complete bool           `json:"complete"`
	Revision string         `json:"revision"`
}

type SubjectEntry struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	Name        string `json:"name"`
	Kind        string `json:"kind"` // human or service
	Conditional bool   `json:"conditional"`
}

// ListSubjects builds a SubjectList of at most limit users. could also names those who would have to do something first, such
// as signing in again; otherwise everybody in it who is not conditional is permitted at once.
func (e *Engine) ListSubjects(ctx context.Context, tx *db.Tx, r Request, limit int, could bool) (SubjectList, error) {
	out := SubjectList{Users: []SubjectEntry{}, Policies: []string{}, Complete: true}
	app, name, owned := strings.Cut(r.Resource.Type, ".")
	implicit := []Ref{{"tenant", tx.Tenant.String()}}
	var set *Set
	if owned {
		sets, ids, err := e.active(ctx, tx, []Request{r}, Options{})
		if err != nil {
			return out, err
		}
		if set = sets[app]; set == nil {
			return out, invalid("application %s has no active policy version", app)
		}
		if _, ok := set.Model.Types[name].Actions[r.Action]; !ok {
			return out, invalid("the model has no %s with action %q", r.Resource.Type, r.Action)
		}
		if err := checkParents(r.Resource, sets); err != nil {
			return out, Invalid{err.Error()}
		}
		implicit = append(implicit, Ref{"application", ids[app].String()})
		for _, p := range set.Policies() {
			if p.Effect == "permit" {
				out.Policies = append(out.Policies, p.ID)
			}
		}
	}
	var rt, ri []string
	for _, x := range slices.Concat([]Ref{r.Resource.Ref}, r.Resource.Parents, implicit) {
		rt, ri = append(rt, x.Type), append(ri, x.ID)
	}
	_, _, impT, impR, impI := set.closure()
	users, err := db.Column[string](ctx, tx, `WITH RECURSIVE
		imp(t, r, i) AS (SELECT * FROM unnest($4::text[], $5::text[], $6::text[])),
		anc(t, i) AS (
		  SELECT * FROM unnest($2::text[], $3::text[])
		  UNION
		  SELECT x.subject_type, x.subject_id FROM anc JOIN tuples x ON x.tenant_id = $1 AND x.object_type = anc.t AND x.object_id = anc.i
		    AND x.relation = 'parent' AND (x.expires_at IS NULL OR x.expires_at > now())),
		a AS MATERIALIZED (SELECT * FROM anc LIMIT $8),
		s(t, i, r) AS (
		  SELECT x.subject_type, x.subject_id, x.subject_rel FROM a JOIN tuples x ON x.tenant_id = $1 AND x.object_type = a.t AND x.object_id = a.i
		     AND x.relation <> 'parent' AND (x.expires_at IS NULL OR x.expires_at > now())
		  UNION
		  SELECT n.* FROM s CROSS JOIN LATERAL (
		    SELECT x.subject_type, x.subject_id, x.subject_rel FROM tuples x WHERE x.tenant_id = $1 AND x.object_type = s.t AND x.object_id = s.i
		       AND x.relation = s.r AND s.r <> '' AND (x.expires_at IS NULL OR x.expires_at > now())
		    UNION ALL
		    SELECT s.t, s.i, imp.r FROM imp WHERE imp.t = s.t AND imp.i = s.r) n)
		SELECT DISTINCT i FROM s WHERE t = 'user' AND r = '' ORDER BY i LIMIT $7`, tx.Tenant, rt, ri, impT, impR, impI, maxCandidates+1, maxAncestors+1)
	if err != nil {
		return out, err
	}
	if len(users) > maxCandidates {
		users, out.Complete = users[:maxCandidates], false
	}
	if i := slices.Index(users, "*"); i >= 0 {
		out.Everyone = true
		users = slices.Delete(users, i, i+1)
	}
	names, err := db.All[SubjectEntry](ctx, tx, `SELECT id::text, username, name, kind, false AS conditional FROM users WHERE tenant_id = $1 AND id = ANY($2) ORDER BY id`, tx.Tenant, db.UUIDs(users))
	if err != nil {
		return out, err
	}
	// Sign-in strength, approvals and obligations do not matter for the question "who could".
	couldStill := []string{ReasonStepUp, ReasonReauth, ReasonApproval}
	listing := len(r.Resource.Attributes) == 0 && len(r.Context) == 0
	for part := range slices.Chunk(names, checkChunk) { // the limit is one of answers: whoever comes first may be refused
		if len(out.Users) > limit {
			break
		}
		var reqs []Request
		for _, u := range part {
			r.Principal = u.ID
			reqs = append(reqs, r)
		}
		ds, err := e.CheckTx(ctx, tx, reqs, Options{listing: listing, could: could})
		if err != nil {
			return out, err
		}
		for i, d := range ds {
			out.Revision = d.Revision
			part[i].Conditional = d.Result == conditional
			out.Complete = out.Complete && d.Result != Indeterminate
			if d.Allowed || part[i].Conditional || could && slices.Contains(couldStill, d.Reason) {
				out.Users = append(out.Users, part[i])
			}
		}
	}
	if len(out.Users) > limit {
		out.Users, out.Complete = out.Users[:limit], false
	}
	return out, nil
}

// ---------------------------------------------------------------- delegation

// Delegation lets one principal, or the holder of a token, use part of another's authority.
type Delegation struct {
	ID          uuid.UUID  `json:"id"`
	ParentID    *uuid.UUID `json:"parent_id,omitempty"`
	DelegatorID uuid.UUID  `json:"delegator_id"`
	DelegateeID *uuid.UUID `json:"delegatee_id,omitempty"` // absent: a capability token
	Actions     []string   `json:"actions"`
	ObjectType  string     `json:"object_type"`
	ObjectID    string     `json:"object_id"` // "*": every object of the type
	Redelegate  bool       `json:"redelegate"`
	Reason      string     `json:"reason"`
	NotBefore   time.Time  `json:"not_before"`
	ExpiresAt   time.Time  `json:"expires_at"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

const delegationColumns = `id, parent_id, delegator_id, delegatee_id, actions, object_type, object_id, redelegate, reason, not_before, expires_at, revoked_at, created_at`

// Delegate records a delegation by d.DelegatorID. What it can do is limited at each use by what the
// delegator may do then, so nothing is checked about that here. Without a delegatee it returns a
// capability token, shown once.
func (e *Engine) Delegate(ctx context.Context, tx *db.Tx, d Delegation) (Delegation, string, error) {
	if d.NotBefore.IsZero() {
		d.NotBefore = time.Now()
	}
	d.ExpiresAt = d.ExpiresAt.Truncate(time.Microsecond) // as stored
	if len(d.Actions) == 0 || len(d.Actions) > 100 || !strings.Contains(d.ObjectType, ".") {
		return d, "", invalid("a delegation names actions and an application type")
	}
	on := Ref{d.ObjectType, d.ObjectID}
	if on.ID == "*" {
		on.ID = "any"
	}
	if err := on.check(); err != nil {
		return d, "", Invalid{err.Error()}
	}
	if !d.ExpiresAt.After(d.NotBefore) || time.Until(d.ExpiresAt) > 366*24*time.Hour {
		return d, "", invalid("a delegation ends after it starts and within a year")
	}
	if d.DelegateeID != nil && *d.DelegateeID == d.DelegatorID {
		return d, "", invalid("you cannot delegate to yourself")
	}
	depth := 1
	for p := d.ParentID; p != nil; depth++ {
		up, err := db.One[Delegation](ctx, tx, `SELECT `+delegationColumns+` FROM delegations WHERE tenant_id = $1 AND id = $2`, tx.Tenant, *p)
		if err != nil {
			return d, "", err
		}
		if depth == 1 {
			row := delegation{Actions: up.Actions, ObjectType: up.ObjectType, ObjectID: up.ObjectID, Live: up.RevokedAt == nil && up.ExpiresAt.After(time.Now())}
			ok := up.Redelegate && up.DelegateeID != nil && *up.DelegateeID == d.DelegatorID && !d.ExpiresAt.After(up.ExpiresAt)
			for _, a := range d.Actions {
				ok = ok && row.covers(a, Ref{d.ObjectType, d.ObjectID})
			}
			if !ok {
				return d, "", invalid("the delegation you received does not allow passing this on")
			}
		}
		if depth >= maxChain {
			return d, "", invalid("a delegation can be passed on at most %d times", maxChain-1)
		}
		p = up.ParentID
	}
	var token string
	var hash []byte
	if d.DelegateeID == nil {
		if d.Redelegate {
			return d, "", invalid("a capability token cannot be delegated further")
		}
		token = "agc_" + secret.Token()
		hash = secret.Hash(token)
	}
	if err := tx.BumpRevision(ctx); err != nil {
		return d, "", err
	}
	err := tx.QueryRow(ctx, `INSERT INTO delegations (tenant_id, parent_id, delegator_id, delegatee_id, token_hash, actions, object_type, object_id, redelegate, reason, not_before, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id, created_at`, tx.Tenant, d.ParentID, d.DelegatorID, d.DelegateeID, hash, d.Actions,
		d.ObjectType, d.ObjectID, d.Redelegate, d.Reason, d.NotBefore, d.ExpiresAt).Scan(&d.ID, &d.CreatedAt)
	if db.Violates(err, "delegatee") {
		return d, "", invalid("the delegatee does not exist")
	}
	if err != nil {
		return d, "", err
	}
	data := map[string]any{"actions": d.Actions, "object": d.ObjectType + ":" + d.ObjectID, "expires_at": d.ExpiresAt.UTC().Format(time.RFC3339)}
	if d.DelegateeID != nil {
		data["to"] = "user:" + d.DelegateeID.String()
	}
	return d, token, audit.Record(ctx, tx, audit.Event{Type: "delegation.created", Target: "delegation:" + d.ID.String(), Data: data})
}

// Delegations lists those a user gave or received.
func Delegations(ctx context.Context, tx *db.Tx, user uuid.UUID) ([]Delegation, error) {
	return db.All[Delegation](ctx, tx, `SELECT `+delegationColumns+` FROM delegations WHERE tenant_id = $1 AND (delegator_id = $2 OR delegatee_id = $2) ORDER BY created_at DESC LIMIT 500`, tx.Tenant, user)
}

// RevokeDelegation ends a delegation and with it everything passed on from it. by limits it to
// delegations that user gave or received; uuid.Nil allows any.
func (e *Engine) RevokeDelegation(ctx context.Context, tx *db.Tx, id, by uuid.UUID) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	c, err := tx.Exec(ctx, `UPDATE delegations SET revoked_at = now() WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL
		AND ($3 = '00000000-0000-0000-0000-000000000000'::uuid OR $3 IN (delegator_id, delegatee_id))`, tx.Tenant, id, by)
	if err != nil {
		return err
	}
	if c.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return audit.Record(ctx, tx, audit.Event{Type: "delegation.revoked", Target: "delegation:" + id.String()})
}

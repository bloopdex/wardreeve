package authz

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Problems a caller can fix. The API reports their text.
type Invalid struct{ Msg string }

func (e Invalid) Error() string { return e.Msg }

func invalid(f string, a ...any) error { return Invalid{fmt.Sprintf(f, a...)} }

// ErrEscalation: the actor would hand out authority it does not hold (AD-01).
var ErrEscalation = errors.New("you cannot give or take over authority that you do not hold yourself")

// ErrLastOwner protects the last way into a tenant.
var ErrLastOwner = errors.New("this would leave the tenant without an active owner")

// ErrConflict is a separation-of-duties violation.
type ErrConflict struct{ Rule, User string }

func (e ErrConflict) Error() string {
	return fmt.Sprintf("separation of duties: %s would hold too many roles of rule %q", e.User, e.Rule)
}

// OwnerRole can do everything in its tenant. At least one active person always holds it.
const OwnerRole = "owner"

func hashToken(t string) []byte { return secret.Hash(t) }

// validate checks a tuple against the active models. Role tuples are written by Assign only.
func (e *Engine) validate(ctx context.Context, tx *db.Tx, sets map[string]*Set, t Tuple) error {
	if err := errors.Join(t.Object.check(), t.Subject.check()); err != nil {
		return Invalid{err.Error()}
	}
	switch t.Subject.Type {
	case "user", "group":
		if _, err := uuid.Parse(t.Subject.ID); err != nil && !(t.Subject.Type == "user" && t.Subject.ID == "*") {
			return invalid("%s: %s IDs are UUIDs", t, t.Subject.Type)
		}
	}
	if t.Object.Type == "group" {
		if _, err := uuid.Parse(t.Object.ID); err != nil {
			return invalid("%s: group IDs are UUIDs", t)
		}
		if t.Relation != "member" && t.Relation != "manager" {
			return invalid("%s: groups have the relations member and manager", t)
		}
		if !(t.Subject.Type == "user" && t.Subject.Rel == "" && t.Subject.ID != "*" || t.Subject.Type == "group" && t.Subject.Rel == "member") {
			return invalid("%s: members of a group are users and group#member", t)
		}
		return nil
	}
	app, typ, owned := strings.Cut(t.Object.Type, ".")
	set := sets[app]
	if !owned || set == nil {
		return invalid("%s: no application with an active policy version owns type %q", t, t.Object.Type)
	}
	decl, ok := set.Model.Types[typ]
	if !ok {
		return invalid("%s: the model has no type %q", t, t.Object.Type)
	}
	if t.Relation == "denied" || strings.HasPrefix(t.Relation, "denied.") {
		if a, one := strings.CutPrefix(t.Relation, "denied."); one && decl.Actions[a] == nil {
			return invalid("%s: type %q has no action %q", t, t.Object.Type, a)
		}
		if t.Subject.Type == "user" && t.Subject.Rel == "" || t.Subject.Type == "group" && t.Subject.Rel == "member" {
			return nil
		}
		return invalid("%s: a denial names a user, user:* or group#member", t)
	}
	r, ok := decl.Relations[t.Relation]
	if !ok {
		return invalid("%s: type %q has no relation %q", t, t.Object.Type, t.Relation)
	}
	form := t.Subject.Type
	if own, ok := strings.CutPrefix(form, app+"."); ok {
		form = own
	} else if strings.Contains(form, ".") {
		return invalid("%s: the subject belongs to another application", t)
	}
	if form == "user" && t.Subject.ID == "*" {
		form = "user:*"
	}
	if t.Subject.Rel != "" {
		form += "#" + t.Subject.Rel
	}
	if !slices.Contains(r.Subjects, form) {
		return invalid("%s: %s.%s accepts %s, not %s", t, t.Object.Type, t.Relation, strings.Join(r.Subjects, ", "), form)
	}
	return nil
}

// Write adds and removes relationships in one transaction. The actor's right to do so has been
// checked by the caller, except for authority that groups pass on, which is checked here.
// app limits a client to its own application's objects; "" allows all.
func (e *Engine) Write(ctx context.Context, tx *db.Tx, app string, add, remove []Tuple) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	var reqs []Request
	for _, t := range slices.Concat(add, remove) {
		if app != "" && !strings.HasPrefix(t.Object.Type, app+".") {
			return invalid("%s: this client can only change objects of %q", t, app)
		}
		reqs = append(reqs, Request{Resource: Resource{Ref: t.Object}})
	}
	sets, _, err := e.active(ctx, tx, reqs, Options{})
	if err != nil {
		return err
	}
	for _, t := range add {
		if err := e.validate(ctx, tx, sets, t); err != nil {
			return err
		}
		if t.ExpiresAt != nil && !t.ExpiresAt.After(time.Now()) {
			return invalid("%s: expires_at is in the past", t)
		}
		if err := e.exists(ctx, tx, t); err != nil {
			return err
		}
	}
	for _, t := range remove {
		if strings.HasPrefix(t.Relation, "role.") {
			return invalid("%s: roles are taken away as assignments", t)
		}
	}
	members := false
	for i, t := range slices.Concat(add, remove) {
		if t.Object.Type == "group" { // joining a group gives its roles; so does making someone its manager
			members = true
			until, err := reach(ctx, tx, t, i < len(add))
			if err != nil {
				return err
			}
			if err := e.MayPass(ctx, tx, Node{t.Object, t.Relation}, until); err != nil {
				return err
			}
		}
	}
	change := func() error {
		if err := drop(ctx, tx, remove); err != nil {
			return err
		}
		return put(ctx, tx, add)
	}
	if members {
		err = e.Guarded(ctx, tx, change)
	} else {
		err = change()
	}
	if err != nil {
		return err
	}
	if len(add)+len(remove) == 0 {
		return nil
	}
	return audit.Record(ctx, tx, audit.Event{Type: "relationships.changed", Target: "tenant:" + tx.Tenant.String(),
		Data: map[string]any{"added": texts(add), "removed": texts(remove)}})
}

func texts(ts []Tuple) []string {
	out := []string{}
	for i, t := range ts {
		if i == 100 {
			out = append(out, fmt.Sprintf("… %d more", len(ts)-i))
			break
		}
		out = append(out, t.String())
	}
	return out
}

// Misfits counts the stored relationships that the model of a version would not accept, and shows some of them. They are kept,
// because going back to the version before needs them, and count as far as the model still knows their relation.
func (e *Engine) Misfits(ctx context.Context, tx *db.Tx, set *Set) (n int, some []Tuple, err error) {
	shapes, err := db.All[struct {
		Object, Relation, Subject, Rel string
		Everyone                       bool
		N                              int
	}](ctx, tx, `SELECT object_type AS object, relation, subject_type AS subject, subject_rel AS rel, subject_type = 'user' AND subject_id = '*' AS everyone, count(*)::int AS n
		FROM tuples WHERE tenant_id = $1 AND starts_with(object_type, $2) AND NOT starts_with(relation, 'role.') GROUP BY 1, 2, 3, 4, 5 ORDER BY 1, 2, 3, 4, 5`, tx.Tenant, set.App+".")
	if err != nil {
		return 0, nil, err
	}
	for _, s := range shapes {
		id := uuid.Nil.String()
		if s.Everyone {
			id = "*"
		}
		t := Tuple{Object: Ref{s.Object, "x"}, Relation: s.Relation, Subject: Node{Ref{s.Subject, id}, s.Rel}}
		if e.validate(ctx, tx, map[string]*Set{set.App: set}, t) == nil {
			continue
		}
		n += s.N
		if room := 20 - len(some); room > 0 {
			ts, err := scanTuples(tx.Query(ctx, `SELECT `+tupleColumns+` FROM tuples WHERE tenant_id = $1 AND object_type = $2 AND relation = $3 AND subject_type = $4 AND subject_rel = $5
				AND (subject_type = 'user' AND subject_id = '*') = $6 ORDER BY object_id, subject_id LIMIT $7`, tx.Tenant, s.Object, s.Relation, s.Subject, s.Rel, s.Everyone, room))
			if err != nil {
				return 0, nil, err
			}
			some = append(some, ts...)
		}
	}
	return n, some, nil
}

// exists makes sure directory objects named by a tuple are there. Deleting a user or group removes
// its tuples in the same serialized order, so no tuple outlives its object.
func (e *Engine) exists(ctx context.Context, tx *db.Tx, t Tuple) error {
	for _, r := range []Ref{t.Object, t.Subject.Ref} {
		if r.ID == "*" || strings.Contains(r.Type, ".") {
			continue
		}
		if id, err := uuid.Parse(r.ID); err != nil || id.String() != r.ID {
			return invalid("%s does not exist; IDs are written in lower case with hyphens", r)
		}
		var ok bool
		var err error
		switch r.Type {
		case "user":
			err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2::uuid)`, tx.Tenant, r.ID).Scan(&ok)
		case "group":
			err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM groups WHERE tenant_id = $1 AND id = $2::uuid)`, tx.Tenant, r.ID).Scan(&ok)
		case "application":
			err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM applications WHERE tenant_id = $1 AND id = $2::uuid)`, tx.Tenant, r.ID).Scan(&ok)
		case "tenant":
			ok = r.ID == tx.Tenant.String()
		}
		if err != nil {
			return err
		}
		if !ok {
			return invalid("%s does not exist", r)
		}
	}
	return nil
}

func put(ctx context.Context, tx *db.Tx, ts []Tuple) error {
	b := &pgx.Batch{}
	for _, t := range ts {
		b.Queue(`INSERT INTO tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_rel, expires_at, source, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			ON CONFLICT (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_rel)
			DO UPDATE SET expires_at = excluded.expires_at, source = excluded.source, created_by = excluded.created_by, created_at = now()`,
			tx.Tenant, t.Object.Type, t.Object.ID, t.Relation, t.Subject.Type, t.Subject.ID, t.Subject.Rel, t.ExpiresAt, t.Source, audit.Actor(ctx))
	}
	if err := tx.SendBatch(ctx, b).Close(); err != nil {
		return err
	}
	if len(ts) == 0 {
		return nil
	}
	if err := tx.Room(ctx, "relationships"); err != nil {
		return err
	}
	return tx.Change(ctx, "tuples+", ts)
}

func drop(ctx context.Context, tx *db.Tx, ts []Tuple) error {
	b := &pgx.Batch{}
	for _, t := range ts {
		b.Queue(`DELETE FROM tuples WHERE tenant_id = $1 AND object_type = $2 AND object_id = $3 AND relation = $4 AND subject_type = $5 AND subject_id = $6 AND subject_rel = $7`,
			tx.Tenant, t.Object.Type, t.Object.ID, t.Relation, t.Subject.Type, t.Subject.ID, t.Subject.Rel)
	}
	if err := tx.SendBatch(ctx, b).Close(); err != nil {
		return err
	}
	if len(ts) > 0 {
		return tx.Change(ctx, "tuples-", ts)
	}
	return nil
}

// RemoveObject deletes every tuple that names the object, on either side, and ends what was delegated or approved for it.
// Used when it is deleted: what gets its ID later must not inherit anything.
func (e *Engine) RemoveObject(ctx context.Context, tx *db.Tx, o Ref) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	ts, err := Find(ctx, tx, Filter{Object: o, Limit: 1 << 30})
	if err != nil {
		return err
	}
	as, err := Find(ctx, tx, Filter{Subject: o, Limit: 1 << 30})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM object_names WHERE tenant_id = $1 AND object_type = $2 AND object_id = $3`, tx.Tenant, o.Type, o.ID); err != nil {
		return err
	}
	if err := endAuthority(ctx, tx, `object_type = $2 AND object_id = $3`, o.Type, o.ID); err != nil {
		return err
	}
	ts = append(ts, as...)
	if err := e.Guarded(ctx, tx, func() error { return drop(ctx, tx, ts) }); err != nil || len(ts) == 0 || !strings.Contains(o.Type, ".") {
		return err // people, groups and applications have an event of their own
	}
	return audit.Record(ctx, tx, audit.Event{Type: "relationships.changed", Target: "tenant:" + tx.Tenant.String(), Data: map[string]any{"added": []string{}, "removed": texts(ts)}})
}

// endAuthority ends delegations, requests and approved operations for the objects that match.
func endAuthority(ctx context.Context, tx *db.Tx, where string, args ...any) error {
	args = append([]any{tx.Tenant}, args...)
	if _, err := tx.Exec(ctx, `UPDATE delegations SET revoked_at = now() WHERE tenant_id = $1 AND revoked_at IS NULL AND `+where, args...); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE access_requests SET state = 'cancelled', decided_at = coalesce(decided_at, now())
		WHERE tenant_id = $1 AND state IN ('pending','approved') AND `+where, args...)
	return err
}

// Filter selects stored tuples. Empty fields match everything.
type Filter struct {
	Object   Ref    // the type may end in ".*": all types of an application
	Relation string // and so may this: "role.*" is all roles
	Subject  Ref
	After    string // Cursor of the last tuple of the previous page
	Limit    int
}

// Cursor names a tuple for Filter.After. Its text form will not do, because IDs may contain the signs
// between the parts.
func (t Tuple) Cursor() string {
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Join([]string{t.Object.Type, t.Object.ID, t.Relation, t.Subject.Type, t.Subject.ID, t.Subject.Rel}, "\x00")))
}

const tupleColumns = `object_type, object_id, relation, subject_type, subject_id, subject_rel, expires_at, source`

func scanTuples(rows pgx.Rows, err error) ([]Tuple, error) {
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (t Tuple, err error) {
		err = r.Scan(&t.Object.Type, &t.Object.ID, &t.Relation, &t.Subject.Type, &t.Subject.ID, &t.Subject.Rel, &t.ExpiresAt, &t.Source)
		return t, err
	})
}

// Find lists stored tuples, including expired ones, in text order.
func Find(ctx context.Context, tx *db.Tx, f Filter) ([]Tuple, error) {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	where, args := "", []any{tx.Tenant}
	add := func(cond string, vs ...any) {
		for _, v := range vs {
			args = append(args, v)
			cond = strings.Replace(cond, "?", "$"+strconv.Itoa(len(args)), 1)
		}
		where += " AND " + cond
	}
	for _, c := range []struct{ column, value string }{{"object_type", f.Object.Type}, {"object_id", f.Object.ID}, {"relation", f.Relation}, {"subject_type", f.Subject.Type}, {"subject_id", f.Subject.ID}} {
		if prefix, ok := strings.CutSuffix(c.value, ".*"); ok && (c.column == "object_type" || c.column == "relation") {
			add("starts_with("+c.column+", ?)", prefix+".")
		} else if c.value != "" {
			add(c.column+" = ?", c.value)
		}
	}
	if f.After != "" {
		raw, err := base64.RawURLEncoding.DecodeString(f.After)
		parts := strings.Split(string(raw), "\x00")
		if err != nil || len(parts) != 6 {
			return nil, invalid("after is not from an earlier page")
		}
		add("(object_type, object_id, relation, subject_type, subject_id, subject_rel) > (?, ?, ?, ?, ?, ?)", parts[0], parts[1], parts[2], parts[3], parts[4], parts[5])
	}
	return scanTuples(tx.Query(ctx, `SELECT `+tupleColumns+` FROM tuples WHERE tenant_id = $1`+where+` ORDER BY object_type, object_id, relation, subject_type, subject_id, subject_rel LIMIT `+strconv.Itoa(f.Limit), args...))
}

// Withdraw removes relationships and role assignments of any kind. The actor must hold what they give.
func (e *Engine) Withdraw(ctx context.Context, tx *db.Tx, ts []Tuple) error {
	if len(ts) == 0 {
		return nil
	}
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	for _, t := range ts {
		perms := []string{t.Object.Type + ":*"}
		if name, ok := strings.CutPrefix(t.Relation, "role."); ok {
			var err error
			if perms, err = db.Column[string](ctx, tx, `SELECT unnest(effective) FROM roles WHERE tenant_id = $1 AND name = $2`, tx.Tenant, name); err != nil {
				return err
			}
		}
		if err := e.MayGive(ctx, tx, perms, t.Object, t.ExpiresAt); err != nil {
			return err
		}
	}
	if err := e.Guarded(ctx, tx, func() error { return drop(ctx, tx, ts) }); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "relationships.changed", Target: "tenant:" + tx.Tenant.String(), Data: map[string]any{"removed": texts(ts)}})
}

// Purge deletes relationships that ended before a time.
func (e *Engine) Purge(ctx context.Context, tx *db.Tx, before time.Time) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	ts, err := scanTuples(tx.Query(ctx, `SELECT `+tupleColumns+` FROM tuples WHERE tenant_id = $1 AND expires_at < $2`, tx.Tenant, before))
	if err != nil {
		return err
	}
	return drop(ctx, tx, ts)
}

// errOver makes Savepoint take back everything that a simulation wrote.
var errOver = errors.New("the simulation is over")

// Supposed is what would be different.
type Supposed struct {
	Remove []Tuple        `json:"remove,omitempty"`
	Add    []Tuple        `json:"add,omitempty"`
	Roles  []SupposedRole `json:"roles,omitempty"`
	People []SupposedUser `json:"people,omitempty"`
}

// SupposedRole is a role with other permissions.
type SupposedRole struct {
	Name   string   `json:"name"`
	Add    []string `json:"add,omitempty"`
	Remove []string `json:"remove,omitempty"`
}

// SupposedUser is somebody with other attributes; null takes one away.
type SupposedUser struct {
	ID         uuid.UUID      `json:"id"`
	Attributes map[string]any `json:"attributes"`
}

// Suppose runs fn as if things were different. Nothing of it stays, and no right to change anything
// is needed: the caller decides who may see the answers.
func (e *Engine) Suppose(ctx context.Context, tx *db.Tx, w Supposed, fn func(*db.Tx) error) error {
	remove, add := w.Remove, w.Add
	for _, r := range w.Roles {
		for _, p := range append(append([]string{}, r.Add...), r.Remove...) {
			if !permRE.MatchString(p) {
				return invalid("permission %q is not of the form type:action", p)
			}
		}
	}
	reqs := make([]Request, len(add))
	for i, t := range add {
		reqs[i].Resource.Ref = t.Object
	}
	sets, _, err := e.active(ctx, tx, reqs, Options{})
	if err != nil {
		return err
	}
	for _, t := range add {
		// A role is not a relation of a model; whoever holds none of its permissions learns that below.
		if !strings.HasPrefix(t.Relation, "role.") {
			if err := e.validate(ctx, tx, sets, t); err != nil {
				return err
			}
		}
		if err := e.exists(ctx, tx, t); err != nil {
			return err
		}
	}
	err = tx.Savepoint(ctx, func(in *db.Tx) error {
		for _, t := range remove {
			c, err := in.Exec(ctx, `DELETE FROM tuples WHERE tenant_id = $1 AND object_type = $2 AND object_id = $3 AND relation = $4 AND subject_type = $5 AND subject_id = $6 AND subject_rel = $7`,
				in.Tenant, t.Object.Type, t.Object.ID, t.Relation, t.Subject.Type, t.Subject.ID, t.Subject.Rel)
			if err != nil {
				return err
			}
			if c.RowsAffected() == 0 {
				return invalid("there is no relationship %s", t)
			}
		}
		for _, t := range add {
			if _, err := in.Exec(ctx, `INSERT INTO tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_rel, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
				ON CONFLICT (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_rel) DO UPDATE SET expires_at = EXCLUDED.expires_at`,
				in.Tenant, t.Object.Type, t.Object.ID, t.Relation, t.Subject.Type, t.Subject.ID, t.Subject.Rel, t.ExpiresAt); err != nil {
				return err
			}
		}
		for _, r := range w.Roles {
			// shortcut: roles that include this one keep what they have; ask about the role that is held.
			c, err := in.Exec(ctx, `UPDATE roles SET effective = ARRAY(SELECT DISTINCT p FROM unnest(effective || $3::text[]) p WHERE p <> ALL ($4::text[])) WHERE tenant_id = $1 AND name = $2`, in.Tenant, r.Name, append([]string{}, r.Add...), append([]string{}, r.Remove...))
			if err != nil {
				return err
			}
			if c.RowsAffected() == 0 {
				return invalid("there is no role %s", r.Name)
			}
		}
		for _, p := range w.People {
			c, err := in.Exec(ctx, `UPDATE users SET attributes = jsonb_strip_nulls(attributes || $3) WHERE tenant_id = $1 AND id = $2`, in.Tenant, p.ID, p.Attributes)
			if err != nil {
				return err
			}
			if c.RowsAffected() == 0 {
				return invalid("there is no such person")
			}
		}
		if err := fn(in); err != nil {
			return err
		}
		return errOver
	})
	if errors.Is(err, errOver) {
		return nil
	}
	return err
}

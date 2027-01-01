package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/google/uuid"
)

// A Bundle carries what an agent beside an application needs to decide on its own: the state of one
// tenant as far as it concerns the application, or what has changed since an earlier revision.
type Bundle struct {
	Format   string    `json:"format"`
	Tenant   uuid.UUID `json:"tenant"`
	App      BundleApp `json:"application"`
	Revision string    `json:"revision"`
	After    string    `json:"after,omitempty"` // the changes since this one; empty: everything
	Status   string    `json:"status"`          // of the tenant
	Timezone string    `json:"timezone,omitempty"`

	Policy  *BundlePolicy  `json:"policy,omitempty"` // missing in changes if it is the same
	Users   []Principal    `json:"users,omitempty"`
	Groups  []BundleGroup  `json:"groups,omitempty"`
	Roles   []BundleRole   `json:"roles,omitempty"`
	Tuples  []Tuple        `json:"tuples,omitempty"`
	Ended   []BundleEnd    `json:"ended,omitempty"` // sessions; only for agents that ask for them
	Changes []BundleChange `json:"changes,omitempty"`
}

const bundleFormat = "authz-bundle/1"

type BundleApp struct {
	ID       uuid.UUID `json:"id"`
	Slug     string    `json:"slug"`
	Audience string    `json:"audience"`
}

type BundlePolicy struct {
	Version  int             `json:"version"` // 0: none is active
	Model    json.RawMessage `json:"model,omitempty"`
	Policies string          `json:"policies,omitempty"`
}

type BundleGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// BundleEnd names sessions that ended before the access tokens that came from them.
type BundleEnd struct {
	IDs []string  `json:"ids"`
	At  time.Time `json:"at"`
}

// tokenLife is the longest that an access token can last, and some time for clocks that differ.
const tokenLife = 25 * time.Hour

type BundleRole struct {
	Name      string   `json:"name"`
	Effective []string `json:"effective"` // null: the role is gone
}

type BundleChange struct {
	Kind string          `json:"kind"`
	Data json.RawMessage `json:"data"`
}

const maxFeed = 20000 // changes; more are better sent as a whole

// Revisions reads how new a tenant's state is.
func Revisions(ctx context.Context, tx *db.Tx) (string, error) {
	t, err := db.One[struct {
		Epoch    int
		Revision int64
	}](ctx, tx, `SELECT epoch, revision FROM tenants WHERE id = $1`, tx.Tenant)
	return Revision(tx.Tenant, t.Epoch, t.Revision), err
}

// MakeBundle reads a Bundle from a transaction that must be a single snapshot. after is the
// revision that the agent has, or empty. sessions says whether the agent wants to know which ended: older ones cannot read that.
func MakeBundle(ctx context.Context, tx *db.Tx, app App, after string, sessions bool) (Bundle, error) {
	t, err := db.One[tenantRow](ctx, tx, `SELECT epoch, revision, status, settings FROM tenants WHERE id = $1`, tx.Tenant)
	if err != nil {
		return Bundle{}, err
	}
	b := Bundle{Format: bundleFormat, Tenant: tx.Tenant, App: BundleApp{app.ID, app.Slug, app.Audience}, Revision: Revision(tx.Tenant, t.Epoch, t.Revision), Status: t.Status, Timezone: t.Settings.Timezone}
	policy := func() error {
		b.Policy = &BundlePolicy{}
		if app.ActiveVersion == nil {
			return nil
		}
		p, err := db.One[struct {
			Model    []byte
			Policies string
		}](ctx, tx, `SELECT model, policies FROM policy_versions WHERE tenant_id = $1 AND app_id = $2 AND version = $3`, tx.Tenant, app.ID, *app.ActiveVersion)
		b.Policy = &BundlePolicy{*app.ActiveVersion, p.Model, p.Policies}
		return err
	}

	// Newer than ours: that was another history. Older than the feed reaches: it has gaps.
	if AtLeast(b.Revision, after) {
		from := revNumber(after)
		var oldest *int64
		if err := tx.QueryRow(ctx, `SELECT min(revision) FROM changes WHERE tenant_id = $1`, tx.Tenant).Scan(&oldest); err != nil {
			return b, err
		}
		if from == t.Revision || oldest != nil && *oldest <= from+1 {
			rows, err := db.All[BundleChange](ctx, tx, `SELECT kind, data FROM changes WHERE tenant_id = $1 AND revision > $2 ORDER BY revision, n LIMIT $3`, tx.Tenant, from, maxFeed+1)
			if err != nil {
				return b, err
			}
			if len(rows) <= maxFeed {
				b.After = after
				for _, c := range rows {
					switch c.Kind {
					case "tenant": // already in the bundle itself
					case "sessions-":
						if sessions {
							b.Changes = append(b.Changes, c)
						}
					case "policy":
						if x := (struct{ App string }{}); json.Unmarshal(c.Data, &x) == nil && x.App == app.Slug && b.Policy == nil {
							if err := policy(); err != nil {
								return b, err
							}
						}
					case "tuples+", "tuples-":
						var ts, mine []Tuple
						if err := json.Unmarshal(c.Data, &ts); err != nil {
							return b, err
						}
						for _, t := range ts {
							if concerns(t.Object, app) {
								mine = append(mine, Tuple{Object: t.Object, Relation: t.Relation, Subject: t.Subject, ExpiresAt: t.ExpiresAt, Source: emergency(t.Source)})
							}
						}
						if mine != nil {
							b.Changes = append(b.Changes, BundleChange{c.Kind, mustJSON(mine)})
						}
					default:
						b.Changes = append(b.Changes, c)
					}
				}
				return b, nil
			}
		}
	}

	if err := policy(); err != nil {
		return b, err
	}
	if b.Users, err = db.All[Principal](ctx, tx, `SELECT id::text, kind, username, status, attributes, valid_until FROM users WHERE tenant_id = $1`, tx.Tenant); err != nil {
		return b, err
	}
	if b.Groups, err = db.All[BundleGroup](ctx, tx, `SELECT id::text, name FROM groups WHERE tenant_id = $1`, tx.Tenant); err != nil {
		return b, err
	}
	if b.Roles, err = db.All[BundleRole](ctx, tx, `SELECT name, effective FROM roles WHERE tenant_id = $1`, tx.Tenant); err != nil {
		return b, err
	}
	if sessions {
		if b.Ended, err = db.All[BundleEnd](ctx, tx, `SELECT array_agg(DISTINCT id::text) AS ids, date_trunc('hour', at) + interval '1 hour' AS at FROM (
				SELECT id, revoked_at AS at FROM sessions s WHERE tenant_id = $1 AND EXISTS (SELECT 1 FROM grants g WHERE g.tenant_id = $1 AND g.session_id = s.id)
				UNION ALL SELECT session_id, revoked_at FROM grants WHERE tenant_id = $1 AND session_id IS NOT NULL) x
			WHERE at > now() - make_interval(secs => $2) GROUP BY 2`, tx.Tenant, tokenLife.Seconds()); err != nil {
			return b, err
		}
	}
	rows, err := db.All[struct {
		Ot, Oi, Rel, St, Si, Sr, Src string
		Exp                          *time.Time
	}](ctx, tx, `SELECT object_type AS ot, object_id AS oi, relation AS rel, subject_type AS st, subject_id AS si, subject_rel AS sr, expires_at AS exp, source AS src FROM tuples
		WHERE tenant_id = $1 AND (starts_with(object_type, $2) OR object_type IN ('group', 'tenant') OR object_type = 'application' AND object_id = $3)`, tx.Tenant, app.Slug+".", app.ID.String())
	for _, r := range rows {
		b.Tuples = append(b.Tuples, Tuple{Object: Ref{r.Ot, r.Oi}, Relation: r.Rel, Subject: Node{Ref{r.St, r.Si}, r.Sr}, ExpiresAt: r.Exp, Source: emergency(r.Src)})
	}
	return b, err
}

// emergency is the part of a tuple's source that decisions depend on. The rest stays at home.
func emergency(source string) string {
	if strings.HasPrefix(source, "emergency:") {
		return "emergency:"
	}
	return ""
}

// concerns says whether decisions about an application's objects can depend on relationships of o.
func concerns(o Ref, app App) bool {
	return o.Type == "group" || o.Type == "tenant" || o.Type == "application" && o.ID == app.ID.String() || strings.HasPrefix(o.Type, app.Slug+".")
}

// Replica answers questions about one application from bundles. It is not safe for concurrent
// changes: hold a lock for writing around Apply.
type Replica struct {
	App      BundleApp
	Tenant   uuid.UUID
	Revision string
	status   string
	zone     *time.Location
	set      *Set
	text     string
	state    *State
}

// ErrGap means that the changes do not continue what the replica has: ask for everything.
var ErrGap = errors.New("the changes do not fit the replica's revision")

func exact(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("something follows the JSON value")
	}
	return nil
}

// Apply brings the replica to the bundle's revision. On an error it is unchanged, except after
// malformed changes, where it is empty and refuses everything.
func (r *Replica) Apply(raw []byte) (err error) {
	var b Bundle
	if err := exact(raw, &b); err != nil {
		return err
	}
	if b.Format != bundleFormat {
		return fmt.Errorf("the bundle has the unknown format %q", b.Format)
	}
	set, text := r.set, r.text
	if b.Policy != nil {
		if set, text = nil, ""; b.Policy.Version > 0 {
			m, err := UnmarshalModel(b.Policy.Model)
			if err != nil {
				return err
			}
			s, problems := Compile(b.App.Slug, b.Policy.Version, m, b.Policy.Policies)
			if len(problems) > 0 {
				return fmt.Errorf("policy version %d: %w", b.Policy.Version, problems[0])
			}
			// As parsed: what somebody wrote may hide a name behind escapes.
			set = s
			for _, p := range s.Policies() {
				text += p.Text
			}
		}
	}
	state := r.state
	if b.After == "" {
		state = NewState()
		for i := range b.Users {
			state.Users[b.Users[i].ID] = &b.Users[i]
		}
		for _, g := range b.Groups {
			state.Groups[g.ID] = g.Name
		}
		for _, x := range b.Roles {
			state.Roles[x.Name] = x.Effective
		}
		for _, t := range b.Tuples {
			state.Put(t)
		}
		for _, e := range b.Ended {
			state.end(e)
		}
	} else if r.state == nil || r.Revision != b.After || r.App.ID != b.App.ID {
		return ErrGap
	}
	for _, c := range b.Changes {
		if err := state.change(c); err != nil {
			*r = Replica{}
			return fmt.Errorf("change %s: %w", c.Kind, err)
		}
	}
	for id, at := range state.ended {
		if time.Since(at) > tokenLife {
			delete(state.ended, id)
		}
	}
	*r = Replica{b.App, b.Tenant, b.Revision, b.Status, zone(b.Timezone), set, text, state}
	return nil
}

func (s *State) change(c BundleChange) error {
	switch c.Kind {
	case "tuples+", "tuples-":
		var ts []Tuple
		if err := exact(c.Data, &ts); err != nil {
			return err
		}
		for _, t := range ts {
			if c.Kind == "tuples+" {
				s.Put(t)
			} else {
				s.Delete(t)
			}
		}
	case "user":
		p := &Principal{}
		if err := exact(c.Data, p); err != nil {
			return err
		}
		s.Users[p.ID] = p
	case "group":
		var g BundleGroup
		if err := exact(c.Data, &g); err != nil {
			return err
		}
		s.Groups[g.ID] = g.Name
	case "user-", "group-":
		var x struct{ ID string }
		if err := exact(c.Data, &x); err != nil {
			return err
		}
		if c.Kind == "user-" {
			delete(s.Users, x.ID)
		} else {
			delete(s.Groups, x.ID)
		}
	case "role":
		var x BundleRole
		if err := exact(c.Data, &x); err != nil {
			return err
		}
		if x.Effective == nil {
			delete(s.Roles, x.Name)
		} else {
			s.Roles[x.Name] = x.Effective
		}
	case "sessions-":
		var e BundleEnd
		if err := exact(c.Data, &e); err != nil {
			return err
		}
		s.end(e)
	default:
		return errors.New("the kind is unknown; this agent is older than the server")
	}
	return nil
}

func (s *State) end(e BundleEnd) {
	for _, id := range e.IDs {
		s.ended[id] = e.At
	}
}

// Ended says whether a session is over although tokens from it may not be.
func (r *Replica) Ended(session string) bool {
	if r.state == nil {
		return false
	}
	_, over := r.state.ended[session]
	return over
}

// Knows says whether the replica can answer: it does not hold delegations, approvals of single
// operations or the risk of sessions, does not explain and cannot record.
func (r *Replica) Knows(q Request) bool {
	return r.state != nil && !q.Explain && q.Capability == "" && q.OnBehalfOf == "" && !strings.Contains(r.text, "approvals") && !(q.Session.Present && strings.Contains(r.text, "risk"))
}

// Decide answers like Engine.Decide. ok is false when only the center can.
func (r *Replica) Decide(q Request, now time.Time) (d Decision, ok bool) {
	d.Revision = r.Revision
	if !r.Knows(q) {
		return d.with(Indeterminate, ReasonUnreachable, ""), false
	}
	if r.status != "active" {
		return d.with(Deny, ReasonDisabled, ""), true
	}
	if err := errors.Join(q.Resource.check(), checkParents(q.Resource, map[string]*Set{r.App.Slug: r.set})); err != nil {
		return d.with(Indeterminate, ReasonInvalid, ""), true
	}
	app, _, owned := strings.Cut(q.Resource.Type, ".")
	if !owned || app != r.App.Slug {
		return d.with(Indeterminate, ReasonUnreachable, ""), false
	}
	if r.set == nil {
		return d.with(Indeterminate, ReasonNoPolicy, ""), true
	}
	w := want{principal: q.Principal, resource: q.Resource.Ref, parents: q.Resource.Parents, action: q.Action, set: r.set,
		implicit: []Ref{{"tenant", r.Tenant.String()}, {"application", r.App.ID.String()}}}
	d = decide(w, r.state.load(w, now), q, env{now: now, zone: r.zone})
	d.Revision = r.Revision
	return d, !d.audit && d.Reason != ReasonApproval
}

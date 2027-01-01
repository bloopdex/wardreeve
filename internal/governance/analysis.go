package governance

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/google/uuid"
)

// Finding is something an administrator should look at. It is a hint, not a verdict: usage is only
// known for decisions that Wardreeve was asked for.
type Finding struct {
	Kind    string       `json:"kind"`
	Level   string       `json:"level"` // info, warning, critical
	Subject string       `json:"subject"`
	Name    string       `json:"name"`
	Detail  string       `json:"detail" say:"yes"`
	Tuple   *authz.Tuple `json:"tuple,omitempty"` // what to remove, if that is the remedy
}

type usageRow struct {
	Principal uuid.UUID
	Type      string
	Action    string
	Last      time.Time
}

type usageMap struct {
	by      map[string][]usageRow
	roles   map[string]authz.Role
	members map[string][]string // of groups, resolved on demand
}

func usage(ctx context.Context, tx *db.Tx) (*usageMap, error) {
	rows, err := db.All[usageRow](ctx, tx, `SELECT principal_id AS principal, object_type AS type, action, last_used::timestamptz AS last FROM permission_usage WHERE tenant_id = $1`, tx.Tenant)
	if err != nil {
		return nil, err
	}
	u := &usageMap{by: map[string][]usageRow{}, roles: map[string]authz.Role{}, members: map[string][]string{}}
	for _, r := range rows {
		u.by[r.Principal.String()] = append(u.by[r.Principal.String()], r)
	}
	rs, err := authz.Roles(ctx, tx)
	for _, r := range rs {
		u.roles[r.Name] = r
	}
	return u, err
}

// of says when a user last did something that a role assignment allows. Nil: never seen, or not known.
func (u *usageMap) of(t authz.Tuple) (last *time.Time) {
	role, ok := strings.CutPrefix(t.Relation, "role.")
	if t.Subject.Type != "user" || !ok {
		return nil
	}
	for _, r := range u.by[t.Subject.ID] {
		if authz.Covers(u.roles[role].Effective, r.Type, r.Action) && (last == nil || r.Last.After(*last)) {
			last = &r.Last
		}
	}
	return last
}

// members lists the users in a group, also through groups inside it.
func (s *Service) members(ctx context.Context, tx *db.Tx, g authz.Node) ([]string, error) {
	return db.Column[string](ctx, tx, `WITH RECURSIVE m(t, i, r) AS (
		SELECT subject_type, subject_id, subject_rel FROM tuples WHERE tenant_id = $1 AND object_type = 'group' AND object_id = $2 AND (expires_at IS NULL OR expires_at > now())
		UNION SELECT x.subject_type, x.subject_id, x.subject_rel FROM m JOIN tuples x ON m.t = 'group' AND x.tenant_id = $1 AND x.object_type = 'group' AND x.object_id = m.i AND (x.expires_at IS NULL OR x.expires_at > now()))
		SELECT DISTINCT i FROM m WHERE t = 'user' LIMIT 100000`, tx.Tenant, g.ID)
}

type person struct {
	ID        string
	Username  string
	Kind      string
	Status    string
	LastLogin *time.Time
	Created   time.Time
}

// analysis is what the rules below look at, and what they found.
type analysis struct {
	s  *Service
	tx *db.Tx
	*usageMap
	days  int
	stale time.Time
	who   map[string]person
	names map[string]string     // of groups
	held  []authz.Tuple         // role assignments that count
	known map[string]*authz.Set // the active policies of each application; nil if it has none
	out   []Finding
}

// Analyze looks for access that is unused, doubled, contradictory or easy to widen.
func (s *Service) Analyze(ctx context.Context, tx *db.Tx, staleDays int) ([]Finding, error) {
	if staleDays <= 0 {
		staleDays = 90
	}
	u, err := usage(ctx, tx)
	if err != nil {
		return nil, err
	}
	a := &analysis{s: s, tx: tx, usageMap: u, days: staleDays, stale: time.Now().Add(-time.Duration(staleDays) * 24 * time.Hour), who: map[string]person{}, names: map[string]string{}, known: map[string]*authz.Set{}, out: []Finding{}}
	for _, step := range []func(context.Context) error{a.load, a.holders, a.selfService, a.managers, a.conflicts, a.contradictions, a.models, a.programs, a.waiting} {
		if err := step(ctx); err != nil {
			return nil, err
		}
	}
	order := map[string]int{"critical": 0, "warning": 1, "info": 2}
	slices.SortFunc(a.out, func(a, b Finding) int {
		if order[a.Level] != order[b.Level] {
			return order[a.Level] - order[b.Level]
		}
		return strings.Compare(a.Kind+a.Subject+a.Detail, b.Kind+b.Subject+b.Detail)
	})
	return a.out, nil
}

// load reads who there is and which roles are assigned.
func (a *analysis) load(ctx context.Context) error {
	people, err := db.All[person](ctx, a.tx, `SELECT id::text, username, kind, `+db.Status+` AS status, last_login_at AS last_login, created_at AS created FROM users WHERE tenant_id = $1`, a.tx.Tenant)
	if err != nil {
		return err
	}
	for _, p := range people {
		a.who[p.ID] = p
	}
	groups, err := db.All[struct{ ID, Name string }](ctx, a.tx, `SELECT id::text, name FROM groups WHERE tenant_id = $1`, a.tx.Tenant)
	if err != nil {
		return err
	}
	for _, g := range groups {
		a.names[g.ID] = g.Name
	}
	all, err := authz.Find(ctx, a.tx, authz.Filter{Relation: "role.*", Limit: 100000})
	if err != nil {
		return err
	}
	if len(all) == 100000 {
		a.out = append(a.out, Finding{Kind: "incomplete", Level: "warning", Detail: "More than 100000 role assignments: this analysis looked at a part of them."})
	}
	a.held = slices.DeleteFunc(all, func(t authz.Tuple) bool { return t.ExpiresAt != nil && t.ExpiresAt.Before(time.Now()) })
	return nil
}

// holding is a role that somebody has, with the way it came.
type holding struct {
	t   authz.Tuple
	via string // the group; empty: directly
}

// holders looks at the roles that each person holds, directly and through groups.
func (a *analysis) holders(ctx context.Context) error {
	has := map[string][]holding{}
	for _, t := range a.held {
		if t.Subject.Type == "user" {
			has[t.Subject.ID] = append(has[t.Subject.ID], holding{t, ""})
			continue
		}
		ms, ok := a.members[t.Subject.ID]
		if !ok {
			var err error
			if ms, err = a.s.members(ctx, a.tx, t.Subject); err != nil {
				return err
			}
			a.members[t.Subject.ID] = ms
		}
		if len(ms) == 0 {
			a.out = append(a.out, Finding{"empty_group", "info", t.Subject.String(), a.names[t.Subject.ID], fmt.Sprintf("The group holds %s on %s but has no members.", t.Relation[5:], t.Object), &t})
		}
		for _, m := range ms {
			has[m] = append(has[m], holding{t, a.names[t.Subject.ID]})
		}
	}
	for id, hs := range has {
		p, ok := a.who[id]
		if !ok {
			continue
		}
		sub := "user:" + id
		for _, h := range hs {
			if h.via == "" {
				a.direct(p, h.t, hs)
			} else if slices.Contains(a.roles[h.t.Relation[5:]].Effective, "*:*") {
				a.out = append(a.out, Finding{"indirect_owner", "warning", sub, p.Username, "Holds full control of the tenant through the group " + h.via + ".", nil})
			}
		}
		if p.Kind == "human" && p.Status == "active" && p.Created.Before(a.stale) && (p.LastLogin == nil || p.LastLogin.Before(a.stale)) {
			a.out = append(a.out, Finding{"dormant", "warning", sub, p.Username, fmt.Sprintf("Has roles but did not sign in for %d days.", a.days), nil})
		}
	}
	return nil
}

// direct looks at one role that a person was given by name, among all that they have.
func (a *analysis) direct(p person, t authz.Tuple, all []holding) {
	sub, role := "user:"+p.ID, t.Relation[5:]
	if p.Status == "suspended" {
		a.out = append(a.out, Finding{"suspended_with_access", "info", sub, p.Username, fmt.Sprintf("Suspended, but still holds %s on %s. It would count again when the account is reactivated.", role, t.Object), &t})
	}
	for _, o := range all {
		wider := o.t.Object == t.Object || o.t.Object.Type == "tenant"
		if o.t.String() != t.String() && wider && (o.t.ExpiresAt == nil) && contains(a.roles[o.t.Relation[5:]].Effective, a.roles[role].Effective) &&
			(o.via != "" || !contains(a.roles[role].Effective, a.roles[o.t.Relation[5:]].Effective) || o.t.Object != t.Object || o.t.Relation < t.Relation) {
			from := "directly"
			if o.via != "" {
				from = "through " + o.via
			}
			a.out = append(a.out, Finding{"redundant", "info", sub, p.Username, fmt.Sprintf("%s on %s adds nothing: %s on %s, held %s, already includes it.", role, t.Object, o.t.Relation[5:], o.t.Object, from), &t})
			break
		}
	}
	if last := a.of(t); p.Created.Before(a.stale) && (last == nil || last.Before(a.stale)) {
		when := "never"
		if last != nil {
			when = "last on " + last.Format("2006-01-02")
		}
		a.out = append(a.out, Finding{"unused", "warning", sub, p.Username, fmt.Sprintf("%s on %s was not used in the last %d days (%s).", role, t.Object, a.days, when), &t})
	} else if last != nil && role != authz.OwnerRole {
		if used, total := a.share(p.ID, role); total >= 5 && used*5 <= total {
			a.out = append(a.out, Finding{"overprivileged", "info", sub, p.Username, fmt.Sprintf("Uses %d of the %d permissions of %s on %s. A smaller role may do.", used, total, role, t.Object), &t})
		}
	}
}

// selfService finds ways to more access without another person.
func (a *analysis) selfService(ctx context.Context) error {
	for _, r := range a.roles {
		if r.Settings.Requestable && r.Settings.Approvals == 0 {
			level := "info"
			if authz.Administrative(r.Effective) {
				level = "critical"
			}
			a.out = append(a.out, Finding{"self_service_role", level, "role:" + r.Name, r.Name, fmt.Sprintf("Anyone can take this role for up to %d minutes without an approval.", r.Settings.MaxMinutes), nil})
		}
	}
	return nil
}

// managers finds those who decide about a group that holds more than they do.
func (a *analysis) managers(ctx context.Context) error {
	managers, err := authz.Find(ctx, a.tx, authz.Filter{Relation: "manager", Limit: 100000})
	if err != nil {
		return err
	}
	// Who is in a group is also in those around it, so its managers decide about what they hold.
	around, err := db.All[struct{ Inner, Outer string }](ctx, a.tx, `WITH RECURSIVE up(inner_id, outer_id) AS (
		SELECT object_id, object_id FROM tuples WHERE tenant_id = $1 AND object_type = 'group' AND relation = 'manager'
		UNION SELECT up.inner_id, x.object_id FROM up JOIN tuples x ON x.tenant_id = $1 AND x.subject_type = 'group' AND x.subject_id = up.outer_id AND x.object_type = 'group' AND (x.expires_at IS NULL OR x.expires_at > now()))
		SELECT inner_id AS inner, outer_id AS outer FROM up`, a.tx.Tenant)
	if err != nil {
		return err
	}
	up := map[string][]string{}
	for _, g := range around {
		up[g.Inner] = append(up[g.Inner], g.Outer)
	}
	for _, m := range managers {
		if m.Object.Type != "group" || m.Subject.Type != "user" || m.ExpiresAt != nil && m.ExpiresAt.Before(time.Now()) {
			continue
		}
		for _, t := range a.held {
			if t.Subject.Type == "group" && slices.Contains(up[m.Object.ID], t.Subject.ID) && authz.Administrative(a.roles[t.Relation[5:]].Effective) {
				a.out = append(a.out, Finding{"escalation_path", "warning", m.Subject.String(), a.who[m.Subject.ID].Username, fmt.Sprintf("Manages the group %s, which holds %s on %s, and so decides who gets it.", a.names[m.Object.ID], t.Relation[5:], t.Object), nil})
			}
		}
	}
	return nil
}

// conflicts finds who breaks a rule about roles that exclude each other.
func (a *analysis) conflicts(ctx context.Context) error {
	conflicts, err := a.s.Authz.Conflicts(ctx, a.tx)
	if err != nil {
		return err
	}
	for _, c := range conflicts {
		id := strings.TrimPrefix(c.User, "user:")
		a.out = append(a.out, Finding{"separation_of_duties", "critical", c.User, a.who[id].Username, "Holds too many roles of the rule " + c.Rule + ".", nil})
	}
	return nil
}

// contradictions finds grants that a denial cancels.
func (a *analysis) contradictions(ctx context.Context) error {
	denied, err := db.All[struct{ Relation, Object, Subject, Name string }](ctx, a.tx, `SELECT g.relation, g.object_type || ':' || g.object_id AS object, g.subject_type || ':' || g.subject_id AS subject, coalesce(u.username, '') AS name
		FROM tuples d JOIN tuples g ON g.tenant_id = d.tenant_id AND g.object_type = d.object_type AND g.object_id = d.object_id AND g.subject_type = d.subject_type AND g.subject_id = d.subject_id AND g.subject_rel = d.subject_rel
		LEFT JOIN users u ON u.tenant_id = g.tenant_id AND u.id::text = g.subject_id AND g.subject_type = 'user'
		WHERE d.tenant_id = $1 AND d.relation = 'denied' AND split_part(g.relation, '.', 1) NOT IN ('denied', 'parent') LIMIT 1000`, a.tx.Tenant)
	if err != nil {
		return err
	}
	for _, d := range denied {
		a.out = append(a.out, Finding{"contradiction", "info", d.Subject, d.Name, fmt.Sprintf("Is %s of %s and also denied there. The denial wins.", d.Relation, d.Object), nil})
	}
	return nil
}

// models finds what a newer model would not accept any more. It stays stored, so that one can go back.
func (a *analysis) models(ctx context.Context) error {
	apps, err := authz.Apps(ctx, a.tx)
	if err != nil {
		return err
	}
	for _, app := range apps {
		set, err := a.s.Authz.Active(ctx, a.tx, app)
		if err != nil {
			return err
		}
		if a.known[app.Slug] = set; set == nil {
			continue
		}
		n, some, err := a.s.Authz.Misfits(ctx, a.tx, set)
		if err != nil {
			return err
		}
		if n > 0 {
			a.out = append(a.out, Finding{"outdated_relationships", "warning", "application:" + app.ID.String(), app.Name, fmt.Sprintf("%d relationships do not fit the model of today, such as %s. They still count wherever the model knows the relation.", n, some[0]), nil})
		}
	}
	return nil
}

// programs finds clients that nobody uses, which can be stolen all the same. Until the use is recorded for long enough, nothing is said.
func (a *analysis) programs(ctx context.Context) error {
	type program struct {
		ID, Name, App string
		Used          time.Time
		Secret        *time.Time // the oldest one that never ends
	}
	programs, err := db.All[program](ctx, a.tx, `SELECT c.id, coalesce(c.settings->>'client_name', '') AS name, a.name AS app, greatest(c.created_at, c.last_used_at, (SELECT at FROM schema_migrations WHERE version = 19)) AS used,
		(SELECT min((s->>'created_at')::timestamptz) FROM jsonb_array_elements(c.secrets) s WHERE s->>'expires_at' IS NULL) AS secret
		FROM clients c JOIN applications a ON a.tenant_id = c.tenant_id AND a.id = c.app_id WHERE c.tenant_id = $1 AND c.enabled AND c.id !~ '^https?://' ORDER BY c.id`, a.tx.Tenant)
	if err != nil {
		return err
	}
	for _, p := range programs {
		if p.Used.Before(a.stale) {
			a.out = append(a.out, Finding{"unused_client", "warning", "client:" + p.ID, p.Name, fmt.Sprintf("The client of %s was not used in the last %d days.", p.App, a.days), nil})
		} else if p.Secret != nil && p.Secret.Before(time.Now().AddDate(-1, 0, 0)) {
			a.out = append(a.out, Finding{"old_secret", "info", "client:" + p.ID, p.Name, fmt.Sprintf("The client of %s has a secret from %s that never ends.", p.App, p.Secret.Format("2006-01-02")), nil})
		}
	}
	return nil
}

// waiting finds permissions that wait for what they name: an application that is made later with the same key would meet it.
// It comes after models, which knows the applications.
func (a *analysis) waiting(ctx context.Context) error {
	for _, r := range a.roles {
		for _, p := range r.Permissions {
			typ, act, _ := strings.Cut(p, ":")
			slug, kind, ok := strings.Cut(typ, ".")
			if set, there := a.known[slug]; ok && !there {
				a.out = append(a.out, Finding{"waiting_permission", "warning", "role:" + r.Name, r.Name, fmt.Sprintf("Contains %s, but there is no application “%s”. Whoever holds the role would have this in an application that gets the key later.", p, slug), nil})
			} else if ok && set != nil && kind != "*" {
				t, there := set.Model.Types[kind]
				if _, has := t.Actions[act]; there && (has || act == "*") {
					continue
				}
				a.out = append(a.out, Finding{"waiting_permission", "info", "role:" + r.Name, r.Name, fmt.Sprintf("Contains %s, which the active version of the application does not know.", p), nil})
			}
		}
	}
	return nil
}

// share counts the permissions of a role that a user has used. Wildcards cannot be counted.
func (u *usageMap) share(user, role string) (used, total int) {
	for _, p := range u.roles[role].Effective {
		if strings.HasSuffix(p, ":*") {
			return 0, 0
		}
		total++
		if slices.ContainsFunc(u.by[user], func(r usageRow) bool { return authz.Covers([]string{p}, r.Type, r.Action) }) {
			used++
		}
	}
	return used, total
}

// contains reports whether one role gives everything another does.
func contains(a, b []string) bool {
	return !slices.ContainsFunc(b, func(p string) bool { t, act, _ := strings.Cut(p, ":"); return !authz.Covers(a, t, act) })
}

// Edge is a relationship in the access graph.
type Edge struct {
	authz.Tuple
	Depth int `json:"depth"`
}

// Graph returns the relationships around an object or subject: up shows what a subject reaches,
// down shows who reaches an object. more says that there are others beyond the limit or deeper.
func Graph(ctx context.Context, tx *db.Tx, start authz.Ref, up bool, limit int) (edges []Edge, more bool, err error) {
	from, to := "x.object_type = g.t AND x.object_id = g.i", "x.subject_type, x.subject_id"
	if up {
		from, to = "x.subject_type = g.t AND x.subject_id = g.i", "x.object_type, x.object_id"
	}
	const depth = 8
	type row struct {
		Ot, Oi, Rel, St, Si, Sr, Source string
		Expires                         *time.Time
		Depth                           int
	}
	rows, err := db.All[row](ctx, tx, `WITH RECURSIVE g(t, i, d) AS (SELECT $2::text, $3::text, 0
			UNION SELECT `+to+`, g.d + 1 FROM g JOIN tuples x ON x.tenant_id = $1 AND `+from+` AND (x.expires_at IS NULL OR x.expires_at > now()) WHERE g.d < $5),
		n AS (SELECT t, i, min(d) AS d FROM g GROUP BY t, i LIMIT 2000)
		SELECT x.object_type AS ot, x.object_id AS oi, x.relation AS rel, x.subject_type AS st, x.subject_id AS si, x.subject_rel AS sr, x.source, x.expires_at AS expires, g.d AS depth
		FROM n g JOIN tuples x ON x.tenant_id = $1 AND `+from+` AND (x.expires_at IS NULL OR x.expires_at > now()) ORDER BY g.d, 1, 2, 3, 4, 5 LIMIT $4`, tx.Tenant, start.Type, start.ID, limit+1, depth)
	if err != nil {
		return nil, false, err
	}
	more = len(rows) > limit || len(rows) > 0 && rows[len(rows)-1].Depth == depth
	rows = rows[:min(limit, len(rows))]
	out := make([]Edge, len(rows))
	for i, r := range rows {
		out[i] = Edge{authz.Tuple{Object: authz.Ref{Type: r.Ot, ID: r.Oi}, Relation: r.Rel, Subject: authz.Node{Ref: authz.Ref{Type: r.St, ID: r.Si}, Rel: r.Sr}, ExpiresAt: r.Expires, Source: r.Source}, r.Depth}
	}
	return out, more, nil
}

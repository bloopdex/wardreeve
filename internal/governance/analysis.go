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

// Analyze looks for access that is unused, doubled, contradictory or easy to widen.
func (s *Service) Analyze(ctx context.Context, tx *db.Tx, staleDays int) ([]Finding, error) {
	if staleDays <= 0 {
		staleDays = 90
	}
	stale := time.Now().Add(-time.Duration(staleDays) * 24 * time.Hour)
	out := []Finding{}
	u, err := usage(ctx, tx)
	if err != nil {
		return nil, err
	}
	people, err := db.All[person](ctx, tx, `SELECT id::text, username, kind, `+db.Status+` AS status, last_login_at AS last_login, created_at AS created FROM users WHERE tenant_id = $1`, tx.Tenant)
	if err != nil {
		return nil, err
	}
	who := map[string]person{}
	for _, p := range people {
		who[p.ID] = p
	}
	groups, err := db.All[struct{ ID, Name string }](ctx, tx, `SELECT id::text, name FROM groups WHERE tenant_id = $1`, tx.Tenant)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, g := range groups {
		names[g.ID] = g.Name
	}
	all, err := authz.Find(ctx, tx, authz.Filter{Relation: "role.*", Limit: 100000})
	if err != nil {
		return nil, err
	}
	if len(all) == 100000 {
		out = append(out, Finding{Kind: "incomplete", Level: "warning", Detail: "More than 100000 role assignments: this analysis looked at a part of them."})
	}
	all = slices.DeleteFunc(all, func(t authz.Tuple) bool { return t.ExpiresAt != nil && t.ExpiresAt.Before(time.Now()) })

	// What each person holds, with the way it came.
	type holding struct {
		t   authz.Tuple
		via string // empty: directly
	}
	has := map[string][]holding{}
	for _, t := range all {
		if t.Subject.Type == "user" {
			has[t.Subject.ID] = append(has[t.Subject.ID], holding{t, ""})
			continue
		}
		ms, ok := u.members[t.Subject.ID]
		if !ok {
			if ms, err = s.members(ctx, tx, t.Subject); err != nil {
				return nil, err
			}
			u.members[t.Subject.ID] = ms
		}
		if len(ms) == 0 {
			out = append(out, Finding{"empty_group", "info", t.Subject.String(), names[t.Subject.ID], fmt.Sprintf("The group holds %s on %s but has no members.", t.Relation[5:], t.Object), &t})
		}
		for _, m := range ms {
			has[m] = append(has[m], holding{t, names[t.Subject.ID]})
		}
	}
	for id, hs := range has {
		p, ok := who[id]
		if !ok {
			continue
		}
		sub := "user:" + id
		for _, h := range hs {
			role := h.t.Relation[5:]
			if h.via == "" {
				if p.Status == "suspended" {
					out = append(out, Finding{"suspended_with_access", "info", sub, p.Username, fmt.Sprintf("Suspended, but still holds %s on %s. It would count again when the account is reactivated.", role, h.t.Object), &h.t})
				}
				for _, o := range hs {
					wider := o.t.Object == h.t.Object || o.t.Object.Type == "tenant"
					if o.t.String() != h.t.String() && wider && (o.t.ExpiresAt == nil) && contains(u.roles[o.t.Relation[5:]].Effective, u.roles[role].Effective) &&
						(o.via != "" || !contains(u.roles[role].Effective, u.roles[o.t.Relation[5:]].Effective) || o.t.Object != h.t.Object || o.t.Relation < h.t.Relation) {
						from := "directly"
						if o.via != "" {
							from = "through " + o.via
						}
						out = append(out, Finding{"redundant", "info", sub, p.Username, fmt.Sprintf("%s on %s adds nothing: %s on %s, held %s, already includes it.", role, h.t.Object, o.t.Relation[5:], o.t.Object, from), &h.t})
						break
					}
				}
				if last := u.of(h.t); p.Created.Before(stale) && (last == nil || last.Before(stale)) {
					when := "never"
					if last != nil {
						when = "last on " + last.Format("2006-01-02")
					}
					out = append(out, Finding{"unused", "warning", sub, p.Username, fmt.Sprintf("%s on %s was not used in the last %d days (%s).", role, h.t.Object, staleDays, when), &h.t})
				} else if last != nil && role != authz.OwnerRole {
					if used, total := u.share(id, role); total >= 5 && used*5 <= total {
						out = append(out, Finding{"overprivileged", "info", sub, p.Username, fmt.Sprintf("Uses %d of the %d permissions of %s on %s. A smaller role may do.", used, total, role, h.t.Object), &h.t})
					}
				}
			}
			if h.via != "" && slices.Contains(u.roles[role].Effective, "*:*") {
				out = append(out, Finding{"indirect_owner", "warning", sub, p.Username, "Holds full control of the tenant through the group " + h.via + ".", nil})
			}
		}
		if p.Kind == "human" && p.Status == "active" && p.Created.Before(stale) && (p.LastLogin == nil || p.LastLogin.Before(stale)) {
			out = append(out, Finding{"dormant", "warning", sub, p.Username, fmt.Sprintf("Has roles but did not sign in for %d days.", staleDays), nil})
		}
	}

	// Ways to more access without another person.
	for _, r := range u.roles {
		if r.Settings.Requestable && r.Settings.Approvals == 0 {
			level := "info"
			if authz.Administrative(r.Effective) {
				level = "critical"
			}
			out = append(out, Finding{"self_service_role", level, "role:" + r.Name, r.Name, fmt.Sprintf("Anyone can take this role for up to %d minutes without an approval.", r.Settings.MaxMinutes), nil})
		}
	}
	managers, err := authz.Find(ctx, tx, authz.Filter{Relation: "manager", Limit: 100000})
	if err != nil {
		return nil, err
	}
	// Who is in a group is also in those around it, so its managers decide about what they hold.
	around, err := db.All[struct{ Inner, Outer string }](ctx, tx, `WITH RECURSIVE up(inner_id, outer_id) AS (
		SELECT object_id, object_id FROM tuples WHERE tenant_id = $1 AND object_type = 'group' AND relation = 'manager'
		UNION SELECT up.inner_id, x.object_id FROM up JOIN tuples x ON x.tenant_id = $1 AND x.subject_type = 'group' AND x.subject_id = up.outer_id AND x.object_type = 'group' AND (x.expires_at IS NULL OR x.expires_at > now()))
		SELECT inner_id AS inner, outer_id AS outer FROM up`, tx.Tenant)
	if err != nil {
		return nil, err
	}
	up := map[string][]string{}
	for _, a := range around {
		up[a.Inner] = append(up[a.Inner], a.Outer)
	}
	for _, m := range managers {
		if m.Object.Type != "group" || m.Subject.Type != "user" || m.ExpiresAt != nil && m.ExpiresAt.Before(time.Now()) {
			continue
		}
		for _, t := range all {
			if t.Subject.Type == "group" && slices.Contains(up[m.Object.ID], t.Subject.ID) && authz.Administrative(u.roles[t.Relation[5:]].Effective) {
				out = append(out, Finding{"escalation_path", "warning", m.Subject.String(), who[m.Subject.ID].Username, fmt.Sprintf("Manages the group %s, which holds %s on %s, and so decides who gets it.", names[m.Object.ID], t.Relation[5:], t.Object), nil})
			}
		}
	}

	// Rules that someone breaks, and grants that a denial cancels.
	conflicts, err := s.Authz.Conflicts(ctx, tx)
	if err != nil {
		return nil, err
	}
	for _, c := range conflicts {
		id := strings.TrimPrefix(c.User, "user:")
		out = append(out, Finding{"separation_of_duties", "critical", c.User, who[id].Username, "Holds too many roles of the rule " + c.Rule + ".", nil})
	}
	denied, err := db.All[struct{ Relation, Object, Subject, Name string }](ctx, tx, `SELECT g.relation, g.object_type || ':' || g.object_id AS object, g.subject_type || ':' || g.subject_id AS subject, coalesce(u.username, '') AS name
		FROM tuples d JOIN tuples g ON g.tenant_id = d.tenant_id AND g.object_type = d.object_type AND g.object_id = d.object_id AND g.subject_type = d.subject_type AND g.subject_id = d.subject_id AND g.subject_rel = d.subject_rel
		LEFT JOIN users u ON u.tenant_id = g.tenant_id AND u.id::text = g.subject_id AND g.subject_type = 'user'
		WHERE d.tenant_id = $1 AND d.relation = 'denied' AND g.relation <> 'denied' AND g.relation <> 'parent' LIMIT 1000`, tx.Tenant)
	if err != nil {
		return nil, err
	}
	for _, d := range denied {
		out = append(out, Finding{"contradiction", "info", d.Subject, d.Name, fmt.Sprintf("Is %s of %s and also denied there. The denial wins.", d.Relation, d.Object), nil})
	}
	// What a newer model would not accept any more. It stays stored, so that one can go back.
	apps, err := authz.Apps(ctx, tx)
	if err != nil {
		return nil, err
	}
	known := map[string]*authz.Set{}
	for _, a := range apps {
		set, err := s.Authz.Active(ctx, tx, a)
		if err != nil {
			return nil, err
		}
		if known[a.Slug] = set; set == nil {
			continue
		}
		n, some, err := s.Authz.Misfits(ctx, tx, set)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			out = append(out, Finding{"outdated_relationships", "warning", "application:" + a.ID.String(), a.Name, fmt.Sprintf("%d relationships do not fit the model of today, such as %s. They still count wherever the model knows the relation.", n, some[0]), nil})
		}
	}
	// Programs: what nobody uses can be stolen all the same. Until the use is recorded for long enough, nothing is said.
	type program struct {
		ID, Name, App string
		Used          time.Time
		Secret        *time.Time // the oldest one that never ends
	}
	programs, err := db.All[program](ctx, tx, `SELECT c.id, coalesce(c.settings->>'client_name', '') AS name, a.name AS app, greatest(c.created_at, c.last_used_at, (SELECT at FROM schema_migrations WHERE version = 19)) AS used,
		(SELECT min((s->>'created_at')::timestamptz) FROM jsonb_array_elements(c.secrets) s WHERE s->>'expires_at' IS NULL) AS secret
		FROM clients c JOIN applications a ON a.tenant_id = c.tenant_id AND a.id = c.app_id WHERE c.tenant_id = $1 AND c.enabled AND c.id !~ '^https?://' ORDER BY c.id`, tx.Tenant)
	if err != nil {
		return nil, err
	}
	for _, p := range programs {
		if p.Used.Before(stale) {
			out = append(out, Finding{"unused_client", "warning", "client:" + p.ID, p.Name, fmt.Sprintf("The client of %s was not used in the last %d days.", p.App, staleDays), nil})
		} else if p.Secret != nil && p.Secret.Before(time.Now().AddDate(-1, 0, 0)) {
			out = append(out, Finding{"old_secret", "info", "client:" + p.ID, p.Name, fmt.Sprintf("The client of %s has a secret from %s that never ends.", p.App, p.Secret.Format("2006-01-02")), nil})
		}
	}
	// A permission waits for what it names: an application that is made later with the same key would meet it.
	for _, r := range u.roles {
		for _, p := range r.Permissions {
			typ, act, _ := strings.Cut(p, ":")
			slug, kind, ok := strings.Cut(typ, ".")
			if set, there := known[slug]; ok && !there {
				out = append(out, Finding{"waiting_permission", "warning", "role:" + r.Name, r.Name, fmt.Sprintf("Contains %s, but there is no application “%s”. Whoever holds the role would have this in an application that gets the key later.", p, slug), nil})
			} else if ok && set != nil && kind != "*" {
				t, there := set.Model.Types[kind]
				if _, has := t.Actions[act]; there && (has || act == "*") {
					continue
				}
				out = append(out, Finding{"waiting_permission", "info", "role:" + r.Name, r.Name, fmt.Sprintf("Contains %s, which the active version of the application does not know.", p), nil})
			}
		}
	}
	order := map[string]int{"critical": 0, "warning": 1, "info": 2}
	slices.SortFunc(out, func(a, b Finding) int {
		if order[a.Level] != order[b.Level] {
			return order[a.Level] - order[b.Level]
		}
		return strings.Compare(a.Kind+a.Subject+a.Detail, b.Kind+b.Subject+b.Detail)
	})
	return out, nil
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

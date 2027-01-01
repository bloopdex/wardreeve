package authz

import (
	"context"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/google/uuid"
)

// Management lists the permissions over Wardreeve's own objects. Applications define theirs in models.
var Management = map[string]map[string]string{
	"tenant": {
		"read": "See the tenant, its applications and its roles", "settings.write": "Change settings, domains and branding",
		"users.read": "See users", "users.write": "Create, change, suspend and delete users and reset their credentials",
		"users.attributes": "Change the attributes of users, which policies can read: this can give access",
		"groups.read":      "See groups", "groups.write": "Create, change and delete groups",
		"access.read": "See who has which access, and analyse it", "access.write": "Assign and remove roles", "roles.write": "Define roles and separation-of-duties rules",
		"applications.write": "Register and delete applications",
		"connections.read":   "See identity providers", "connections.write": "Configure identity providers",
		"keys.read": "See signing keys", "keys.write": "Rotate and revoke signing keys",
		"audit.read": "Read and verify the audit log", "webhooks.write": "Configure event delivery",
		"requests.approve": "Approve access requests", "reviews.write": "Run access reviews", "emergency.use": "Take emergency access",
		"scim": "Provision users and groups over SCIM", "export": "Export the tenant",
	},
	"application": {
		"use":  "Sign in to the application when it requires an assignment",
		"read": "See the application, its clients and policies", "write": "Change the application", "clients.write": "Manage its clients and their secrets",
		"policies.write": "Draft models and policies", "policies.approve": "Approve policy versions", "policies.publish": "Publish, activate and roll back policy versions",
		"relations.read": "Read relationships", "relations.write": "Change relationships",
		"decisions.check": "Ask for decisions about any user", "decisions.explain": "See full explanations and the decision log",
		"access.write": "Assign roles within the application", "requests.approve": "Approve access requests for the application",
	},
	"group": {
		"read": "See the group and its members", "members.write": "Add and remove members", "access.write": "Assign roles scoped to the group",
		"requests.approve": "Approve access requests for the group",
	},
}

// Role is a named set of permissions "type:action".
type Role struct {
	Name        string       `json:"name"`
	Description string       `json:"description" say:"Builtin"`
	Permissions []string     `json:"permissions"`
	Includes    []string     `json:"includes"`
	Effective   []string     `json:"effective"`
	Builtin     bool         `json:"builtin"`
	Settings    RoleSettings `json:"settings"`
}

// RoleSettings say what the role is called and how the role can be requested (just-in-time access).
type RoleSettings struct {
	Title       string `json:"title,omitempty"` // what people see instead of the name
	Requestable bool   `json:"requestable,omitempty"`
	Approvals   int    `json:"approvals,omitempty"`
	MaxMinutes  int    `json:"max_minutes,omitempty"`
	Emergency   bool   `json:"emergency,omitempty"` // may be taken at once with emergency.use, and is reviewed afterwards
}

// BuiltinRoles are created with every tenant and cannot be changed.
var BuiltinRoles = []Role{
	{Name: OwnerRole, Description: "Everything in the tenant", Permissions: []string{"*:*"}},
	{Name: "admin", Description: "Everything except access to application data", Permissions: []string{"tenant:*", "application:*", "group:*"}},
	{Name: "user_admin", Description: "Users, groups and their roles", Permissions: []string{"tenant:read", "tenant:users.read", "tenant:users.write", "tenant:users.attributes", "tenant:groups.read", "tenant:groups.write", "tenant:access.read", "tenant:access.write", "group:*"}},
	{Name: "auditor", Description: "Read everything, change nothing", Permissions: []string{"tenant:read", "tenant:users.read", "tenant:groups.read", "tenant:access.read", "tenant:connections.read", "tenant:keys.read", "tenant:audit.read", "application:read", "application:relations.read", "application:decisions.explain", "group:read"}},
	{Name: "app_admin", Description: "Run applications, including their policies", Permissions: []string{"application:*"}},
	{Name: "app_user", Description: "Sign in to an application that requires an assignment", Permissions: []string{"application:use"}},
	{Name: "approver", Description: "Approve access requests", Permissions: []string{"tenant:requests.approve", "application:requests.approve", "group:requests.approve"}},
	{Name: "group_admin", Description: "Manage the members of a group", Permissions: []string{"group:read", "group:members.write"}},
}

const roleColumns = `name, description, permissions, includes, effective, builtin, settings`

var roleRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

// Roles lists all roles by name.
func Roles(ctx context.Context, tx *db.Tx) ([]Role, error) {
	return db.All[Role](ctx, tx, `SELECT `+roleColumns+` FROM roles WHERE tenant_id = $1 ORDER BY name`, tx.Tenant)
}

// GetRole reads one role.
func GetRole(ctx context.Context, tx *db.Tx, name string) (Role, error) {
	return db.One[Role](ctx, tx, `SELECT `+roleColumns+` FROM roles WHERE tenant_id = $1 AND name = $2`, tx.Tenant, name)
}

// CreateBuiltinRoles is called once for a new tenant.
func CreateBuiltinRoles(ctx context.Context, tx *db.Tx) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	for _, r := range BuiltinRoles {
		if _, err := tx.Exec(ctx, `INSERT INTO roles (tenant_id, name, description, permissions, effective, builtin) VALUES ($1,$2,$3,$4,$4,true)`,
			tx.Tenant, r.Name, r.Description, r.Permissions); err != nil {
			return err
		}
		if err := tx.Change(ctx, "role", map[string]any{"name": r.Name, "effective": r.Permissions}); err != nil {
			return err
		}
	}
	return nil
}

// PutRole creates or replaces a role and recomputes every role that includes it.
func (e *Engine) PutRole(ctx context.Context, tx *db.Tx, r Role) error {
	if !roleRE.MatchString(r.Name) {
		return invalid("role name %q is not valid: use lower-case letters, digits, '_' and '-'", r.Name)
	}
	if len(r.Permissions)+len(r.Includes) == 0 || len(r.Permissions) > 1000 {
		return invalid("a role has between 1 and 1000 permissions, or includes other roles")
	}
	for _, p := range r.Permissions {
		if !permRE.MatchString(p) {
			return invalid("permission %q is not of the form type:action", p)
		}
		typ, act, _ := strings.Cut(p, ":")
		if m, ok := Management[typ]; ok && act != "*" && m[act] == "" {
			return invalid("%s has no permission %q", typ, act)
		} else if !ok && !strings.Contains(typ, ".") && typ != "*" {
			return invalid("%q is not a type; types of an application are written app.type", typ)
		}
	}
	if (r.Settings.Requestable || r.Settings.Emergency) && (r.Settings.MaxMinutes < 1 || r.Settings.MaxMinutes > 60*24*365) || r.Settings.Approvals < 0 || r.Settings.Approvals > 10 {
		return invalid("a role that can be requested needs max_minutes of at most a year, and at most 10 approvals")
	}
	if r.Settings.Title = strings.TrimSpace(r.Settings.Title); len(r.Settings.Title) > 100 || strings.ContainsFunc(r.Settings.Title, func(c rune) bool { return c < ' ' || c == 0x7f }) {
		return invalid("the title of a role has at most 100 bytes and no control characters")
	}
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	list, err := Roles(ctx, tx)
	if err != nil {
		return err
	}
	all := map[string]Role{}
	for _, x := range list {
		all[x.Name] = x
	}
	if all[r.Name].Builtin {
		return invalid("%s is a built-in role", r.Name)
	}
	before, rules := all[r.Name].Effective, all[r.Name].Settings
	r.Permissions, r.Includes = uniq(append([]string{}, r.Permissions...)), uniq(append([]string{}, r.Includes...))
	all[r.Name] = r
	for _, i := range r.Includes {
		if _, ok := all[i]; !ok || i == OwnerRole {
			return invalid("role %q does not exist or cannot be included", i)
		}
	}
	changed := map[string][]string{}
	for name, x := range all {
		eff, cycle := expand(all, name)
		if cycle {
			return invalid("role %q would include itself", name)
		}
		if !slices.Equal(eff, x.Effective) || name == r.Name {
			changed[name] = eff
		}
	}
	// Widening a role hands its new permissions to everyone who holds it.
	added := slices.DeleteFunc(slices.Clone(changed[r.Name]), func(p string) bool { return slices.Contains(before, p) })
	rules.Title = r.Settings.Title
	if r.Settings != rules && (r.Settings.Requestable || r.Settings.Emergency) {
		added = changed[r.Name] // so does letting people take it for a while
	}
	if err := e.MayGive(ctx, tx, added, Ref{"tenant", tx.Tenant.String()}, nil); err != nil {
		return err
	}
	return e.Guarded(ctx, tx, func() error {
		if _, err := tx.Exec(ctx, `INSERT INTO roles (tenant_id, name, description, permissions, includes, effective, settings) VALUES ($1,$2,$3,$4,$5,'{}',$6)
			ON CONFLICT (tenant_id, name) DO UPDATE SET description = $3, permissions = $4, includes = $5, settings = $6`,
			tx.Tenant, r.Name, r.Description, r.Permissions, r.Includes, r.Settings); err != nil {
			return err
		}
		for _, name := range slices.Sorted(maps.Keys(changed)) {
			if _, err := tx.Exec(ctx, `UPDATE roles SET effective = $3 WHERE tenant_id = $1 AND name = $2`, tx.Tenant, name, changed[name]); err != nil {
				return err
			}
			if err := tx.Change(ctx, "role", map[string]any{"name": name, "effective": changed[name]}); err != nil {
				return err
			}
		}
		return audit.Record(ctx, tx, audit.Event{Type: "role.saved", Target: "role:" + r.Name, Data: map[string]any{"permissions": r.Permissions, "includes": r.Includes, "settings": r.Settings}})
	})
}

func expand(all map[string]Role, name string) (perms []string, cycle bool) {
	open, done := map[string]bool{}, map[string]bool{}
	var walk func(string)
	walk = func(n string) {
		if open[n] {
			cycle = true
		}
		if open[n] || done[n] {
			return
		}
		open[n] = true
		perms = append(perms, all[n].Permissions...)
		for _, i := range all[n].Includes {
			walk(i)
		}
		open[n], done[n] = false, true
	}
	walk(name)
	return uniq(perms), cycle
}

// DeleteRole removes a role nobody holds.
func (e *Engine) DeleteRole(ctx context.Context, tx *db.Tx, name string) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	list, err := Roles(ctx, tx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list, func(r Role) bool { return r.Name == name })
	if i < 0 {
		return db.ErrNotFound
	}
	if list[i].Builtin {
		return invalid("%s is a built-in role", name)
	}
	for _, r := range list {
		if slices.Contains(r.Includes, name) {
			return invalid("role %s includes %s", r.Name, name)
		}
	}
	held, err := Find(ctx, tx, Filter{Relation: "role." + name, Limit: 1})
	if err != nil {
		return err
	}
	if len(held) > 0 {
		return invalid("%s is still assigned: %s", name, held[0])
	}
	if _, err := tx.Exec(ctx, `DELETE FROM roles WHERE tenant_id = $1 AND name = $2`, tx.Tenant, name); err != nil {
		return err
	}
	if err := tx.Change(ctx, "role", map[string]any{"name": name, "effective": nil}); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "role.deleted", Target: "role:" + name})
}

// Assignment gives a role to a user or to the members of a group, on a scope and everything in it.
type Assignment struct {
	Role      string     `json:"role"`
	Scope     Ref        `json:"scope"`
	Subject   Node       `json:"subject"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Source    string     `json:"source,omitempty"`
}

func (a Assignment) tuple() Tuple {
	return Tuple{Object: a.Scope, Relation: "role." + a.Role, Subject: a.Subject, ExpiresAt: a.ExpiresAt, Source: a.Source}
}

// reach tells how far a change to one relationship reaches: to the end of what there is or of what is added, whichever is
// later; nil if that has no end. What the caller says about the end of something they take away does not count.
func reach(ctx context.Context, tx *db.Tx, t Tuple, add bool) (*time.Time, error) {
	at, err := db.Column[*time.Time](ctx, tx, `SELECT expires_at FROM tuples WHERE tenant_id = $1 AND object_type = $2 AND object_id = $3 AND relation = $4 AND subject_type = $5 AND subject_id = $6 AND subject_rel = $7`,
		tx.Tenant, t.Object.Type, t.Object.ID, t.Relation, t.Subject.Type, t.Subject.ID, t.Subject.Rel)
	switch {
	case err != nil || len(at) == 0 && !add:
		return nil, err
	case len(at) == 0 || add && at[0] != nil && (t.ExpiresAt == nil || t.ExpiresAt.After(*at[0])):
		return t.ExpiresAt, nil
	}
	return at[0], nil
}

// Assign and Unassign change role assignments. The caller has checked the actor's permission to
// assign on the scope; that the actor holds what it gives is checked here.
func (e *Engine) Assign(ctx context.Context, tx *db.Tx, a Assignment) error {
	return e.assign(ctx, tx, a, true)
}

func (e *Engine) Unassign(ctx context.Context, tx *db.Tx, a Assignment) error {
	return e.assign(ctx, tx, a, false)
}

func (e *Engine) assign(ctx context.Context, tx *db.Tx, a Assignment, add bool) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	role, err := GetRole(ctx, tx, a.Role)
	if errors.Is(err, db.ErrNotFound) {
		return invalid("role %q does not exist", a.Role)
	} else if err != nil {
		return err
	}
	t := a.tuple()
	if add {
		if err := a.Scope.check(); err != nil {
			return Invalid{err.Error()}
		}
		if !(a.Subject.Type == "user" && a.Subject.Rel == "" && a.Subject.ID != "*") && !(a.Subject.Type == "group" && a.Subject.Rel == "member") {
			return invalid("a role is assigned to a user or to group#member")
		}
		if a.Role == OwnerRole && a.Scope.Type != "tenant" {
			return invalid("the owner role applies to the whole tenant")
		}
		if t.ExpiresAt != nil && !t.ExpiresAt.After(time.Now()) {
			return invalid("expires_at is in the past")
		}
		for _, r := range []Ref{a.Scope, a.Subject.Ref} {
			if !strings.Contains(r.Type, ".") {
				if _, err := uuid.Parse(r.ID); err != nil {
					return invalid("%s does not exist", r)
				}
			}
		}
		if err := e.exists(ctx, tx, t); err != nil {
			return err
		}
	}
	until, err := reach(ctx, tx, t, add)
	if err != nil {
		return err
	}
	if err := e.MayGive(ctx, tx, role.Effective, a.Scope, until); err != nil {
		return err
	}
	event := "role.assigned"
	err = e.Guarded(ctx, tx, func() error {
		if add {
			return put(ctx, tx, []Tuple{t})
		}
		event = "role.unassigned"
		return drop(ctx, tx, []Tuple{t})
	})
	if err != nil {
		return err
	}
	data := map[string]any{"role": a.Role, "scope": a.Scope.String()}
	if a.ExpiresAt != nil {
		data["expires_at"] = a.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if a.Source != "" {
		data["source"] = a.Source
	}
	return audit.Record(ctx, tx, audit.Event{Type: event, Target: a.Subject.String(), Data: data})
}

type systemKey struct{}

// AsSystem marks work that Wardreeve does by itself or that an operator does on the server's command
// line. Without it, and without an actor, nothing can be granted.
func AsSystem(ctx context.Context) context.Context { return context.WithValue(ctx, systemKey{}, true) }

func covers(held, wanted string) bool {
	ht, ha, _ := strings.Cut(held, ":")
	wt, wa, _ := strings.Cut(wanted, ":")
	if ha != "*" && ha != wa {
		return false
	}
	if app, ok := strings.CutSuffix(ht, ".*"); ok {
		return strings.HasPrefix(wt, app+".")
	}
	return ht == "*" || ht == wt
}

// Covers reports whether a list of permissions gives an action on a type.
func Covers(held []string, typ, action string) bool {
	return slices.ContainsFunc(held, func(h string) bool { return covers(h, typ+":"+action) })
}

// Administrative reports whether permissions reach into Wardreeve itself.
func Administrative(perms []string) bool {
	return slices.ContainsFunc(perms, func(p string) bool {
		typ, _, _ := strings.Cut(p, ":")
		return typ == "*" || Management[typ] != nil && p != "application:use"
	})
}

// MayGive checks that the actor holds every permission on the scope for at least as long as it is
// given. Authority that ends cannot be turned into authority that lasts.
func (e *Engine) MayGive(ctx context.Context, tx *db.Tx, perms []string, scope Ref, until *time.Time) error {
	if ctx.Value(systemKey{}) != nil || len(perms) == 0 {
		return nil
	}
	actor, ok := strings.CutPrefix(audit.Actor(ctx), "user:")
	if !ok {
		return ErrEscalation
	}
	if until == nil {
		until = &forever
	}
	w := want{principal: actor, resource: scope, implicit: []Ref{{"tenant", tx.Tenant.String()}}, until: until}
	if app, _, ok := strings.Cut(scope.Type, "."); ok {
		id, err := db.Column[uuid.UUID](ctx, tx, `SELECT id FROM applications WHERE tenant_id = $1 AND slug = $2`, tx.Tenant, app)
		if err != nil {
			return err
		}
		if len(id) == 0 {
			return invalid("%s does not exist", scope)
		}
		w.implicit = append(w.implicit, Ref{"application", id[0].String()})
	}
	fs, err := load(ctx, tx, []want{w})
	if err != nil {
		return err
	}
	if fs[0].principal == nil || fs[0].principal.Status != "active" || fs[0].overflow != "" {
		return ErrEscalation
	}
	for _, p := range perms {
		if !slices.ContainsFunc(slices.Collect(maps.Values(fs[0].roles)), func(held []string) bool {
			return slices.ContainsFunc(held, func(h string) bool { return covers(h, p) })
		}) {
			return ErrEscalation
		}
	}
	return nil
}

// MayOwn checks that the actor could do anything in the tenant. Whoever decides which outside
// provider speaks for existing accounts could otherwise take them over.
func (e *Engine) MayOwn(ctx context.Context, tx *db.Tx) error {
	return e.MayGive(ctx, tx, []string{"*:*"}, Ref{"tenant", tx.Tenant.String()}, nil)
}

// Grant is a role that something holds, and where.
type Grant struct {
	Role      string
	Scope     Ref
	Effective []string
}

// Grants lists the roles a user or a set such as group#member holds, directly and through groups.
func Grants(ctx context.Context, tx *db.Tx, n Node) ([]Grant, error) {
	rows, err := db.All[struct {
		Role      string
		Type      string
		ID        string
		Effective []string
	}](ctx, tx, `WITH RECURSIVE mem(t, i, r) AS (
			SELECT $2::text, $3::text, $4::text
			UNION
			SELECT n.* FROM mem CROSS JOIN LATERAL (
				SELECT x.object_type, x.object_id, x.relation FROM tuples x WHERE x.tenant_id = $1 AND x.subject_type = mem.t AND x.subject_id = mem.i
					AND x.subject_rel = mem.r AND x.object_type = 'group' AND x.relation IN ('member','manager') AND (x.expires_at IS NULL OR x.expires_at > now())
				UNION ALL SELECT mem.t, mem.i, 'member' WHERE mem.t = 'group' AND mem.r = 'manager') n)
		SELECT DISTINCT ro.name AS role, x.object_type AS type, x.object_id AS id, ro.effective FROM mem JOIN tuples x ON x.tenant_id = $1
			AND x.subject_type = mem.t AND x.subject_id = mem.i AND x.subject_rel = mem.r AND (x.expires_at IS NULL OR x.expires_at > now())
		JOIN roles ro ON ro.tenant_id = $1 AND x.relation = 'role.' || ro.name`, tx.Tenant, n.Type, n.ID, n.Rel)
	if err != nil {
		return nil, err
	}
	out := make([]Grant, len(rows))
	for i, r := range rows {
		out[i] = Grant{r.Role, Ref{r.Type, r.ID}, r.Effective}
	}
	return out, nil
}

// MayPass checks that the actor holds everything that joining the set, or being the user, gives.
func (e *Engine) MayPass(ctx context.Context, tx *db.Tx, n Node, until *time.Time) error {
	gs, err := Grants(ctx, tx, n)
	if err != nil {
		return err
	}
	for _, g := range gs {
		if err := e.MayGive(ctx, tx, g.Effective, g.Scope, until); err != nil {
			return err
		}
	}
	return nil
}

// MayControl checks that the actor may take over a user: reset credentials, change the address
// that recovery uses, or act as them. It must hold everything the user holds.
func (e *Engine) MayControl(ctx context.Context, tx *db.Tx, user uuid.UUID) error {
	if audit.Actor(ctx) == "user:"+user.String() {
		return nil
	}
	return e.MayPass(ctx, tx, Node{Ref{"user", user.String()}, ""}, nil)
}

// MayStop checks that the actor may suspend or delete a user. That gives nobody anything, so
// unlike taking over it only needs the administrative authority the user holds: otherwise helpers
// could switch off administrators, or nobody could switch off people with rights in applications.
func (e *Engine) MayStop(ctx context.Context, tx *db.Tx, user uuid.UUID) error {
	gs, err := Grants(ctx, tx, Node{Ref{"user", user.String()}, ""})
	if err != nil {
		return err
	}
	for _, g := range gs {
		admin := slices.DeleteFunc(slices.Clone(g.Effective), func(p string) bool { return !Administrative([]string{p}) })
		if err := e.MayGive(ctx, tx, admin, g.Scope, nil); err != nil {
			return err
		}
	}
	return nil
}

// SoDRule limits how many of the listed roles one person may hold, on any scope.
type SoDRule struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name"`
	Roles   []string  `json:"roles"`
	MaxHeld int       `json:"max_held"`
}

// SoDRules lists the separation-of-duties rules.
func SoDRules(ctx context.Context, tx *db.Tx) ([]SoDRule, error) {
	return db.All[SoDRule](ctx, tx, `SELECT id, name, roles, max_held FROM sod_rules WHERE tenant_id = $1 ORDER BY name`, tx.Tenant)
}

// AddSoDRule adds a rule. Existing violations must be cleared first.
func (e *Engine) AddSoDRule(ctx context.Context, tx *db.Tx, r SoDRule) (uuid.UUID, error) {
	r.Roles = uniq(r.Roles)
	if r.Name == "" || len(r.Roles) < 2 || r.MaxHeld < 1 || r.MaxHeld >= len(r.Roles) {
		return uuid.Nil, invalid("a rule has a name, at least two roles, and max_held below their number")
	}
	if err := tx.BumpRevision(ctx); err != nil {
		return uuid.Nil, err
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM roles WHERE tenant_id = $1 AND name = ANY($2)`, tx.Tenant, r.Roles).Scan(&n); err != nil {
		return uuid.Nil, err
	}
	if n != len(r.Roles) {
		return uuid.Nil, invalid("a role of this rule does not exist")
	}
	err := e.Guarded(ctx, tx, func() error {
		return tx.QueryRow(ctx, `INSERT INTO sod_rules (tenant_id, name, roles, max_held) VALUES ($1,$2,$3,$4) RETURNING id`, tx.Tenant, r.Name, r.Roles, r.MaxHeld).Scan(&r.ID)
	})
	if err != nil {
		return uuid.Nil, err
	}
	return r.ID, audit.Record(ctx, tx, audit.Event{Type: "sod_rule.created", Target: "sod_rule:" + r.ID.String(), Data: map[string]any{"name": r.Name, "roles": r.Roles, "max_held": r.MaxHeld}})
}

// DeleteSoDRule removes a rule.
func (e *Engine) DeleteSoDRule(ctx context.Context, tx *db.Tx, id uuid.UUID) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	c, err := tx.Exec(ctx, `DELETE FROM sod_rules WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id)
	if err != nil {
		return err
	}
	if c.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return audit.Record(ctx, tx, audit.Event{Type: "sod_rule.deleted", Target: "sod_rule:" + id.String()})
}

type holder struct {
	Role string
	User string
}

// holders finds who holds the roles, through groups too. Lasting: ignore holdings that end.
func holders(ctx context.Context, tx *db.Tx, roles []string, lasting bool) ([]holder, error) {
	rel := make([]string, len(roles))
	for i, r := range roles {
		rel[i] = "role." + r
	}
	return db.All[holder](ctx, tx, holdersSQL, tx.Tenant, rel, lasting)
}

// holdersSQL says twice that it is about roles: the index on them is used only if it does.
const holdersSQL = `WITH RECURSIVE h(role, t, i, r) AS (
			SELECT relation, subject_type, subject_id, subject_rel FROM tuples WHERE tenant_id = $1 AND relation = ANY($2) AND starts_with(relation, 'role.') AND (expires_at IS NULL OR NOT $3 AND expires_at > now())
			UNION
			SELECT h.role, x.subject_type, x.subject_id, x.subject_rel FROM h JOIN tuples x ON x.tenant_id = $1 AND x.object_type = h.t AND x.object_id = h.i
				AND (x.relation = h.r OR h.t = 'group' AND h.r = 'member' AND x.relation = 'manager') AND (x.expires_at IS NULL OR NOT $3 AND x.expires_at > now()))
		SELECT DISTINCT substr(role, 6) AS role, i AS "user" FROM h WHERE t = 'user' AND r = ''`

func owners(ctx context.Context, tx *db.Tx) (int, error) {
	hs, err := holders(ctx, tx, []string{OwnerRole}, true)
	if err != nil || len(hs) == 0 {
		return 0, err
	}
	ids := make([]string, len(hs))
	for i, h := range hs {
		ids[i] = h.User
	}
	var n int
	err = tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND status = 'active' AND valid_until IS NULL AND kind = 'human'`, tx.Tenant, ids).Scan(&n)
	return n, err
}

// Guarded runs a change and then checks the rules that span the whole tenant: someone still owns
// it, and nobody holds roles that must stay apart. BumpRevision has serialized such changes, so two
// of them cannot each pass the check and break the rule together (EXP-03).
func (e *Engine) Guarded(ctx context.Context, tx *db.Tx, change func() error) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	before, err := owners(ctx, tx)
	if err != nil {
		return err
	}
	if err := change(); err != nil {
		return err
	}
	if before > 0 {
		after, err := owners(ctx, tx)
		if err != nil {
			return err
		}
		if after == 0 {
			return ErrLastOwner
		}
	}
	broken, err := e.Conflicts(ctx, tx)
	if err == nil && len(broken) > 0 {
		err = broken[0]
	}
	return err
}

// Conflicts lists who breaks a separation-of-duties rule.
func (e *Engine) Conflicts(ctx context.Context, tx *db.Tx) ([]ErrConflict, error) {
	rules, err := SoDRules(ctx, tx)
	if err != nil || len(rules) == 0 {
		return nil, err
	}
	list, err := Roles(ctx, tx)
	if err != nil {
		return nil, err
	}
	var out []ErrConflict
	all := map[string]Role{}
	for _, r := range list {
		all[r.Name] = r
	}
	for _, rule := range rules {
		// Holding a role means holding the roles it includes.
		gives := map[string][]string{}
		var names []string
		for name := range all {
			if in := intersect(included(all, name), rule.Roles); len(in) > 0 {
				gives[name] = in
				names = append(names, name)
			}
		}
		hs, err := holders(ctx, tx, names, false)
		if err != nil {
			return nil, err
		}
		has := map[string]map[string]bool{}
		for _, h := range hs {
			if has[h.User] == nil {
				has[h.User] = map[string]bool{}
			}
			for _, r := range gives[h.Role] {
				has[h.User][r] = true
			}
		}
		for user, roles := range has {
			if len(roles) > rule.MaxHeld {
				out = append(out, ErrConflict{rule.Name, "user:" + user})
			}
		}
	}
	return out, nil
}

func included(all map[string]Role, name string) []string {
	out := []string{name}
	for i := 0; i < len(out); i++ {
		for _, n := range all[out[i]].Includes {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	return out
}

func intersect(a, b []string) []string {
	return slices.DeleteFunc(slices.Clone(a), func(x string) bool { return !slices.Contains(b, x) })
}

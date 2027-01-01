package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/bloopdex/wardreeve/internal/db"
)

func TestRequestsRefused(t *testing.T) {
	f := setup(t, testPolicies+`
@id("vault") forbid(principal, action, resource in folder::"vault");
@id("vip") permit(principal in Group::"vips", action == Action::"read", resource is folder);
@id("listed") permit(principal, action == Action::"delete", resource in folder::"open");`)
	u := f.user("u")
	f.write(tup("app.folder:1#viewer@user:%s", u), tup("app.document:v#viewer@user:%s", u), tup("app.document:v#parent@app.folder:deep"), tup("app.folder:deep#parent@app.folder:vault"),
		tup("app.document:o#parent@app.folder:open"))
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.sys, `UPDATE users SET attributes = '{"department": "finance"}' WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	ask := func(r Request) Decision {
		t.Helper()
		r.Principal = u
		d, err := f.e.Check(f.sys, f.tenant, []Request{r}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		return d[0]
	}
	doc := func(id string) Resource {
		return Resource{Ref: Ref{"app.document", id}, Attributes: map[string]any{"class": "x"}}
	}
	many := make([]Ref, 21)
	for i := range many {
		many[i] = Ref{"app.folder", "1"}
	}
	for name, c := range map[string]struct {
		r      Request
		reason string
	}{
		"obligation nobody carries out": {Request{Action: "export", Resource: doc("9"), Session: Session{Present: true, AAL: 2}}, ReasonUnsupported},
		"below a forbidden folder":      {Request{Action: "read", Resource: doc("v")}, ReasonForbidden},
		"given a forbidden parent":      {Request{Action: "read", Resource: Resource{Ref: Ref{"app.folder", "1"}, Parents: []Ref{{"app.folder", "vault"}}}}, ReasonForbidden},
		"too many parents":              {Request{Action: "read", Resource: Resource{Ref: Ref{"app.folder", "x"}, Parents: many}}, ReasonInvalid},
		"parent of another kind":        {Request{Action: "read", Resource: Resource{Ref: Ref{"app.folder", "x"}, Parents: []Ref{{"user", u}}}}, ReasonInvalid},
		"parent of another application": {Request{Action: "read", Resource: Resource{Ref: Ref{"app.folder", "x"}, Parents: []Ref{{"other.folder", "1"}}}}, ReasonInvalid},
		"parent is a group":             {Request{Action: "read", Resource: Resource{Ref: Ref{"app.document", "x"}, Parents: []Ref{{"group", u}}}}, ReasonInvalid},
		"unknown type":                  {Request{Action: "read", Resource: Resource{Ref: Ref{"app.nothing", "1"}}}, ReasonInvalid},
		"system facts":                  {Request{Action: "read", Resource: Resource{Ref: Ref{"app.folder", "1"}}, Context: map[string]any{"sys": map[string]any{"aal": 2}}}, ReasonInvalid},
	} {
		if d := ask(c.r); d.Allowed || d.Reason != c.reason {
			t.Errorf("%s: %+v", name, d)
		}
	}
	if d := ask(Request{Action: "export", Resource: doc("9"), Session: Session{Present: true, AAL: 2}, Supports: []string{"mask_fields"}}); !d.Allowed || len(d.Obligations) != 1 {
		t.Errorf("%+v", d)
	}
	if d := ask(Request{Action: "delete", Resource: doc("o")}); !d.Allowed {
		t.Errorf("a permit by place: %+v", d)
	}
	f.do(func(tx *db.Tx) error {
		if _, err := f.e.ListSubjects(f.sys, tx, Request{Action: "read", Resource: Resource{Ref: Ref{"app.folder", "x"}, Parents: []Ref{{"other.folder", "1"}}}}, 100, true); err == nil {
			t.Error("tells who has access to something of another application")
		}
		return nil
	})
	// A tenant that is switched off answers no, whatever was granted.
	if d := ask(Request{Action: "read", Resource: Resource{Ref: Ref{"app.folder", "1"}}}); !d.Allowed {
		t.Fatalf("%+v", d)
	}
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.sys, `UPDATE tenants SET status = 'suspended' WHERE id = $1`, tx.Tenant)
		return err
	})
	if d := ask(Request{Action: "read", Resource: Resource{Ref: Ref{"app.folder", "1"}}}); d.Allowed || d.Reason != ReasonDisabled {
		t.Errorf("%+v", d)
	}
}

func TestApplicationNames(t *testing.T) {
	f := setup(t, "")
	save := func(a App) error {
		return f.try(func(tx *db.Tx) error { _, err := SaveApp(f.sys, tx, a); return err })
	}
	for name, a := range map[string]App{
		"no name": {Slug: "x"}, "long name": {Slug: "x", Name: strings.Repeat("x", 101)}, "aal": {Slug: "x", Name: "x", Settings: AppSettings{MinAAL: 3}},
		"no short name": {Name: "x"}, "upper case": {Slug: "X", Name: "x"}, "ours": {Slug: "user", Name: "x"}, "management": {Slug: "tenant", Name: "x"}, "sys": {Slug: "sys", Name: "x"}, "dots": {Slug: "a.b", Name: "x"},
		"our API": {Slug: "x", Name: "x", Audience: "https://id.test/t/acme/api"}, "our API again": {Slug: "x", Name: "x", Audience: "https://id.test/t/acme/api//"}, "spaces": {Slug: "x", Name: "x", Audience: "a b"},
		"long audience": {Slug: "x", Name: "x", Audience: strings.Repeat("a", 201)}, "unknown": {ID: uuid.New(), Slug: "x", Name: "x"},
	} {
		if save(a) == nil {
			t.Error(name, "accepted")
		}
	}
	if err := save(App{Slug: "good", Name: "Good"}); err != nil {
		t.Error(err)
	}
}

// Two questions share their lookups. When one of them has so many ancestors that the lookup is cut
// off, the denial of the other may be what is missing.
func TestCutOffLookupHidesNoDenial(t *testing.T) {
	f := setup(t, "")
	u := f.user("u")
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.sys, `INSERT INTO tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id)
			SELECT $1::uuid, 'app.folder', 'wide', 'parent', 'app.folder', 'w' || n FROM generate_series(1, 300) n
			UNION ALL SELECT $1, 'app.folder', 'd' || n, 'parent', 'app.folder', 'd' || (n - 1) FROM generate_series(1, 50) n`, tx.Tenant)
		return err
	})
	f.write(tup("app.folder:d50#viewer@user:%s", u), tup("app.folder:d0#denied@user:%s", u))
	ask := func(ids ...string) (out []Decision) {
		var reqs []Request
		for _, id := range ids {
			reqs = append(reqs, Request{Principal: u, Action: "read", Resource: Resource{Ref: Ref{"app.folder", id}}})
		}
		out, err := f.e.Check(f.sys, f.tenant, reqs, Options{})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if d := ask("d50")[0]; d.Allowed || d.Reason != ReasonForbidden {
		t.Fatalf("%+v", d)
	}
	for _, d := range ask("wide", "d50") {
		if d.Allowed {
			t.Errorf("%+v", d)
		}
	}
}

// What an agent must leave to the server, refuse, or not take over.
func TestReplicaRefuses(t *testing.T) {
	u, app := uuid.NewString(), uuid.New()
	bundle := func(status, policies string, version int) string {
		p, _ := json.Marshal(BundlePolicy{Version: version, Model: json.RawMessage(testModel), Policies: policies})
		return fmt.Sprintf(`{"format":%q,"tenant":%q,"application":{"id":%q,"slug":"app"},"revision":"000000000000.1.5","status":%q,"policy":%s,
			"users":[{"id":%q,"kind":"human","status":"active"}],"tuples":[{"object":{"type":"app.folder","id":"1"},"relation":"viewer","subject":{"type":"user","id":%q}}]}`,
			bundleFormat, uuid.New(), app, status, p, u, u)
	}
	load := func(s string) *Replica {
		t.Helper()
		r := &Replica{}
		if err := r.Apply([]byte(s)); err != nil {
			t.Fatal(err)
		}
		return r
	}
	read := Request{Principal: u, Action: "read", Resource: Resource{Ref: Ref{"app.folder", "1"}}}
	ask := func(r *Replica, change func(*Request)) (Decision, bool) {
		q := read
		if change != nil {
			change(&q)
		}
		return r.Decide(q, time.Now())
	}
	if d, ok := ask(&Replica{}, nil); ok || d.Allowed {
		t.Error("an empty agent answers", d)
	}
	r := load(bundle("active", "", 1))
	if d, ok := ask(r, nil); !ok || !d.Allowed {
		t.Fatalf("%+v %v", d, ok)
	}
	for name, change := range map[string]func(*Request){
		"explanation":  func(q *Request) { q.Explain = true },
		"capability":   func(q *Request) { q.Capability = "x" },
		"delegation":   func(q *Request) { q.OnBehalfOf = u },
		"another app":  func(q *Request) { q.Resource.Type = "other.folder" },
		"our own type": func(q *Request) { q.Resource.Type = "tenant" },
	} {
		if d, ok := ask(r, change); ok || d.Allowed {
			t.Errorf("%s is not left to the server: %+v", name, d)
		}
	}
	if d, ok := ask(r, func(q *Request) { q.Resource.ID = "" }); !ok || d.Allowed || d.Reason != ReasonInvalid {
		t.Errorf("%+v %v", d, ok)
	}
	for name, s := range map[string]string{"switched off": bundle("suspended", "", 1), "no policy": bundle("active", "", 0)} {
		if d, ok := ask(load(s), nil); !ok || d.Allowed {
			t.Errorf("%s: %+v %v", name, d, ok)
		}
	}
	for _, text := range []string{`forbid(principal, action, resource) when { context.sys.approvals > 5 };`, `forbid(principal, action, resource) when { context.sys.risk > 50 };`} {
		if d, ok := ask(load(bundle("active", text, 1)), func(q *Request) { q.Session.Present = true }); ok || d.Allowed {
			t.Errorf("%s: answered without knowing it: %+v", text, d)
		}
	}
	for name, s := range map[string]string{"policy that does not compile": bundle("active", "permit(", 1), "two bundles": bundle("active", "", 1) + "{}", "half": bundle("active", "", 1)[:200]} {
		if err := r.Apply([]byte(s)); err == nil {
			t.Error(name, "accepted")
		}
	}
	if d, ok := ask(r, nil); !ok || !d.Allowed {
		t.Errorf("a refused bundle changed the agent: %+v", d)
	}
}

func TestRolesRefused(t *testing.T) {
	f := setup(t, "")
	put := func(r Role) error {
		return f.try(func(tx *db.Tx) error { return f.e.PutRole(f.sys, tx, r) })
	}
	for name, r := range map[string]Role{
		"name": {Name: "a b", Permissions: []string{"*:*"}}, "empty": {Name: "x"}, "form": {Name: "x", Permissions: []string{"read"}}, "own permission": {Name: "x", Permissions: []string{"tenant:nothing"}},
		"no such type": {Name: "x", Permissions: []string{"folder:read"}}, "unlimited": {Name: "x", Permissions: []string{"app.*:read"}, Settings: RoleSettings{Requestable: true}},
		"emergency for ever": {Name: "x", Permissions: []string{"app.*:read"}, Settings: RoleSettings{Emergency: true, MaxMinutes: 1 << 30}},
		"approvals":          {Name: "x", Permissions: []string{"app.*:read"}, Settings: RoleSettings{Approvals: 11}},
		"includes itself":    {Name: "x", Includes: []string{"x"}}, "includes nothing": {Name: "x", Includes: []string{"nope"}},
	} {
		if err := put(r); !errors.As(err, new(Invalid)) {
			t.Error(name, err)
		}
	}
	for _, r := range []Role{{Name: "a", Permissions: []string{"app.*:read"}}, {Name: "b", Includes: []string{"a"}}} {
		if err := put(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := put(Role{Name: "a", Includes: []string{"b"}}); !errors.As(err, new(Invalid)) {
		t.Error("two roles include each other:", err)
	}

	admin, gone := f.user("admin"), f.user("gone")
	f.assign("admin", f.here(), admin)
	f.assign("owner", f.here(), f.user("owner"))
	f.assign("owner", f.here(), gone)
	f.assign("b", f.here(), admin)
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.sys, "UPDATE users SET status = 'suspended' WHERE id = $1", gone)
		return err
	})
	if err := put(Role{Name: "c", Permissions: []string{"app.document:export"}}); err != nil {
		t.Fatal(err)
	}
	past, who, group := time.Now().Add(-time.Minute), Node{Ref{"user", admin}, ""}, f.group("g")
	assign := func(a Assignment) func(context.Context, *db.Tx) error {
		return func(c context.Context, tx *db.Tx) error { return f.e.Assign(c, tx, a) }
	}
	rule := func(r SoDRule) func(context.Context, *db.Tx) error {
		return func(c context.Context, tx *db.Tx) error { _, err := f.e.AddSoDRule(c, tx, r); return err }
	}
	remove := func(name string) func(context.Context, *db.Tx) error {
		return func(c context.Context, tx *db.Tx) error { return f.e.DeleteRole(c, tx, name) }
	}
	invalid := func(err error) bool { return errors.As(err, new(Invalid)) }
	escalation := func(err error) bool { return errors.Is(err, ErrEscalation) }
	for name, c := range map[string]struct {
		ctx  context.Context
		fn   func(context.Context, *db.Tx) error
		want func(error) bool
	}{
		"change a built-in role": {f.sys, func(c context.Context, tx *db.Tx) error {
			return f.e.PutRole(c, tx, Role{Name: "auditor", Permissions: []string{"*:*"}})
		}, invalid},
		"include the owner": {f.sys, func(c context.Context, tx *db.Tx) error {
			return f.e.PutRole(c, tx, Role{Name: "x", Includes: []string{"owner"}})
		}, invalid},
		"let people request a role": {f.as(admin), func(c context.Context, tx *db.Tx) error {
			return f.e.PutRole(c, tx, Role{Name: "c", Permissions: []string{"app.document:export"}, Settings: RoleSettings{Requestable: true, MaxMinutes: 60}})
		}, escalation},
		"delete a built-in role":  {f.sys, remove("auditor"), invalid},
		"delete an included role": {f.sys, remove("a"), invalid},
		"delete a held role":      {f.sys, remove("b"), invalid},
		"delete no role":          {f.sys, remove("nope"), func(err error) bool { return errors.Is(err, db.ErrNotFound) }},
		"own an application":      {f.sys, assign(Assignment{Role: "owner", Scope: Ref{"application", f.app.String()}, Subject: who}), invalid},
		"assign for the past":     {f.sys, assign(Assignment{Role: "a", Scope: f.here(), Subject: who, ExpiresAt: &past}), invalid},
		"assign to everybody":     {f.sys, assign(Assignment{Role: "a", Scope: f.here(), Subject: Node{Ref{"user", "*"}, ""}}), invalid},
		"suspended owner assigns": {f.as(gone), assign(Assignment{Role: "a", Scope: f.here(), Subject: who}), escalation},
		"relation for the past": {f.sys, func(c context.Context, tx *db.Tx) error {
			x := tup("group:%s#member@user:%s", group, admin)
			x.ExpiresAt = &past
			return f.e.Write(c, tx, "", []Tuple{x}, nil)
		}, invalid},
		"rule without a name":   {f.sys, rule(SoDRule{Roles: []string{"a", "c"}, MaxHeld: 1}), invalid},
		"rule for one role":     {f.sys, rule(SoDRule{Name: "x", Roles: []string{"a", "a"}, MaxHeld: 1}), invalid},
		"rule that allows none": {f.sys, rule(SoDRule{Name: "x", Roles: []string{"a", "c"}}), invalid},
		"rule that allows all":  {f.sys, rule(SoDRule{Name: "x", Roles: []string{"a", "c"}, MaxHeld: 2}), invalid},
		"rule for no such role": {f.sys, rule(SoDRule{Name: "x", Roles: []string{"a", "nope"}, MaxHeld: 1}), invalid},
		"rule broken already":   {f.sys, rule(SoDRule{Name: "x", Roles: []string{"admin", "b"}, MaxHeld: 1}), func(err error) bool { return errors.As(err, new(ErrConflict)) }},
	} {
		if err := f.try(func(tx *db.Tx) error { return c.fn(c.ctx, tx) }); !c.want(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

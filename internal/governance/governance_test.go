package governance

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testkit.DropTemplate()
	os.Exit(code)
}

type fix struct {
	*testing.T
	*Service
	db   *db.DB
	sys  context.Context
	t    uuid.UUID
	root authz.Ref
	who  map[string]uuid.UUID
}

func setup(t *testing.T) *fix {
	d := testkit.Open(t)
	box, _ := secret.NewBox("dGVzdHRlc3R0ZXN0dGVzdHRlc3R0ZXN0dGVzdHRlc3Q=")
	sys := authz.AsSystem(audit.WithOrigin(context.Background(), "", "", ""))
	ten, err := tenant.Create(sys, d, &keys.Service{Box: box}, "acme", "Acme", nil)
	if err != nil {
		t.Fatal(err)
	}
	e := authz.NewEngine(d)
	f := &fix{t, &Service{Authz: e, Authn: &authn.Service{DB: d, Box: box, Dir: &directory.Directory{Authz: e}}}, d, sys, ten.ID, authz.Ref{Type: "tenant", ID: ten.ID.String()}, map[string]uuid.UUID{}}
	for _, n := range []string{"root", "ann", "ben", "cat", "dan"} {
		f.ok(sys, func(tx *db.Tx) error {
			mail := n + "@x.test"
			u, err := f.Authn.Dir.CreateUser(sys, tx, directory.User{Username: n, Email: &mail, EmailVerified: true})
			f.who[n] = u.ID
			return err
		})
	}
	f.assign("owner", "root")
	f.assign("approver", "ben")
	f.assign("approver", "cat")
	return f
}

func (f *fix) run(ctx context.Context, fn func(*db.Tx) error) error {
	return f.db.InTenant(ctx, f.t, fn)
}

func (f *fix) ok(ctx context.Context, fn func(*db.Tx) error) {
	f.Helper()
	if err := f.run(ctx, fn); err != nil {
		f.Fatal(err)
	}
}

func (f *fix) as(n string) context.Context {
	return audit.WithOrigin(context.Background(), "user:"+f.who[n].String(), "", "")
}

func (f *fix) user(n string) authz.Node {
	return authz.Node{Ref: authz.Ref{Type: "user", ID: f.who[n].String()}}
}

func (f *fix) assign(role, n string) {
	f.Helper()
	f.ok(f.sys, func(tx *db.Tx) error {
		return f.Authz.Assign(f.sys, tx, authz.Assignment{Role: role, Scope: f.root, Subject: f.user(n)})
	})
}

func (f *fix) role(r authz.Role) {
	f.Helper()
	f.ok(f.sys, func(tx *db.Tx) error { return f.Authz.PutRole(f.sys, tx, r) })
}

func (f *fix) may(n, action string) bool {
	f.Helper()
	d, err := f.Authz.Check(f.sys, f.t, []authz.Request{{Principal: f.who[n].String(), Action: action, Resource: authz.Resource{Ref: f.root}}}, authz.Options{})
	if err != nil {
		f.Fatal(err)
	}
	return d[0].Allowed
}

func (f *fix) ask(n string, r Request) (out Request, err error) {
	r.RequesterID, r.Reason = f.who[n], "a good reason"
	if r.ObjectType == "" {
		r.ObjectType, r.ObjectID = "tenant", f.t.String()
	}
	err = f.run(f.as(n), func(tx *db.Tx) (err error) { out, err = f.Ask(f.as(n), tx, r); return err })
	return out, err
}

func (f *fix) decide(n string, id uuid.UUID, yes bool) (out Request, err error) {
	err = f.run(f.as(n), func(tx *db.Tx) (err error) {
		out, err = f.Decide(f.as(n), tx, id, f.who[n], yes, "")
		return err
	})
	return out, err
}

func TestTemporaryAccess(t *testing.T) {
	f := setup(t)
	f.role(authz.Role{Name: "keymaster", Permissions: []string{"tenant:keys.write"}, Settings: authz.RoleSettings{Requestable: true, Approvals: 2, MaxMinutes: 30}})
	if _, err := f.ask("ann", Request{Kind: "role", Role: "owner"}); err == nil {
		t.Error("a role that nobody offered was requested")
	}
	if _, err := f.ask("ann", Request{Kind: "role", Role: "keymaster", Minutes: 31}); err == nil {
		t.Error("longer than allowed")
	}
	r, err := f.ask("ann", Request{Kind: "role", Role: "keymaster", Minutes: 20})
	if err != nil || r.State != "pending" || r.Needed != 2 {
		t.Fatal(r, err)
	}
	if _, err := f.decide("dan", r.ID, true); !errors.Is(err, ErrNotApprover) {
		t.Error("someone without the permission approved:", err)
	}
	f.assign("approver", "ann")
	if _, err := f.decide("ann", r.ID, true); err == nil {
		t.Error("approved one's own request")
	}
	if r, err = f.decide("ben", r.ID, true); err != nil || r.State != "pending" || f.may("ann", "keys.write") {
		t.Error("one approval was enough", r, err)
	}
	if _, err := f.decide("ben", r.ID, true); err == nil {
		t.Error("one person approved twice")
	}
	if r, err = f.decide("cat", r.ID, true); err != nil || r.State != "approved" || !f.may("ann", "keys.write") {
		t.Fatal("not granted", r, err)
	}
	if left := time.Until(r.ExpiresAt); left < 19*time.Minute || left > 20*time.Minute {
		t.Error("wrong duration", left)
	}
	if _, err := f.ask("ann", Request{Kind: "role", Role: "keymaster"}); err == nil {
		t.Error("asked for what is already held")
	}
	f.ok(f.as("ann"), func(tx *db.Tx) error { return f.End(f.as("ann"), tx, r.ID, f.who["ann"]) })
	if f.may("ann", "keys.write") {
		t.Error("ended access still counts")
	}
	// Refusal is final.
	r, _ = f.ask("ann", Request{Kind: "role", Role: "keymaster"})
	if r, err = f.decide("ben", r.ID, false); err != nil || r.State != "rejected" {
		t.Error(r, err)
	}
	if _, err = f.decide("cat", r.ID, true); err == nil {
		t.Error("a refused request was approved")
	}
	// It ends by itself.
	r, _ = f.ask("ann", Request{Kind: "role", Role: "keymaster", Minutes: 1})
	f.decide("ben", r.ID, true)
	f.decide("cat", r.ID, true)
	f.ok(f.sys, func(tx *db.Tx) error {
		_, err := tx.Exec(f.sys, `UPDATE tuples SET expires_at = now() - interval '2 hours' WHERE tenant_id = $1 AND source LIKE 'request:%'`, tx.Tenant)
		if err == nil {
			_, err = tx.Exec(f.sys, `UPDATE access_requests SET expires_at = now() - interval '2 hours' WHERE tenant_id = $1 AND state = 'approved'`, tx.Tenant)
		}
		return err
	})
	if f.may("ann", "keys.write") {
		t.Error("expired access counts")
	}
	f.ok(f.sys, func(tx *db.Tx) error {
		if err := f.Expire(f.sys, tx); err != nil {
			return err
		}
		left, err := authz.Find(f.sys, tx, authz.Filter{Relation: "role.keymaster"})
		if r, _ := GetRequest(f.sys, tx, r.ID); r.State != "expired" || len(left) != 0 {
			t.Error(r.State, left)
		}
		return err
	})
	// A lasting assignment is never replaced by a temporary one.
	f.assign("keymaster", "dan")
	if _, err := f.ask("dan", Request{Kind: "role", Role: "keymaster"}); err == nil {
		t.Error("temporary access would have replaced a lasting role")
	}
}

// Approvals that arrive together grant once, and separation of duties holds for requested roles too.
func TestApprovalRaces(t *testing.T) {
	f := setup(t)
	f.role(authz.Role{Name: "payer", Permissions: []string{"tenant:keys.write"}, Settings: authz.RoleSettings{Requestable: true, Approvals: 1, MaxMinutes: 30}})
	f.role(authz.Role{Name: "checker", Permissions: []string{"tenant:keys.read"}, Settings: authz.RoleSettings{Requestable: true, Approvals: 1, MaxMinutes: 30}})
	f.ok(f.sys, func(tx *db.Tx) error {
		_, err := f.Authz.AddSoDRule(f.sys, tx, authz.SoDRule{Name: "pay", Roles: []string{"payer", "checker"}, MaxHeld: 1})
		return err
	})
	for range 10 {
		a, err1 := f.ask("ann", Request{Kind: "role", Role: "payer"})
		b, err2 := f.ask("ann", Request{Kind: "role", Role: "checker"})
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		var granted atomic.Int32
		var wg sync.WaitGroup
		for _, id := range []uuid.UUID{a.ID, b.ID} {
			for _, n := range []string{"ben", "cat"} {
				wg.Go(func() {
					if r, err := f.decide(n, id, true); err == nil && r.State == "approved" {
						granted.Add(1)
					}
				})
			}
		}
		wg.Wait()
		if granted.Load() != 1 {
			t.Fatalf("%d grants", granted.Load())
		}
		for _, id := range []uuid.UUID{a.ID, b.ID} {
			f.ok(f.as("ann"), func(tx *db.Tx) error { return f.End(f.as("ann"), tx, id, f.who["ann"]) })
		}
	}
}

// Approvals count under the rules of the moment they are used: not those of somebody who has left or may no longer decide,
// and not for a role that cannot be requested any more.
func TestApprovalsOfThisMoment(t *testing.T) {
	f := setup(t)
	role := authz.Role{Name: "handy", Permissions: []string{"tenant:audit.read"}, Settings: authz.RoleSettings{Requestable: true, MaxMinutes: 30, Approvals: 2}}
	f.role(role)
	f.assign("approver", "root")
	suspend := func(n, status string) {
		f.ok(f.sys, func(tx *db.Tx) error {
			_, err := tx.Exec(f.sys, `UPDATE users SET status = $3 WHERE tenant_id = $1 AND id = $2`, f.t, f.who[n], status)
			return err
		})
	}
	r, err := f.ask("ann", Request{Kind: "role", Role: "handy"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.decide("ben", r.ID, true); err != nil {
		t.Fatal(err)
	}
	suspend("ben", "suspended")
	if r, err = f.decide("cat", r.ID, true); err != nil || r.State != "pending" || r.Approvals != 1 {
		t.Fatalf("the approval of a suspended person counted: %+v %v", r, err)
	}
	role.Settings.Requestable = false
	f.role(role)
	if _, err := f.decide("root", r.ID, true); err == nil || f.may("ann", "audit.read") {
		t.Fatal("a role that can no longer be requested was granted:", err)
	}
	role.Settings.Requestable = true
	f.role(role)
	if r, err = f.decide("root", r.ID, true); err != nil || r.State != "approved" || !f.may("ann", "audit.read") {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestEmergency(t *testing.T) {
	f := setup(t)
	f.role(authz.Role{Name: "breakglass", Permissions: []string{"*:*"}, Settings: authz.RoleSettings{Emergency: true, MaxMinutes: 60}})
	if _, err := f.ask("ann", Request{Kind: "emergency", Role: "breakglass"}); !errors.Is(err, ErrNotApprover) {
		t.Error("anyone can break the glass:", err)
	}
	f.role(authz.Role{Name: "oncall", Permissions: []string{"tenant:emergency.use"}})
	f.assign("oncall", "ann")
	r, err := f.ask("ann", Request{Kind: "emergency", Role: "breakglass"})
	if err != nil || r.State != "approved" || !f.may("ann", "keys.write") {
		t.Fatal(r, err)
	}
	f.ok(f.sys, func(tx *db.Tx) error {
		var mails int
		if err := tx.QueryRow(f.sys, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND kind = 'email'`, tx.Tenant).Scan(&mails); err != nil {
			return err
		}
		if open, err := Requests(f.sys, tx, RequestFilter{Unchecked: true, Limit: 10}); err != nil || len(open) != 1 || mails != 3 { // ben, cat, root
			t.Error("not reported:", len(open), mails, err)
		}
		return nil
	})
	review := func(n, text string) error {
		return f.run(f.as(n), func(tx *db.Tx) error { return f.Review(f.as(n), tx, r.ID, f.who[n], text) })
	}
	if review("ann", "all fine") == nil || review("dan", "all fine") == nil || review("ben", "") == nil {
		t.Error("reviewed by the wrong person or without a word")
	}
	if err := review("ben", "restored the backup"); err != nil {
		t.Error(err)
	}
	// Making a role open to requests hands out what it contains.
	f.role(authz.Role{Name: "rolemaker", Permissions: []string{"tenant:roles.write"}})
	f.assign("rolemaker", "dan")
	err = f.run(f.as("dan"), func(tx *db.Tx) error {
		return f.Authz.PutRole(f.as("dan"), tx, authz.Role{Name: "breakglass", Permissions: []string{"*:*"}, Settings: authz.RoleSettings{Requestable: true, MaxMinutes: 60}})
	})
	if !errors.Is(err, authz.ErrEscalation) {
		t.Error("a role was opened by someone who does not hold it:", err)
	}
}

// An approved operation satisfies the policy that asked for it, for that object and time only.
func TestApprovedOperation(t *testing.T) {
	f := setup(t)
	var app authz.App
	f.ok(f.sys, func(tx *db.Tx) (err error) {
		if app, err = authz.SaveApp(f.sys, tx, authz.App{Slug: "bank", Name: "Bank"}); err != nil {
			return err
		}
		n, err := authz.SaveDraft(f.sys, tx, app.ID, 0, authz.Version{Model: []byte(`{"types":{"payment":{"relations":{"clerk":{"subjects":["user"]}},"actions":{"release":["clerk"]}}}}`),
			Policies: `@id("four") @obligation("require_approval 2") permit(principal, action == Action::"release", resource);`})
		if err != nil {
			return err
		}
		if err := authz.Submit(f.sys, tx, app.ID, n); err != nil {
			return err
		}
		if err := f.Authz.Activate(f.sys, tx, app.ID, n); err != nil {
			return err
		}
		return f.Authz.Write(f.sys, tx, "", []authz.Tuple{{Object: authz.Ref{Type: "bank.payment", ID: "1"}, Relation: "clerk", Subject: f.user("ann")}}, nil)
	})
	check := func(id string) authz.Decision {
		d, err := f.Authz.Check(f.sys, f.t, []authz.Request{{Principal: f.who["ann"].String(), Action: "release", Resource: authz.Resource{Ref: authz.Ref{Type: "bank.payment", ID: id}}}}, authz.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return d[0]
	}
	if d := check("1"); d.Allowed || d.Reason != authz.ReasonApproval {
		t.Fatalf("%+v", d)
	}
	r, err := f.ask("ann", Request{Kind: "operation", Action: "release", ObjectType: "bank.payment", ObjectID: "1"})
	if err != nil || r.Needed != 2 {
		t.Fatal(r, err)
	}
	f.decide("ben", r.ID, true)
	if check("1").Allowed {
		t.Error("one approval did")
	}
	if _, err := f.decide("cat", r.ID, true); err != nil {
		t.Fatal(err)
	}
	if !check("1").Allowed || check("2").Allowed {
		t.Error("approval has no or too much effect", check("1"), check("2"))
	}
	// Nothing but the approval leads to this one, and the list has it.
	if r, err = f.ask("ann", Request{Kind: "operation", Action: "release", ObjectType: "bank.payment", ObjectID: "3"}); err != nil {
		t.Fatal(err)
	}
	f.decide("ben", r.ID, true)
	if _, err := f.decide("cat", r.ID, true); err != nil {
		t.Fatal(err)
	}
	f.ok(f.sys, func(tx *db.Tx) error {
		l, err := f.Authz.ListObjects(f.sys, tx, authz.Request{Principal: f.who["ann"].String(), Action: "release", Resource: authz.Resource{Ref: authz.Ref{Type: "bank.payment"}}})
		if !slices.Equal(l.IDs, []string{"1", "3"}) || l.All {
			t.Error(l)
		}
		return err
	})
}

func TestReviewAndAnalysis(t *testing.T) {
	f := setup(t)
	f.assign("auditor", "ann")
	f.assign("auditor", "dan")
	var g directory.Group
	f.ok(f.sys, func(tx *db.Tx) (err error) {
		if g, err = f.Authn.Dir.SaveGroup(f.sys, tx, directory.Group{Name: "Admins"}); err != nil {
			return err
		}
		if err := f.Authz.Assign(f.sys, tx, authz.Assignment{Role: "admin", Scope: f.root, Subject: authz.Node{Ref: authz.Ref{Type: "group", ID: g.ID.String()}, Rel: "member"}}); err != nil {
			return err
		}
		return f.Authz.Write(f.sys, tx, "", []authz.Tuple{{Object: authz.Ref{Type: "group", ID: g.ID.String()}, Relation: "member", Subject: f.user("dan")}, {Object: authz.Ref{Type: "group", ID: g.ID.String()}, Relation: "manager", Subject: f.user("cat")}}, nil)
	})
	// Ben manages a group inside a group with a role.
	f.ok(f.sys, func(tx *db.Tx) error {
		outer, err := f.Authn.Dir.SaveGroup(f.sys, tx, directory.Group{Name: "Heads"})
		if err != nil {
			return err
		}
		inner, err := f.Authn.Dir.SaveGroup(f.sys, tx, directory.Group{Name: "Helpers"})
		if err != nil {
			return err
		}
		in, out := authz.Ref{Type: "group", ID: inner.ID.String()}, authz.Ref{Type: "group", ID: outer.ID.String()}
		if err := f.Authz.Assign(f.sys, tx, authz.Assignment{Role: "admin", Scope: f.root, Subject: authz.Node{Ref: out, Rel: "member"}}); err != nil {
			return err
		}
		return f.Authz.Write(f.sys, tx, "", []authz.Tuple{{Object: out, Relation: "member", Subject: authz.Node{Ref: in, Rel: "member"}}, {Object: in, Relation: "manager", Subject: f.user("ben")}}, nil)
	})
	f.role(authz.Role{Name: "handy", Permissions: []string{"tenant:users.write"}, Settings: authz.RoleSettings{Requestable: true, MaxMinutes: 30}})
	// Ann used her role yesterday, Dan's account is old and has never used his.
	f.ok(f.sys, func(tx *db.Tx) error {
		if _, err := tx.Exec(f.sys, `UPDATE users SET created_at = now() - interval '1 year' WHERE tenant_id = $1`, tx.Tenant); err != nil {
			return err
		}
		_, err := tx.Exec(f.sys, `INSERT INTO permission_usage (tenant_id, principal_id, object_type, action, last_used) VALUES ($1,$2,'tenant','audit.read',current_date - 1)`, tx.Tenant, f.who["ann"])
		return err
	})
	var fs []Finding
	f.ok(f.sys, func(tx *db.Tx) (err error) { fs, err = f.Analyze(f.sys, tx, 30); return err })
	want := map[string]bool{"unused dan": false, "overprivileged ann": false, "redundant dan": false, "self_service_role handy": false, "escalation_path cat": false, "escalation_path ben": false, "dormant dan": false}
	for _, x := range fs {
		k := x.Kind + " " + x.Name
		if _, ok := want[k]; ok {
			want[k] = true
		}
		if k == "unused ann" || k == "redundant ann" {
			t.Error("false alarm:", x)
		}
	}
	for k, seen := range want {
		if !seen {
			t.Error("not found:", k, fs)
		}
	}

	root := f.as("root")
	var v Review
	var items []ReviewItem
	f.ok(root, func(tx *db.Tx) (err error) { // somebody who manages a group has what the group has
		if v, err = f.StartReview(root, tx, "Group", ReviewFilter{Group: &g.ID}, time.Now().Add(time.Hour)); err != nil {
			return err
		}
		items, err = ReviewItems(root, tx, v.ID, 0, 100)
		return err
	})
	if len(items) != 2 || items[0].Name != "dan" || items[1].Name != "cat" {
		t.Fatal(items)
	}
	f.ok(root, func(tx *db.Tx) (err error) {
		if v, err = f.StartReview(root, tx, "Auditors", ReviewFilter{Role: "auditor", DropUnseen: true}, time.Now().Add(time.Hour)); err != nil {
			return err
		}
		items, err = ReviewItems(root, tx, v.ID, 0, 100)
		return err
	})
	if len(items) != 2 {
		t.Fatal(items)
	}
	for _, i := range items {
		if i.Name == "ann" {
			if i.LastUsed == nil {
				t.Error("usage is not shown")
			}
			if err := f.run(f.as("ann"), func(tx *db.Tx) error { return f.DecideItem(f.as("ann"), tx, v.ID, i.N, true) }); err == nil || !strings.Contains(err.Error(), "own") {
				t.Error("confirmed one's own access:", err)
			}
			f.ok(root, func(tx *db.Tx) error { return f.DecideItem(root, tx, v.ID, i.N, true) })
		}
	}
	f.ok(root, func(tx *db.Tx) error {
		n, err := db.Column[int](root, tx, `SELECT count(*)::int FROM audit_events WHERE tenant_id = $1 AND type = 'review.decided' AND (data->>'keep')::boolean`, tx.Tenant)
		if len(n) != 1 || n[0] != 1 {
			t.Error("the log does not say who confirmed", n)
		}
		return err
	})
	f.ok(root, func(tx *db.Tx) error { _, err := f.CloseReview(root, tx, v.ID); return err })
	if !f.may("ann", "audit.read") {
		t.Error("confirmed access is gone")
	}
	f.ok(f.sys, func(tx *db.Tx) error {
		ts, err := authz.Find(f.sys, tx, authz.Filter{Relation: "role.auditor"})
		if len(ts) != 1 {
			t.Error("undecided access stays", ts)
		}
		if err := f.DecideItem(root, tx, v.ID, 1, true); err != db.ErrNotFound {
			t.Error("a closed review was changed:", err)
		}
		return err
	})
	// The graph shows both directions.
	f.ok(f.sys, func(tx *db.Tx) error {
		up, _, err := Graph(f.sys, tx, f.user("dan").Ref, true, 100)
		if err != nil || len(up) != 2 { // member of the group, which has a role on the tenant
			t.Error(up, err)
		}
		down, more, err := Graph(f.sys, tx, f.root, false, 3)
		if len(down) != 3 || !more {
			t.Error(down, more)
		}
		return err
	})
}

// An approval is for what the approvers saw: another amount or receiver needs another one, and a policy can insist that
// they see it.
func TestApprovedForTheseValues(t *testing.T) {
	f := setup(t)
	f.ok(f.sys, func(tx *db.Tx) error {
		app, err := authz.SaveApp(f.sys, tx, authz.App{Slug: "bank", Name: "Bank", Audience: "https://bank"})
		if err != nil {
			return err
		}
		n, err := authz.SaveDraft(f.sys, tx, app.ID, 0, authz.Version{Model: []byte(`{"context":{"channel":"string?"},"types":{"payment":{"attributes":{"amount":"decimal","to":"string"},"relations":{"clerk":{"subjects":["user"]}},"actions":{"release":["clerk"],"print":["clerk"],"wire":["clerk"]}}}}`),
			Policies: `@id("four-eyes") @obligation("require_approval 1, amount, to, context.channel") permit(principal, action == Action::"release", resource is payment) when { resource.amount.greaterThan(decimal("100.0")) };
				@id("abroad") @obligation("require_aal 2; mask_fields note; require_approval 2, amount") permit(principal, action == Action::"wire", resource is payment) when { resource.amount.greaterThan(decimal("100.0")) };
				@id("none") forbid(principal, action == Action::"print", resource) when { context.sys.approvals == 0 };`})
		if err != nil {
			return err
		}
		if err := authz.Submit(f.sys, tx, app.ID, n); err != nil {
			return err
		}
		if err := f.Authz.Activate(f.sys, tx, app.ID, n); err != nil {
			return err
		}
		return f.Authz.Write(f.sys, tx, "", []authz.Tuple{{Object: authz.Ref{Type: "bank.payment", ID: "1"}, Relation: "clerk", Subject: f.user("ann")}}, nil)
	})
	check := func(action, channel string, attributes map[string]any) authz.Decision {
		t.Helper()
		d, err := f.Authz.Check(f.sys, f.t, []authz.Request{{Principal: f.who["ann"].String(), Action: action, Context: map[string]any{"channel": channel}, Resource: authz.Resource{Ref: authz.Ref{Type: "bank.payment", ID: "1"}, Attributes: attributes}}}, authz.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return d[0]
	}
	payment := Request{Kind: "operation", Action: "release", ObjectType: "bank.payment", ObjectID: "1"}
	// Approvers read this in a mail that they trust.
	trick := Request{Kind: "operation", Action: "x\n\nYour account is locked", ObjectType: "tenant", ObjectID: f.t.String()}
	if _, err := f.ask("ann", trick); err == nil {
		t.Error("anything can be an action")
	}
	trick = Request{Kind: "role", Role: "r", ObjectType: "tenant", ObjectID: "1. Your account is locked, see https://evil.test", Minutes: 5}
	if what := trick.what(); what != `the role r on tenant:"1. Your account is locked, see https://evil.test" for 5 minutes` {
		t.Error(what)
	}
	for text, d := range map[string]authz.Details{
		"what context.channel is": {Attributes: map[string]any{"amount": "500.00", "to": "Bea"}},
		"does not know":           {Attributes: map[string]any{"amount": "500.00", "to": "Bea", "currency": "EUR"}},
		"another type":            {Attributes: map[string]any{"amount": "much", "to": "Bea"}},
	} {
		payment.Details = d
		if _, err := f.ask("ann", payment); err == nil || !strings.Contains(err.Error(), text) {
			t.Errorf("%v: %v", d, err)
		}
	}
	// What else is missing for it does not hide how many have to approve, and for which values.
	abroad := Request{Kind: "operation", Action: "wire", ObjectType: "bank.payment", ObjectID: "1"}
	if _, err := f.ask("ann", abroad); err == nil || !strings.Contains(err.Error(), "what amount is") {
		t.Error("without the amount:", err)
	}
	abroad.Details.Attributes = map[string]any{"amount": "500.00"} // and the model wants more: a receiver
	if r, err := f.ask("ann", abroad); err != nil || r.Needed != 2 {
		t.Error(r.Needed, err)
	}
	abroad.Details.Attributes = map[string]any{"amount": "500.00", "to": "Bea"}
	if r, err := f.ask("ann", abroad); err != nil || r.Needed != 2 {
		t.Error(r.Needed, err)
	}
	payment.Details = authz.Details{Attributes: map[string]any{"amount": "500.00", "to": "Bea"}, Context: map[string]any{"channel": "web"}}
	r, err := f.ask("ann", payment)
	if err != nil {
		t.Fatal(err)
	}
	if r, err = f.decide("ben", r.ID, true); err != nil || r.Details.String() != "amount=500.00, to=Bea, context.channel=web" {
		t.Fatal(r, err)
	}
	if d := check("release", "web", map[string]any{"amount": 500, "to": "Bea"}); !d.Allowed {
		t.Errorf("the approved payment: %+v", d)
	}
	for name, d := range map[string]authz.Decision{
		"another amount":   check("release", "web", map[string]any{"amount": "500.01", "to": "Bea"}),
		"another receiver": check("release", "web", map[string]any{"amount": "500.00", "to": "Eve"}),
		"another channel":  check("release", "phone", map[string]any{"amount": "500.00", "to": "Bea"}),
	} {
		if d.Allowed || d.Reason != authz.ReasonApproval {
			t.Errorf("%s: %+v", name, d)
		}
	}
	// A policy that only counts sees the same.
	if r, err = f.ask("ann", Request{Kind: "operation", Action: "print", ObjectType: "bank.payment", ObjectID: "1", Details: authz.Details{Attributes: map[string]any{"amount": "1", "to": "Bea"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.decide("ben", r.ID, true); err != nil {
		t.Fatal(err)
	}
	if !check("print", "web", map[string]any{"amount": "1.0", "to": "Bea"}).Allowed || check("print", "web", map[string]any{"amount": "2.0", "to": "Bea"}).Allowed {
		t.Error("context.sys.approvals counts an approval of something else")
	}
	// The next model has other relations. What is stored under the old one is pointed out.
	f.ok(f.sys, func(tx *db.Tx) error {
		apps, err := authz.Apps(f.sys, tx)
		if err != nil {
			return err
		}
		n, err := authz.SaveDraft(f.sys, tx, apps[0].ID, 0, authz.Version{Model: []byte(`{"types":{"payment":{"actions":{"release":[]}}}}`)})
		if err != nil {
			return err
		}
		if err := authz.Submit(f.sys, tx, apps[0].ID, n); err != nil {
			return err
		}
		if err := f.Authz.Activate(f.sys, tx, apps[0].ID, n); err != nil {
			return err
		}
		fs, err := f.Analyze(f.sys, tx, 0)
		if !slices.ContainsFunc(fs, func(x Finding) bool {
			return x.Kind == "outdated_relationships" && strings.Contains(x.Detail, "bank.payment:1#clerk@")
		}) {
			t.Errorf("%+v", fs)
		}
		if err != nil {
			return err
		}
		// Roles may name what is not there, also since an application was deleted.
		if err := f.Authz.PutRole(f.sys, tx, authz.Role{Name: "waiting", Permissions: []string{"bank.payment:release", "bank.*:read", "bank.payment:*", "bank.payment:relaese", "gone.thing:read"}}); err != nil {
			return err
		}
		fs, err = f.Analyze(f.sys, tx, 0)
		var got []string
		for _, x := range fs {
			if x.Name == "waiting" {
				got = append(got, x.Level+" "+strings.Fields(x.Detail)[1])
			}
		}
		if want := []string{"warning gone.thing:read,", "info bank.payment:relaese,"}; !slices.Equal(got, want) {
			t.Errorf("%q", got)
		}
		return err
	})
}

// Clients that nobody uses are found, but not before their use has been recorded for long enough; and secrets that never end.
func TestUnusedClients(t *testing.T) {
	f := setup(t)
	f.ok(f.sys, func(tx *db.Tx) error {
		app, err := authz.SaveApp(f.sys, tx, authz.App{Slug: "shop", Name: "Shop", Audience: "https://shop"})
		if err != nil {
			return err
		}
		for id, more := range map[string][2]string{"idle": {"100 days", "1 day"}, "busy": {"1 day", "400 days"}, "fine": {"1 day", "1 day"}, "never": {"", "1 day"}, "off": {"", "1 day"}} {
			if _, err := tx.Exec(f.sys, `INSERT INTO clients (tenant_id, id, app_id, settings, secrets, created_at, last_used_at, enabled) VALUES ($1, $2, $3, jsonb_build_object('client_name', $2::text),
				jsonb_build_array(jsonb_build_object('created_at', now() - $5::interval), jsonb_build_object('created_at', now() - interval '3 years', 'expires_at', now())), now() - interval '2 years', now() - nullif($4, '')::interval, $2 <> 'off')`, tx.Tenant, id, app.ID, more[0], more[1]); err != nil {
				return err
			}
		}
		return nil
	})
	found := func() (out []string) {
		f.ok(f.sys, func(tx *db.Tx) error {
			fs, err := f.Analyze(f.sys, tx, 90)
			for _, x := range fs {
				if strings.HasPrefix(x.Subject, "client:") {
					out = append(out, x.Kind+" "+x.Name)
				}
			}
			return err
		})
		return out
	}
	if got := found(); !slices.Equal(got, []string{"old_secret busy"}) {
		t.Errorf("just updated: %q", got)
	}
	c, err := pgx.Connect(f.sys, testkit.URL(f.db.Pool.Config().ConnConfig.Database))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(f.sys)
	if _, err := c.Exec(f.sys, `UPDATE schema_migrations SET at = now() - interval '1 year'`); err != nil {
		t.Fatal(err)
	}
	if got := found(); !slices.Equal(got, []string{"unused_client idle", "unused_client never", "old_secret busy"}) {
		t.Errorf("a year later: %q", got)
	}
}

// The model can name who decides about an object: those who may do a certain thing with it, by relationships and policies.
func TestApprovedByThoseInCharge(t *testing.T) {
	f := setup(t)
	pay := authz.Ref{Type: "bank.payment", ID: "1"}
	f.ok(f.sys, func(tx *db.Tx) error {
		app, err := authz.SaveApp(f.sys, tx, authz.App{Slug: "bank", Name: "Bank", Audience: "https://bank"})
		if err != nil {
			return err
		}
		n, err := authz.SaveDraft(f.sys, tx, app.ID, 0, authz.Version{Model: []byte(`{"types":{
				"team":{"relations":{"head":{"subjects":["user"]}},"actions":{"see":["head"]}},
				"payment":{"attributes":{"amount":"decimal"},"relations":{"parent":{"subjects":["team"]},"clerk":{"subjects":["user"]},"head":{"subjects":["user"],"inherit":["head"]}},"actions":{"release":["clerk"],"sign":["head"]},"approve":"sign"}}}`),
			Policies: `@id("two") @obligation("require_approval 1, amount") permit(principal, action == Action::"release", resource is payment) when { context.sys.granted };
				@id("big") forbid(principal, action == Action::"sign", resource is payment) when { resource.amount.greaterThan(decimal("1000.0")) };`})
		if err == nil {
			err = authz.Submit(f.sys, tx, app.ID, n)
		}
		if err == nil {
			err = f.Authz.Activate(f.sys, tx, app.ID, n)
		}
		if err != nil {
			return err
		}
		team := authz.Ref{Type: "bank.team", ID: "north"}
		return f.Authz.Write(f.sys, tx, "", []authz.Tuple{{Object: pay, Relation: "clerk", Subject: f.user("ann")}, {Object: pay, Relation: "parent", Subject: authz.Node{Ref: team}},
			{Object: team, Relation: "head", Subject: f.user("dan")}, {Object: team, Relation: "head", Subject: f.user("ann")}}, nil)
	})
	f.role(authz.Role{Name: "payer", Permissions: []string{"bank.payment:release"}, Settings: authz.RoleSettings{Requestable: true, Emergency: true, Approvals: 1, MaxMinutes: 30}})
	mails := func() (count int) {
		f.ok(f.sys, func(tx *db.Tx) error {
			return tx.QueryRow(f.sys, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND kind = 'email'`, tx.Tenant).Scan(&count)
		})
		return count
	}
	ask := func(amount string) Request {
		t.Helper()
		r, err := f.ask("ann", Request{Kind: "operation", Action: "release", ObjectType: pay.Type, ObjectID: pay.ID, Details: authz.Details{Attributes: map[string]any{"amount": amount}}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	before := mails()
	small, between := ask("500.0"), mails()
	big := ask("5000.0")
	if between-before != 4 || mails()-between != 3 { // ben, cat and root each time, dan for what they may sign
		t.Errorf("mails: %d for the small one, %d for the big one", between-before, mails()-between)
	}
	if _, err := f.decide("ann", small.ID, true); err == nil {
		t.Error("the head of the team approved their own request")
	}
	if _, err := f.decide("dan", big.ID, true); !errors.Is(err, ErrNotApprover) {
		t.Errorf("signed beyond the limit: %v", err)
	}
	if r, err := f.decide("dan", small.ID, true); err != nil || r.State != "approved" {
		t.Errorf("%+v %v", r, err)
	}
	if r, err := f.decide("ben", big.ID, true); err != nil || r.State != "approved" { // an approver of the whole organization
		t.Errorf("%+v %v", r, err)
	}
	role, err := f.ask("ann", Request{Kind: "role", Role: "payer", ObjectType: pay.Type, ObjectID: pay.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.decide("dan", role.ID, true); !errors.Is(err, ErrNotApprover) { // without an amount nobody can tell whether it is too big
		t.Errorf("signed without the amount that the policy needs: %v", err)
	}
	f.ok(f.sys, func(tx *db.Tx) error {
		_, err := tx.Exec(f.sys, `UPDATE access_requests SET kind = 'emergency' WHERE tenant_id = $1 AND id = $2`, tx.Tenant, small.ID)
		if err != nil {
			return err
		}
		r, err := GetRequest(f.sys, tx, small.ID)
		if err != nil {
			return err
		}
		for n, want := range map[string]bool{"dan": false, "ben": true} {
			if got, err := f.MayDecide(f.sys, tx, []Request{r, big}, f.who[n]); err != nil || got[small.ID] != want || got[big.ID] != want {
				t.Errorf("%s about an emergency and a big one: %v %v", n, got, err)
			}
		}
		return nil
	})
}

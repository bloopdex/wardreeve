package governance

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/testkit"
)

// Every request that must be refused, with the reason a person would read.
func TestRequestRules(t *testing.T) {
	f := setup(t)
	f.role(authz.Role{Name: "helper", Permissions: []string{"tenant:keys.read"}, Settings: authz.RoleSettings{Requestable: true, Approvals: 1, MaxMinutes: 30}})
	f.role(authz.Role{Name: "glass", Permissions: []string{"*:*"}, Settings: authz.RoleSettings{Emergency: true, MaxMinutes: 30}})
	f.role(authz.Role{Name: "oncall", Permissions: []string{"tenant:emergency.use"}})
	f.assign("oncall", "ann")
	f.assign("oncall", "ben")
	refused := func(what, why string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", what, err)
		}
	}
	for _, c := range []struct {
		what, why string
		r         Request
	}{
		{"a role that nobody offers", "cannot be requested", Request{Kind: "role", Role: "owner"}},
		{"a role that does not exist", "cannot be requested", Request{Kind: "role", Role: "nothing"}},
		{"an emergency role on request", "cannot be requested", Request{Kind: "role", Role: "glass"}},
		{"an ordinary role in an emergency", "cannot be requested", Request{Kind: "emergency", Role: "helper"}},
		{"too long", "30 minutes", Request{Kind: "role", Role: "helper", Minutes: 31}},
		{"negative", "30 minutes", Request{Kind: "role", Role: "helper", Minutes: -1}},
		{"too long an operation", "7 days", Request{Kind: "operation", Action: "keys.write", Minutes: 60*24*7 + 1}},
		{"too many approvals", "at most 10", Request{Kind: "operation", Action: "keys.write", Needed: 11}},
		{"another kind", "kind is", Request{Kind: "x"}},
		{"values for a role", "only an operation", Request{Kind: "role", Role: "helper", Details: authz.Details{Attributes: map[string]any{"amount": "5.00"}}}},
		{"no object", "", Request{Kind: "role", Role: "helper", ObjectType: "Tenant!", ObjectID: "1"}},
		{"an application that does not exist", "does not exist", Request{Kind: "operation", Action: "x", ObjectType: "nope.doc", ObjectID: "1"}},
	} {
		_, err := f.ask("ann", c.r)
		refused(c.what, c.why, err)
	}
	if s := (Request{Kind: "operation", Action: "release", ObjectType: "bank.payment", ObjectID: "1", Details: authz.Details{Attributes: map[string]any{"amount": "5.00"}}}).what(); !strings.Contains(s, "bank.payment:1 (") || !strings.Contains(s, "5.00") {
		t.Error("the approvers do not read what it is about:", s)
	}
	_, err := f.ask("root", Request{Kind: "operation", Action: "keys.write"})
	refused("what one may do already", "already allowed", err)

	// By default, a request is for as long as the role allows, at most an hour.
	r, err := f.ask("ann", Request{Kind: "role", Role: "helper"})
	if err != nil || r.Minutes != 30 {
		t.Fatal(r, err)
	}
	if err := f.run(f.as("ben"), func(tx *db.Tx) error {
		_, err := f.Decide(f.as("ben"), tx, r.ID, f.who["ben"], true, strings.Repeat("x", 1001))
		return err
	}); err == nil {
		t.Error("an endless comment")
	}
	may := func(n string, want bool) {
		t.Helper()
		f.ok(f.sys, func(tx *db.Tx) error {
			got, err := f.MayDecide(f.sys, tx, []Request{r}, f.who[n])
			if ok := got[r.ID]; ok != want {
				t.Errorf("%s may decide: %v", n, ok)
			}
			return err
		})
	}
	may("ben", true)
	may("ann", false)
	may("dan", false)

	// Someone suspended neither asks nor receives.
	status := func(n, s string) {
		t.Helper()
		f.ok(f.sys, func(tx *db.Tx) error {
			_, err := tx.Exec(f.sys, `UPDATE users SET status = $3 WHERE tenant_id = $1 AND id = $2`, tx.Tenant, f.who[n], s)
			return err
		})
	}
	status("ann", "suspended")
	_, err = f.ask("ann", Request{Kind: "role", Role: "helper"})
	refused("a suspended person asks", "not active", err)
	_, err = f.decide("ben", r.ID, true)
	refused("a suspended person receives", "not active", err)
	status("ann", "active")

	end := func(n string) error {
		return f.run(f.as(n), func(tx *db.Tx) error { return f.End(f.as(n), tx, r.ID, f.who[n]) })
	}
	refused("someone without a say ends it", ErrNotApprover.Error(), end("dan"))
	if err := end("cat"); err != nil {
		t.Error("an approver withdraws a request:", err)
	}
	refused("it ends twice", "already closed", end("ann"))
	review := func(n string) error {
		return f.run(f.as(n), func(tx *db.Tx) error { return f.Review(f.as(n), tx, r.ID, f.who[n], "looked") })
	}
	refused("nothing to review in an ordinary request", "nothing to review", review("ben"))
	if r, err = f.ask("ann", Request{Kind: "emergency", Role: "glass"}); err != nil {
		t.Fatal(err)
	}
	if err := review("ben"); err != nil {
		t.Error(err)
	}
	refused("a second review", "nothing to review", review("cat"))

	// What an administrator has assigned meanwhile is not taken away with the emergency.
	f.assign("glass", "ann")
	if err := end("ann"); err != nil {
		t.Error(err)
	}
	if !f.may("ann", "keys.write") {
		t.Error("the end of temporary access took a lasting role")
	}
}

// Each request writes to up to fifty people, so nobody can have any number of them open.
func TestRequestsInARow(t *testing.T) {
	f := setup(t)
	f.role(authz.Role{Name: "helper", Permissions: []string{"tenant:users.read"}, Settings: authz.RoleSettings{Requestable: true, MaxMinutes: 60, Approvals: 1}})
	var err error
	for range maxWaiting + 1 {
		if err != nil {
			t.Fatal("refused early:", err)
		}
		_, err = f.ask("ben", Request{Kind: "role", Role: "helper"})
	}
	if err == nil {
		t.Errorf("%d requests are waiting", maxWaiting+1)
	}
	// Nor as many as somebody likes, one after the other.
	for n := range maxWaiting + 1 {
		r, err := f.ask("ann", Request{Kind: "role", Role: "helper"})
		if (err == nil) != (n < maxWaiting) {
			t.Fatal("after", n, "that were withdrawn:", err)
		}
		if err == nil {
			f.ok(f.sys, func(tx *db.Tx) error { return f.End(f.sys, tx, r.ID, f.who["ann"]) })
		}
	}
}

func TestReviewRules(t *testing.T) {
	f := setup(t)
	var g, inner directory.Group
	member := func(g directory.Group, n authz.Node) authz.Tuple {
		return authz.Tuple{Object: authz.Ref{Type: "group", ID: g.ID.String()}, Relation: "member", Subject: n}
	}
	node := func(g directory.Group) authz.Node {
		return authz.Node{Ref: authz.Ref{Type: "group", ID: g.ID.String()}, Rel: "member"}
	}
	f.ok(f.sys, func(tx *db.Tx) (err error) {
		if g, err = f.Authn.Dir.SaveGroup(f.sys, tx, directory.Group{Name: "Outer"}); err != nil {
			return err
		}
		if inner, err = f.Authn.Dir.SaveGroup(f.sys, tx, directory.Group{Name: "Inner"}); err != nil {
			return err
		}
		if err := f.Authz.Assign(f.sys, tx, authz.Assignment{Role: "auditor", Scope: f.root, Subject: node(g)}); err != nil {
			return err
		}
		return f.Authz.Write(f.sys, tx, "", []authz.Tuple{member(g, node(inner)), member(inner, f.user("dan"))}, nil)
	})
	root := f.as("root")
	begin := func(name string, fl ReviewFilter, due time.Duration) (v Review, err error) {
		err = f.run(root, func(tx *db.Tx) (err error) {
			v, err = f.StartReview(root, tx, name, fl, time.Now().Add(due))
			return err
		})
		return v, err
	}
	for what, err := range map[string]error{
		"no name":  func() error { _, err := begin(" ", ReviewFilter{Role: "auditor"}, time.Hour); return err }(),
		"past":     func() error { _, err := begin("x", ReviewFilter{Role: "auditor"}, -time.Hour); return err }(),
		"no match": func() error { _, err := begin("x", ReviewFilter{Role: "nothing"}, time.Hour); return err }(),
	} {
		if err == nil {
			t.Error(what)
		}
	}
	v, err := begin("Auditors", ReviewFilter{Role: "auditor"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	decide := func(n string, keep bool) error {
		return f.run(f.as(n), func(tx *db.Tx) error { return f.DecideItem(f.as(n), tx, v.ID, 1, keep) })
	}
	if err := decide("dan", true); err == nil || !strings.Contains(err.Error(), "group gives you") {
		t.Error("dan confirms access through a group in a group:", err)
	}
	shut := func() (n int, err error) {
		err = f.run(root, func(tx *db.Tx) (err error) { n, err = f.CloseReview(root, tx, v.ID); return err })
		return n, err
	}
	// Somebody closes the review while the decision is being stored: it counts all the same.
	closed := make(chan error, 1)
	n := 0
	if err := f.run(root, func(tx *db.Tx) error {
		if err := f.DecideItem(root, tx, v.ID, 1, false); err != nil {
			return err
		}
		go func() { m, err := shut(); n = m; closed <- err }()
		testkit.Waiting(t, f.db, 1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-closed; n != 1 || err != nil || f.may("dan", "audit.read") {
		t.Error("the withdrawn role is still there", n, err)
	}
	if _, err := shut(); err == nil {
		t.Error("closed twice")
	}

	// A review of a group is about its members; one of unused access leaves out what is used.
	if v, err = begin("Inner", ReviewFilter{Group: &inner.ID}, time.Hour); err != nil || v.Items != 1 {
		t.Error(v, err)
	}
	f.assign("auditor", "ann")
	f.assign("auditor", "dan")
	f.ok(f.sys, func(tx *db.Tx) error {
		_, err := tx.Exec(f.sys, `INSERT INTO permission_usage (tenant_id, principal_id, object_type, action, last_used) VALUES ($1,$2,'tenant','audit.read',current_date - 1)`, tx.Tenant, f.who["ann"])
		return err
	})
	if v, err = begin("Unused", ReviewFilter{Role: "auditor", StaleDays: 30}, time.Hour); err != nil || v.Items != 1 {
		t.Error("used access is in a review of unused access:", v, err)
	}
	// Undecided access stays unless the review says otherwise.
	if n, err := shut(); n != 0 || err != nil || !f.may("dan", "audit.read") {
		t.Error(n, err)
	}
}

func TestFindings(t *testing.T) {
	f := setup(t)
	f.role(authz.Role{Name: "free", Permissions: []string{"*:*"}, Settings: authz.RoleSettings{Requestable: true, MaxMinutes: 30}})
	f.assign("auditor", "ann")
	f.ok(f.sys, func(tx *db.Tx) error {
		for _, name := range []string{"Bosses", "Nobody"} {
			g, err := f.Authn.Dir.SaveGroup(f.sys, tx, directory.Group{Name: name})
			if err != nil {
				return err
			}
			at := authz.Ref{Type: "group", ID: g.ID.String()}
			if err := f.Authz.Assign(f.sys, tx, authz.Assignment{Role: "free", Scope: f.root, Subject: authz.Node{Ref: at, Rel: "member"}}); err != nil {
				return err
			}
			if name == "Bosses" {
				if err := f.Authz.Write(f.sys, tx, "", []authz.Tuple{{Object: at, Relation: "member", Subject: f.user("cat")}}, nil); err != nil {
					return err
				}
			}
		}
		app, err := authz.SaveApp(f.sys, tx, authz.App{Slug: "bank", Name: "Bank"})
		if err != nil {
			return err
		}
		n, err := authz.SaveDraft(f.sys, tx, app.ID, 0, authz.Version{Model: []byte(`{"types":{"payment":{"relations":{"clerk":{"subjects":["user"]}},"actions":{"release":["clerk"]}}}}`)})
		if err != nil {
			return err
		}
		if err := errors.Join(authz.Submit(f.sys, tx, app.ID, n), f.Authz.Activate(f.sys, tx, app.ID, n)); err != nil {
			return err
		}
		pay := authz.Ref{Type: "bank.payment", ID: "1"}
		if err := f.Authz.Write(f.sys, tx, "", []authz.Tuple{{Object: pay, Relation: "clerk", Subject: f.user("ben")}, {Object: pay, Relation: "denied", Subject: f.user("ben")}, {Object: pay, Relation: "denied.release", Subject: f.user("ben")}}, nil); err != nil {
			return err
		}
		_, err = tx.Exec(f.sys, `UPDATE users SET status = 'suspended' WHERE tenant_id = $1 AND id = $2`, tx.Tenant, f.who["ann"])
		return err
	})
	// No change can break the rule, but data can come from a time before it or from a repair by hand.
	f.role(authz.Role{Name: "a", Permissions: []string{"tenant:keys.read"}})
	f.role(authz.Role{Name: "b", Permissions: []string{"tenant:keys.write"}})
	f.assign("a", "dan")
	f.ok(f.sys, func(tx *db.Tx) error {
		if _, err := f.Authz.AddSoDRule(f.sys, tx, authz.SoDRule{Name: "four eyes", Roles: []string{"a", "b"}, MaxHeld: 1}); err != nil {
			return err
		}
		_, err := tx.Exec(f.sys, `INSERT INTO tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_rel) VALUES ($1, 'tenant', $2, 'role.b', 'user', $3, '')`, tx.Tenant, f.t.String(), f.who["dan"].String())
		return err
	})
	var fs []Finding
	f.ok(f.sys, func(tx *db.Tx) (err error) { fs, err = f.Analyze(f.sys, tx, 0); return err })
	got := map[string]string{}
	for i, x := range fs {
		if x.Kind == "contradiction" && !strings.Contains(x.Detail, "clerk") {
			t.Error("a denial contradicts no denial:", x.Detail)
		}
		got[x.Kind+" "+x.Name] = x.Level
		if i > 0 && fs[i-1].Level == "info" && x.Level != "info" {
			t.Error("the important ones are not first")
		}
	}
	for k, level := range map[string]string{"empty_group Nobody": "info", "suspended_with_access ann": "info", "indirect_owner cat": "warning", "self_service_role free": "critical", "separation_of_duties dan": "critical", "contradiction ben": "info"} {
		if got[k] != level {
			t.Errorf("%s: %q in %v", k, got[k], got)
		}
	}
	for _, k := range []string{"dormant ann", "unused ann", "indirect_owner root", "empty_group Bosses"} {
		if got[k] != "" {
			t.Error("false alarm:", k)
		}
	}
}

// Those who may approve are told, also if many who may not come before them in the directory.
func TestApproversAreFound(t *testing.T) {
	f := setup(t)
	f.ok(f.sys, func(tx *db.Tx) error {
		for i := range 60 {
			u, err := f.Authn.Dir.CreateUser(f.sys, tx, directory.User{Username: fmt.Sprint("reader", i)})
			if err != nil {
				return err
			}
			if err := f.Authz.Assign(f.sys, tx, authz.Assignment{Role: "auditor", Scope: f.root, Subject: authz.Node{Ref: authz.Ref{Type: "user", ID: u.ID.String()}}}); err != nil {
				return err
			}
		}
		mail := "zoe@x.test"
		zoe, err := f.Authn.Dir.CreateUser(f.sys, tx, directory.User{Username: "zoe", Email: &mail, EmailVerified: true})
		f.who["zoe"] = zoe.ID
		return err
	})
	f.assign("approver", "zoe")
	f.role(authz.Role{Name: "handy", Permissions: []string{"tenant:users.read"}, Settings: authz.RoleSettings{Requestable: true, Approvals: 1, MaxMinutes: 30}})
	if _, err := f.ask("ann", Request{Kind: "role", Role: "handy", Minutes: 5}); err != nil {
		t.Fatal(err)
	}
	f.ok(f.sys, func(tx *db.Tx) error {
		n, err := db.Column[int](f.sys, tx, `SELECT count(*)::int FROM outbox WHERE tenant_id = $1 AND kind = 'email'`, tx.Tenant)
		if err == nil && n[0] != 4 { // ben, cat, root and zoe
			t.Error("told:", n[0])
		}
		return err
	})
}

// A look back belongs to one person, and a withdrawal is about the access that was seen.
func TestReviewsMeetChanges(t *testing.T) {
	f := setup(t)
	f.role(authz.Role{Name: "breakglass", Permissions: []string{"*:*"}, Settings: authz.RoleSettings{Emergency: true, MaxMinutes: 60}})
	r, err := f.ask("root", Request{Kind: "emergency", Role: "breakglass"})
	if err != nil {
		t.Fatal(err)
	}
	look := func(n string) func(*db.Tx) error {
		return func(tx *db.Tx) error { return f.Review(f.as(n), tx, r.ID, f.who[n], "seen by "+n) }
	}
	second := make(chan error, 1)
	f.ok(f.as("ben"), func(tx *db.Tx) error {
		if err := look("ben")(tx); err != nil {
			return err
		}
		go func() { second <- f.run(f.as("cat"), look("cat")) }()
		testkit.Waiting(t, f.db, 1)
		return nil
	})
	if err := <-second; !errors.As(err, new(authz.Invalid)) {
		t.Error("both have looked:", err)
	}

	soon, later := time.Now().Add(time.Hour), time.Now().Add(48*time.Hour)
	give := func(until time.Time) {
		f.ok(f.sys, func(tx *db.Tx) error {
			return f.Authz.Assign(f.sys, tx, authz.Assignment{Role: "auditor", Scope: f.root, Subject: f.user("dan"), ExpiresAt: &until})
		})
	}
	give(soon)
	root := f.as("root")
	var v Review
	f.ok(root, func(tx *db.Tx) (err error) {
		if v, err = f.StartReview(root, tx, "Auditors", ReviewFilter{Role: "auditor"}, later); err != nil {
			return err
		}
		return f.DecideItem(root, tx, v.ID, 1, false)
	})
	give(later)
	f.ok(root, func(tx *db.Tx) error {
		if n, err := f.CloseReview(root, tx, v.ID); err != nil || n != 0 {
			t.Error("removed:", n, err)
		}
		return nil
	})
	if !f.may("dan", "audit.read") {
		t.Error("what was given after the review began is gone")
	}
}

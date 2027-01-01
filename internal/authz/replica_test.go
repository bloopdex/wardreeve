package authz_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/google/uuid"
)

// A replica that follows the feed knows what a new one is told, and both decide like the server.
func TestReplicaFollows(t *testing.T) {
	d := testkit.Open(t)
	e := authz.NewEngine(d)
	dir := &directory.Directory{Authz: e}
	ctx := authz.AsSystem(context.Background())
	tenant := testkit.Tenant(t, d, "one")
	do := func(fn func(*db.Tx) error) {
		t.Helper()
		if err := d.InTenant(ctx, tenant, fn); err != nil {
			t.Fatal(err)
		}
	}
	var app, other authz.App
	publish := func(tx *db.Tx, id uuid.UUID, policies string) error {
		n, err := authz.SaveDraft(ctx, tx, id, 0, authz.Version{Model: []byte(authz.TestModel), Policies: policies})
		if err == nil {
			err = authz.Submit(ctx, tx, id, n)
		}
		if err == nil {
			err = e.Activate(ctx, tx, id, n)
		}
		return err
	}
	do(func(tx *db.Tx) (err error) {
		if err = authz.CreateBuiltinRoles(ctx, tx); err != nil {
			return err
		}
		if app, err = authz.SaveApp(ctx, tx, authz.App{Slug: "app", Name: "App", Audience: "https://app.test"}); err != nil {
			return err
		}
		if other, err = authz.SaveApp(ctx, tx, authz.App{Slug: "other", Name: "Other", Audience: "https://other.test"}); err != nil {
			return err
		}
		return publish(tx, other.ID, "")
	})
	fetch := func(after string) []byte {
		t.Helper()
		var raw []byte
		if err := d.Consistent(ctx, tenant, func(tx *db.Tx) error {
			a, err := authz.GetApp(ctx, tx, app.ID)
			if err != nil {
				return err
			}
			b, err := authz.MakeBundle(ctx, tx, a, after, true)
			if err == nil {
				raw, err = json.Marshal(b)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return raw
	}

	var r authz.Replica
	if err := r.Apply(fetch("")); err != nil {
		t.Fatal(err)
	}
	if d, ok := r.Decide(authz.Request{Principal: "x", Action: "read", Resource: authz.Resource{Ref: authz.Ref{Type: "app.document", ID: "1"}}}, time.Now()); !ok || d.Reason != authz.ReasonNoPolicy {
		t.Errorf("without a policy: %+v", d)
	}

	rng := rand.New(rand.NewPCG(7, 9))
	var users []directory.User
	var groups []directory.Group
	pick := func(n int) int { return rng.IntN(n) }
	texts := []string{"", authz.TestPolicies, `@id("all") permit(principal, action == Action::"read", resource) when { principal has department && principal.department == "finance" };`,
		`@id("calm") forbid(principal, action, resource) when { context.sys.emergency };`}
	n := 0
	steps := []func(*db.Tx) error{
		func(tx *db.Tx) error {
			n++
			u, err := dir.CreateUser(ctx, tx, directory.User{Kind: "human", Username: fmt.Sprintf("u%d", n), Status: "active", Attributes: map[string]any{"clearance": json.Number("9007199254740993")}})
			users = append(users, u)
			return err
		},
		func(tx *db.Tx) error {
			n++
			g, err := dir.SaveGroup(ctx, tx, directory.Group{Kind: "group", Name: fmt.Sprintf("g%d", n)})
			groups = append(groups, g)
			return err
		},
		func(tx *db.Tx) error {
			i := pick(len(users))
			u := users[i]
			u.Status = []string{"active", "suspended"}[pick(2)]
			u.Attributes = map[string]any{"department": []string{"finance", "sales"}[pick(2)]}
			var err error
			users[i], err = dir.UpdateUser(ctx, tx, u)
			return err
		},
		func(tx *db.Tx) error {
			if len(users) < 4 {
				return nil
			}
			i := pick(len(users))
			id := users[i].ID
			users = slices.Delete(users, i, i+1)
			return dir.DeleteUser(ctx, tx, id)
		},
		func(tx *db.Tx) error {
			if len(groups) < 3 {
				return nil
			}
			i := pick(len(groups))
			id := groups[i].ID
			groups = slices.Delete(groups, i, i+1)
			return dir.DeleteGroup(ctx, tx, id)
		},
		func(tx *db.Tx) error {
			m, err := directory.MemberTuple(groups[pick(len(groups))].ID, []string{"member", "manager"}[pick(2)], "user", users[pick(len(users))].ID.String())
			if err != nil {
				return err
			}
			if pick(3) == 0 {
				return e.Write(ctx, tx, "", nil, []authz.Tuple{m})
			}
			return e.Write(ctx, tx, "", []authz.Tuple{m}, nil)
		},
		func(tx *db.Tx) error {
			slug := []string{"app", "app", "other"}[pick(3)]
			x := authz.Tuple{Object: authz.Ref{Type: slug + ".document", ID: fmt.Sprint(pick(4))}, Relation: []string{"viewer", "editor", "owner"}[pick(3)], Subject: authz.Node{Ref: authz.Ref{Type: "user", ID: users[pick(len(users))].ID.String()}}}
			if x.Relation != "owner" && pick(2) == 0 {
				x.Subject = authz.Node{Ref: authz.Ref{Type: "group", ID: groups[pick(len(groups))].ID.String()}, Rel: "member"}
			}
			if pick(4) == 0 {
				return e.Write(ctx, tx, slug, nil, []authz.Tuple{x})
			}
			return e.Write(ctx, tx, slug, []authz.Tuple{x}, nil)
		},
		func(tx *db.Tx) error {
			return e.PutRole(ctx, tx, authz.Role{Name: "editor", Permissions: [][]string{{"app.*:read"}, {"app.document:write", "app.document:read"}, {"other.*:read"}}[pick(3)]})
		},
		func(tx *db.Tx) error {
			scope := authz.Ref{Type: "tenant", ID: tenant.String()}
			if pick(2) == 0 {
				scope = authz.Ref{Type: "application", ID: []uuid.UUID{app.ID, other.ID}[pick(2)].String()}
			}
			if err := e.PutRole(ctx, tx, authz.Role{Name: "editor", Permissions: []string{"app.*:read"}}); err != nil {
				return err
			}
			return e.Assign(ctx, tx, authz.Assignment{Role: "editor", Scope: scope, Subject: authz.Node{Ref: authz.Ref{Type: "user", ID: users[pick(len(users))].ID.String()}}, Source: []string{"", "emergency:1", "request:1"}[pick(3)]})
		},
		func(tx *db.Tx) error { return publish(tx, app.ID, texts[pick(4)]) },
	}
	for range 3 {
		do(steps[0])
		do(steps[1])
	}
	allowed, total := 0, 0
	rounds := 150
	if testing.Short() {
		rounds = 20
	}
	for round := range rounds {
		for range 1 + pick(3) {
			do(steps[pick(len(steps))])
		}
		if err := r.Apply(fetch(r.Revision)); err != nil {
			t.Fatal(err)
		}
		var whole authz.Replica
		if err := whole.Apply(fetch("")); err != nil {
			t.Fatal(err)
		}
		a, b := r.Contents(), whole.Contents()
		for i := range a {
			if !reflect.DeepEqual(a[i], b[i]) && fmt.Sprint(a[i]) != fmt.Sprint(b[i]) {
				t.Fatalf("round %d, part %d: the feed gives\n%v\nand everything gives\n%v", round, i, a[i], b[i])
			}
		}
		var qs []authz.Request
		for _, u := range append(users, directory.User{ID: uuid.New()}) {
			for _, action := range []string{"read", "write", "delete", "export", "pay"} {
				qs = append(qs, authz.Request{Principal: u.ID.String(), Action: action, Context: map[string]any{"amount": json.Number("5")}, Supports: []string{"mask_fields"},
					Session:  authz.Session{Present: true, AAL: 2, AuthAt: time.Now()},
					Resource: authz.Resource{Ref: authz.Ref{Type: "app.document", ID: fmt.Sprint(pick(4))}, Attributes: map[string]any{"class": []string{"x", "secret"}[pick(2)], "level": json.Number("9007199254740992")}}})
			}
		}
		ds, err := e.Check(ctx, tenant, qs, authz.Options{})
		if err != nil {
			t.Fatal(err)
		}
		for i, q := range qs {
			got, ok := r.Decide(q, time.Now())
			if !ok {
				if got.Allowed && !slices.ContainsFunc(got.Obligations, func(o authz.Obligation) bool { return o.Kind == "audit" }) && got.Reason != authz.ReasonApproval {
					t.Fatalf("round %d: %+v is left to the server although %+v", round, q, got)
				}
				continue
			}
			total++
			if got.Allowed {
				allowed++
			}
			if got.Result != ds[i].Result || got.Reason != ds[i].Reason || !reflect.DeepEqual(got.Obligations, ds[i].Obligations) || got.Version != ds[i].Version || got.Revision != ds[i].Revision {
				t.Fatalf("round %d: %+v\nthe agent says  %+v\nthe server says %+v", round, q, got, ds[i])
			}
		}
	}
	if !testing.Short() && allowed < total/20 {
		t.Errorf("only %d of %d were allowed", allowed, total)
	}

	// Nothing about another application's objects gets to the agent.
	raw := fetch("")
	if s := string(raw); strings.Contains(s, "other.document") || strings.Contains(s, other.ID.String()) {
		t.Error("the bundle speaks of another application")
	}

	// Changes that do not continue, from another history, or that were cleaned up.
	old := r.Revision
	do(steps[0])
	next := fetch(old)
	if err := r.Apply(next); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(next); !errors.Is(err, authz.ErrGap) {
		t.Errorf("changes applied twice: %v", err)
	}
	do(func(tx *db.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM changes WHERE tenant_id = $1`, tenant)
		return err
	})
	var b authz.Bundle
	json.Unmarshal(fetch(old), &b)
	if b.After != "" || len(b.Users) == 0 {
		t.Error("a gap in the feed is passed over")
	}
	json.Unmarshal(fetch(r.Revision), &b)
	if b.After != r.Revision {
		t.Error("nothing new, and yet everything is sent")
	}
	if _, err := d.Pool.Exec(ctx, `SELECT 1`); err != nil {
		t.Fatal(err)
	}
	do(func(tx *db.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE tenants SET epoch = epoch + 1 WHERE id = $1`, tenant)
		return err
	})
	b = authz.Bundle{}
	json.Unmarshal(fetch(r.Revision), &b)
	if b.After != "" {
		t.Error("after a restore the changes of another history are sent")
	}
	if err := r.Apply([]byte(`{"format":"authz-bundle/2"}`)); err == nil {
		t.Error("an unknown format is taken")
	}
}

// What the agent does not hold it must not decide about, however the policy spells it.
func TestReplicaLeavesToTheCenter(t *testing.T) {
	at := func(policies string) *authz.Replica {
		t.Helper()
		model, err := json.Marshal(json.RawMessage(authz.TestModel))
		if err != nil {
			t.Fatal(err)
		}
		text, _ := json.Marshal(policies)
		var r authz.Replica
		if err := r.Apply(fmt.Appendf(nil, `{"format": "authz-bundle/1", "tenant": "0199c0de-0000-7000-8000-000000000000", "revision": "1", "status": "active", "app": {"slug": "app", "audience": "https://app.test"}, "policy": {"version": 1, "model": %s, "policies": %s}}`, model, text)); err != nil {
			t.Fatal(policies, err)
		}
		return &r
	}
	q := authz.Request{Principal: "x", Action: "read", Resource: authz.Resource{Ref: authz.Ref{Type: "app.document", ID: "1"}}}
	in := q
	in.Session.Present = true
	for condition, leaves := range map[string][2]bool{
		`context.sys.emergency`:                                 {false, false},
		`context.sys.approvals > 0`:                             {true, true},
		`context.sys["\u{61}pprovals"] > 0`:                     {true, true},
		`context["sys"]["approv\x61ls"] > 0`:                    {true, true},
		`(if true then context else context).sys.approvals > 0`: {true, true},
		`context.sys has risk && context.sys.risk > 1`:          {false, true},
		`context.sys has "r\u{69}sk"`:                           {false, true},
		`context.sys.emergency // approvals, risk`:              {false, false},
	} {
		r := at("forbid(principal, action, resource) when { " + condition + "\n};")
		if got := [2]bool{!r.Knows(q), !r.Knows(in)}; got != leaves {
			t.Errorf("%s: left to the center %v, want %v", condition, got, leaves)
		}
	}
}

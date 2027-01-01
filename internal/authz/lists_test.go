package authz

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/client"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/google/uuid"
)

// Whatever the policies say, a list used as a filter shows nothing that a check refuses, and an agent answers as the server.
// The application holds objects that Wardreeve never heard of, and containers that only it knows.
func TestListsKeepToPolicies(t *testing.T) {
	pool := []string{
		`forbid(principal, action, resource == document::"2");`,
		`forbid(principal, action == Action::"read", resource in folder::"1");`,
		`forbid(principal, action, resource) when { resource in folder::"2" } unless { principal has clearance && principal.clearance > 3 };`,
		`forbid(principal, action, resource is document) when { resource == document::"3" && resource.class == "secret" };`,
		`forbid(principal, action, resource is document in folder::"3") when { resource.class == "secret" };`,
		`forbid(principal, action == Action::"write", resource is document) when { resource has locked && resource.locked };`,
		`forbid(principal, action, resource) unless { resource in [folder::"1", folder::"4"] };`,
		`forbid(principal, action, resource) when { context.sys.relations.contains("owner") };`,
		`forbid(principal, action, resource is document) when { resource in folder::"1" && resource in folder::"2" };`,
		`forbid(principal, action, resource in folder::"1") unless { resource in folder::"3" };`,
		`forbid(principal, action, resource is document) when { resource in folder::"2" || resource == document::"1" };`,
		`permit(principal, action == Action::"write", resource in folder::"1") when { resource in folder::"4" };`,
		`permit(principal, action == Action::"read", resource in folder::"4");`,
		`permit(principal, action, resource == document::"4") when { principal has department && principal.department == "finance" };`,
		`permit(principal, action == Action::"read", resource is document) when { resource.class == "x" };`,
		`permit(principal, action == Action::"export", resource is document) when { principal.groups.contains("g1") };`,
		`@obligation("require_approval 1") permit(principal, action == Action::"pay", resource);`,
		`forbid(principal in Group::"g1", action, resource is document) when { resource.class == "secret" };`,
		`forbid(principal in Group::"g2", action, resource in folder::"2");`,
		`@obligation("mask_fields class") permit(principal, action == Action::"read", resource is document) when { context.sys.granted };`,
		`@obligation("no_export") permit(principal, action == Action::"write", resource in folder::"5") when { principal.groups.contains("g3") };`,
	}
	f := setup(t, "")
	users := []string{f.user("u1"), f.user("u2"), f.user("u3")}
	groups := []string{f.group("g1"), f.group("g2"), f.group("g3")}
	names := strings.NewReplacer(`Group::"g1"`, `Group::"`+groups[0]+`"`, `Group::"g2"`, `Group::"`+groups[1]+`"`)
	set := mustSet(t, testModel, "")
	f.do(func(tx *db.Tx) error {
		for name, p := range map[string][]string{"reader": {"app.*:read"}, "editor": {"app.document:write", "app.document:read"}, "boss": {"*:*"}} {
			if err := f.e.PutRole(f.sys, tx, Role{Name: name, Permissions: p}); err != nil {
				return err
			}
		}
		_, err := tx.Exec(f.sys, `UPDATE users SET attributes = '{"clearance": 5, "department": "finance"}' WHERE id = $1`, users[0])
		return err
	})
	// Everybody acts for everybody else, one only for one document.
	id := func(u string) *uuid.UUID { x := uuid.MustParse(u); return &x }
	f.do(func(tx *db.Tx) error {
		for i, from := range users {
			for j, to := range users {
				on := "*"
				if i == 0 && j == 1 {
					on = "3"
				}
				if i != j {
					if _, _, err := f.e.Delegate(f.sys, tx, Delegation{DelegatorID: *id(from), DelegateeID: id(to), Actions: []string{"read", "write"}, ObjectType: "app.document", ObjectID: on, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
	worlds := 150
	if testing.Short() {
		worlds = 15
	}
	shown, unsure, alone, asked := 0, 0, 0, 0
	for seed := range uint64(worlds) {
		rng := rand.New(rand.NewPCG(seed, 3))
		w := randomWorld(rng, set.Model, users, groups, f.here(), Ref{"application", f.app.String()})
		var policies strings.Builder
		for i := range 1 + rng.IntN(3) {
			fmt.Fprintf(&policies, "@id(\"p%d\") %s\n", i, names.Replace(pool[rng.IntN(len(pool))]))
		}
		n := 0
		f.do(func(tx *db.Tx) (err error) {
			if _, err = tx.Exec(f.sys, `DELETE FROM tuples WHERE tenant_id = $1`, f.tenant); err != nil {
				return err
			}
			if err = tx.BumpRevision(f.sys); err != nil {
				return err
			}
			if err = put(f.sys, tx, w.tuples); err != nil {
				return err
			}
			if n, err = SaveDraft(f.sys, tx, f.app, 0, Version{Model: []byte(testModel), Policies: policies.String()}); err == nil {
				if err = Submit(f.sys, tx, f.app, n); err == nil {
					err = f.e.Activate(f.sys, tx, f.app, n)
				}
			}
			return err
		})
		parents := map[Ref][]Ref{}
		for _, x := range w.tuples {
			if x.Relation == "parent" {
				parents[x.Object] = append(parents[x.Object], x.Subject.Ref)
			}
		}
		var agent Replica
		f.do(func(tx *db.Tx) error {
			app, err := GetApp(f.sys, tx, f.app)
			if err != nil {
				return err
			}
			b, err := MakeBundle(f.sys, tx, app, "", true)
			if err != nil {
				return err
			}
			raw, _ := json.Marshal(b)
			return agent.Apply(raw)
		})
		f.do(func(tx *db.Tx) error {
			for i := range 2 * len(users) {
				u, boss := users[i%len(users)], ""
				if i >= len(users) {
					boss = users[(i+1+rng.IntN(2))%len(users)]
				}
				for _, action := range []string{"read", "write", "export", "pay"} {
					var supports []string
					if rng.IntN(2) == 0 {
						supports = []string{"mask_fields"}
					}
					l, err := f.e.ListObjects(f.sys, tx, Request{Principal: u, OnBehalfOf: boss, Action: action, Supports: supports, Resource: Resource{Ref: Ref{"app.document", ""}}})
					if err != nil {
						return err
					}
					for id := range 7 { // the last three are new to Wardreeve
						o := Ref{"app.document", fmt.Sprint(id + 1)}
						r := Request{Principal: u, OnBehalfOf: boss, Action: action, Supports: supports, Resource: Resource{Ref: o, Attributes: map[string]any{"class": []string{"x", "secret"}[rng.IntN(2)], "locked": rng.IntN(2) == 0}}}
						for range rng.IntN(3) { // containers that only the application knows
							r.Resource.Parents = append(r.Resource.Parents, Ref{"app.folder", fmt.Sprint(1 + rng.IntN(5))})
						}
						ds, err := f.e.CheckTx(f.sys, tx, []Request{r}, Options{})
						if err != nil {
							return err
						}
						if d, ok := agent.Decide(r, time.Now()); ok && (d.Result != ds[0].Result || d.Reason != ds[0].Reason) {
							t.Fatalf("seed %d: %s %+v: the agent says %s %s, and the server %s %s\n%s%v", seed, action, r.Resource, d.Result, d.Reason, ds[0].Result, ds[0].Reason, policies.String(), w.tuples)
						} else if ok {
							alone++
						}
						above := append([]Ref{o}, r.Resource.Parents...)
						for i := 0; i < len(above); i++ {
							for _, p := range parents[above[i]] {
								if !slices.Contains(above, p) {
									above = append(above, p)
								}
							}
						}
						var filter client.Objects // as every library reads it
						raw, _ := json.Marshal(l)
						if err := json.Unmarshal(raw, &filter); err != nil {
							return err
						}
						var inside []client.Ref
						for _, x := range above {
							inside = append(inside, client.Ref(x))
						}
						yes, sure := filter.Allows(inside[0], inside[1:]...)
						if asked++; sure && yes {
							shown++
						} else if !sure {
							unsure++
						}
						// A no may be too strict for an object in containers that only the application knows: one of them grants, and
						// another lifts a prohibition. Each alone is refused.
						strict := !yes && len(r.Resource.Parents) > 0 && slices.ContainsFunc(filter.Except, func(x client.Ref) bool { return slices.Contains(inside, x) })
						if sure && yes != ds[0].Allowed && !strict {
							t.Fatalf("seed %d: for %q %s %+v: the list says %v, and the check %v: %s\nlist %+v\n%s%v", seed, boss, action, r.Resource, yes, ds[0].Allowed, ds[0].Reason, l, policies.String(), w.tuples)
						}
					}
				}
			}
			return nil
		})
	}
	if shown < asked/20 || unsure > asked/2 || alone < asked/3 {
		t.Fatalf("the sample is one-sided: %d of %d shown, %d unsure, %d decided by the agent", shown, asked, unsure, alone)
	}
	t.Logf("%d questions, %d in lists, %d unsure, %d decided by the agent", asked, shown, unsure, alone)
}

// What depends on who acts for somebody else, and on what only the application knows, is left to a check.
func TestListForSomebodyElse(t *testing.T) {
	f := setup(t, "")
	ana, bob, team := f.user("ana"), f.user("bob"), f.group("contractors")
	f.application("late", testModel, `@id("contractors") forbid(principal in Group::"`+team+`", action, resource is document) when { resource.class == "secret" };`)
	from, to := uuid.MustParse(ana), uuid.MustParse(bob)
	f.do(func(tx *db.Tx) error {
		if err := tx.BumpRevision(f.sys); err != nil {
			return err
		}
		if err := put(f.sys, tx, []Tuple{{Object: Ref{"late.document", "1"}, Relation: "viewer", Subject: Node{Ref: Ref{"user", ana}}}, {Object: Ref{"group", team}, Relation: "member", Subject: Node{Ref: Ref{"user", bob}}}}); err != nil {
			return err
		}
		_, _, err := f.e.Delegate(f.sys, tx, Delegation{DelegatorID: from, DelegateeID: &to, Actions: []string{"read"}, ObjectType: "late.document", ObjectID: "*", ExpiresAt: time.Now().Add(time.Hour)})
		return err
	})
	f.do(func(tx *db.Tx) error {
		r := Request{Principal: bob, OnBehalfOf: ana, Action: "read", Resource: Resource{Ref: Ref{"late.document", ""}}}
		l, err := f.e.ListObjects(f.sys, tx, r)
		if err != nil {
			return err
		}
		if len(l.IDs) != 0 || !slices.Equal(l.Conditional, []string{"1"}) {
			t.Errorf("%+v", l)
		}
		r.Principal, r.OnBehalfOf = ana, ""
		if l, err = f.e.ListObjects(f.sys, tx, r); err == nil && !slices.Equal(l.IDs, []string{"1"}) {
			t.Errorf("for herself: %+v", l)
		}
		return err
	})
}

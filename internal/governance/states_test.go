package governance

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/google/uuid"
)

// What a request should be, kept beside the program in the simplest way that is right.
type expected struct {
	id     uuid.UUID
	who    string
	amount string // of an operation; empty: the role
	state  string
	yes    []string // who approved
	over   bool     // its time has passed
}

// Long random lives of requests, with people who are suspended and approvers who lose the right meanwhile. After each
// step every request is in the state that the rules say, and exactly what is approved, unused and in time opens something.
func TestRequestsFollowTheRules(t *testing.T) {
	f := setup(t)
	f.role(authz.Role{Name: "keymaster", Permissions: []string{"tenant:keys.write"}, Settings: authz.RoleSettings{Requestable: true, Approvals: 2, MaxMinutes: 30}})
	f.ok(f.sys, func(tx *db.Tx) error {
		app, err := authz.SaveApp(f.sys, tx, authz.App{Slug: "bank", Name: "Bank", Audience: "https://bank"})
		if err != nil {
			return err
		}
		n, err := authz.SaveDraft(f.sys, tx, app.ID, 0, authz.Version{Model: []byte(`{"types":{"payment":{"attributes":{"amount":"decimal"},"relations":{"clerk":{"subjects":["user"]}},"actions":{"release":["clerk"]}}}}`),
			Policies: `@id("four-eyes") @obligation("require_approval 2, amount") permit(principal, action, resource is payment) when { context.sys.granted };`})
		if err == nil {
			err = authz.Submit(f.sys, tx, app.ID, n)
		}
		if err == nil {
			err = f.Authz.Activate(f.sys, tx, app.ID, n)
		}
		if err != nil {
			return err
		}
		clerk := func(n string) authz.Tuple {
			return authz.Tuple{Object: authz.Ref{Type: "bank.payment", ID: "1"}, Relation: "clerk", Subject: f.user(n)}
		}
		return f.Authz.Write(f.sys, tx, "", []authz.Tuple{clerk("ann"), clerk("dan")}, nil)
	})
	amounts, askers, deciders := []string{"200.00", "300.00"}, []string{"ann", "dan"}, []string{"ben", "cat", "root", "ann", "dan"}
	steps := 400
	if testing.Short() {
		steps = 60
	}
	for seed := range uint64(3) {
		rng := rand.New(rand.NewPCG(seed, 11))
		one := func(l []string) string { return l[rng.IntN(len(l))] }
		suspended, approver := map[string]bool{}, map[string]bool{"ben": true, "cat": true, "root": true}
		var all []*expected
		counts := func(r *expected) bool { return r.state == "approved" && !r.over }
		// For an operation the approvers have to have accounts that work, also later; a role was given and stays.
		standing := func(r *expected) bool {
			n := 0
			for _, w := range r.yes {
				if !suspended[w] {
					n++
				}
			}
			return r.amount == "" || n >= 2
		}
		open := func(who, amount string) bool {
			return slices.ContainsFunc(all, func(r *expected) bool { return r.who == who && r.amount == amount && counts(r) && standing(r) })
		}
		eligible := func(who string, r *expected) bool { return approver[who] && !suspended[who] && who != r.who }
		var done []string
		for range steps {
			var r *expected
			if len(all) > 0 {
				r = all[len(all)-1-rng.IntN(min(4, len(all)))] // mostly those that still live
			}
			what, want, err := "", true, error(nil)
			switch step := rng.IntN(20); {
			case step < 4 || r == nil:
				who, amount := one(askers), one(append([]string{""}, amounts...))
				q := Request{Kind: "role", Role: "keymaster"}
				if amount != "" {
					q = Request{Kind: "operation", Action: "release", ObjectType: "bank.payment", ObjectID: "1", Details: authz.Details{Attributes: map[string]any{"amount": amount}}}
				}
				waiting, withdrawn := 0, 0
				for _, x := range all {
					if x.who == who && x.state == "cancelled" {
						withdrawn++
					}
					if x.who == who && x.state == "pending" && !x.over {
						waiting++
					}
				}
				what, want = fmt.Sprintf("%s asks for %q", who, amount), !suspended[who] && !open(who, amount) && waiting < maxWaiting && withdrawn < maxWaiting
				var out Request
				if out, err = f.ask(who, q); err == nil {
					all = append(all, &expected{id: out.ID, who: who, amount: amount, state: "pending"})
				}
			case step < 12:
				who, yes := one(deciders), rng.IntN(5) > 0
				what = fmt.Sprintf("%s says %v to %s", who, yes, r.id)
				want = eligible(who, r) && r.state == "pending" && !r.over && !slices.Contains(r.yes, who) && !(yes && suspended[r.who])
				if want && !yes {
					r.state = "rejected"
				} else if want {
					left := slices.DeleteFunc(append(slices.Clone(r.yes), who), func(w string) bool { return !eligible(w, r) })
					if len(left) < 2 {
						r.yes = left
					} else if want = r.amount != "" || !open(r.who, ""); want { // a role is not given twice
						r.yes, r.state = left, "approved"
					}
				}
				_, err = f.decide(who, r.id, yes)
			case step < 13:
				who := one(deciders)
				what, want = fmt.Sprintf("%s ends %s", who, r.id), (who == r.who || eligible(who, r)) && (r.state == "pending" || r.state == "approved")
				if want {
					r.state = "cancelled"
				}
				err = f.run(f.sys, func(tx *db.Tx) error { return f.End(f.sys, tx, r.id, f.who[who]) })
			case step < 14:
				as, amount := one(append(askers, r.who, r.who, r.who)), one(append(amounts, r.amount, r.amount, r.amount)) // mostly for what it was given
				what, want = fmt.Sprintf("use %s as %s for %q", r.id, as, amount), counts(r) && r.amount != "" && standing(r) && !suspended[r.who] && as == r.who && amount == r.amount
				if want {
					r.state = "used"
				}
				err = f.run(f.sys, func(tx *db.Tx) error {
					return f.Use(f.sys, tx, r.id, authz.Request{Principal: f.who[as].String(), Action: "release", Resource: authz.Resource{Ref: authz.Ref{Type: "bank.payment", ID: "1"}, Attributes: map[string]any{"amount": amount}}})
				})
			case step < 15:
				what, r.over = "time passes for "+r.id.String(), true
				err = f.run(f.sys, func(tx *db.Tx) error {
					_, err := tx.Exec(f.sys, `UPDATE access_requests SET expires_at = now() - interval '1 second' WHERE tenant_id = $1 AND id = $2`, tx.Tenant, r.id)
					if err == nil {
						_, err = tx.Exec(f.sys, `UPDATE tuples SET expires_at = now() - interval '1 second' WHERE tenant_id = $1 AND source = $2`, tx.Tenant, "request:"+r.id.String())
					}
					return err
				})
			case step < 16:
				what = "the regular work"
				for _, x := range all {
					if x.over && (x.state == "pending" || x.state == "approved") {
						x.state = "expired"
					}
				}
				err = f.run(f.sys, func(tx *db.Tx) error { return f.Expire(f.sys, tx) })
			case step < 18:
				who := one([]string{"ann", "dan", "ben", "cat"})
				what, suspended[who] = "suspend or reactivate "+who, !suspended[who]
				err = f.run(f.sys, func(tx *db.Tx) error {
					_, err := tx.Exec(f.sys, `UPDATE users SET status = $3 WHERE tenant_id = $1 AND id = $2`, tx.Tenant, f.who[who], map[bool]string{true: "suspended", false: "active"}[suspended[who]])
					return err
				})
			default:
				who := one([]string{"ben", "cat"})
				what, approver[who] = "make or unmake the approver "+who, !approver[who]
				err = f.run(f.sys, func(tx *db.Tx) error {
					a := authz.Assignment{Role: "approver", Scope: f.root, Subject: f.user(who)}
					if approver[who] {
						return f.Authz.Assign(f.sys, tx, a)
					}
					return f.Authz.Unassign(f.sys, tx, a)
				})
			}
			done = append(done, what)
			if (err == nil) != want {
				t.Fatalf("seed %d: %s: %v, expected to work: %v\n%q", seed, what, err, want, done)
			}
			f.ok(f.sys, func(tx *db.Tx) error {
				for _, x := range all {
					if got, err := GetRequest(f.sys, tx, x.id); err != nil || got.State != x.state || x.state == "pending" && got.Approvals != len(x.yes) {
						t.Fatalf("seed %d: %+v is %+v %v\n%q", seed, *x, got, err, done)
					}
				}
				return nil
			})
			for _, who := range askers {
				for _, amount := range amounts {
					d, err := f.Authz.Check(f.sys, f.t, []authz.Request{{Principal: f.who[who].String(), Action: "release", Resource: authz.Resource{Ref: authz.Ref{Type: "bank.payment", ID: "1"}, Attributes: map[string]any{"amount": amount}}}}, authz.Options{})
					if err != nil || d[0].Allowed != (!suspended[who] && open(who, amount)) {
						t.Fatalf("seed %d: %s releases %s: %+v %v\n%q", seed, who, amount, d, err, done)
					}
				}
				if f.may(who, "keys.write") != (!suspended[who] && open(who, "")) {
					t.Fatalf("seed %d: the role of %s\n%q", seed, who, done)
				}
			}
		}
		// The next life begins with everybody as before.
		f.ok(f.sys, func(tx *db.Tx) error {
			for _, q := range []string{`DELETE FROM access_requests WHERE tenant_id = $1`, `DELETE FROM tuples WHERE tenant_id = $1 AND (source LIKE 'request:%' OR relation = 'role.approver')`, `UPDATE users SET status = 'active' WHERE tenant_id = $1`} {
				if _, err := tx.Exec(f.sys, q, tx.Tenant); err != nil {
					return err
				}
			}
			return nil
		})
		f.assign("approver", "ben")
		f.assign("approver", "cat")
	}
}

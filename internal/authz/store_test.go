package authz

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testkit.DropTemplate()
	os.Exit(code)
}

type fixture struct {
	*testing.T
	e      *Engine
	tenant uuid.UUID
	app    uuid.UUID
	sys    context.Context
}

func setup(t *testing.T, policies string) *fixture {
	d := testkit.Open(t)
	f := &fixture{T: t, e: NewEngine(d), sys: AsSystem(context.Background())}
	f.tenant = testkit.Tenant(t, d, "one")
	f.do(func(tx *db.Tx) error { return CreateBuiltinRoles(f.sys, tx) })
	f.app = f.application("app", testModel, policies)
	return f
}

func (f *fixture) try(fn func(*db.Tx) error) error {
	return f.e.DB.InTenant(f.sys, f.tenant, fn)
}

func (f *fixture) do(fn func(*db.Tx) error) {
	f.Helper()
	if err := f.try(fn); err != nil {
		f.Fatal(err)
	}
}

func (f *fixture) application(slug, model, policies string) (id uuid.UUID) {
	f.Helper()
	f.do(func(tx *db.Tx) error {
		if err := tx.QueryRow(f.sys, `INSERT INTO applications (tenant_id, slug, name, audience) VALUES ($1,$2,$2,$2) RETURNING id`, f.tenant, slug).Scan(&id); err != nil {
			return err
		}
		n, err := SaveDraft(f.sys, tx, id, 0, Version{Model: []byte(model), Policies: policies})
		if err != nil {
			return err
		}
		if err := Submit(f.sys, tx, id, n); err != nil {
			return err
		}
		return f.e.Activate(f.sys, tx, id, n)
	})
	return id
}

func (f *fixture) user(name string) (id string) {
	f.Helper()
	f.do(func(tx *db.Tx) error {
		return tx.QueryRow(f.sys, `INSERT INTO users (tenant_id, username, username_key) VALUES ($1,$2,$2) RETURNING id::text`, f.tenant, name).Scan(&id)
	})
	return id
}

func (f *fixture) group(name string) (id string) {
	f.Helper()
	f.do(func(tx *db.Tx) error {
		return tx.QueryRow(f.sys, `INSERT INTO groups (tenant_id, name, name_key) VALUES ($1,$2,$2) RETURNING id::text`, f.tenant, name).Scan(&id)
	})
	return id
}

func tup(f string, a ...any) Tuple {
	t, err := ParseTuple(fmt.Sprintf(f, a...))
	if err != nil {
		panic(err)
	}
	return t
}

func (f *fixture) write(ts ...Tuple) {
	f.Helper()
	f.do(func(tx *db.Tx) error { return f.e.Write(f.sys, tx, "", ts, nil) })
}

func (f *fixture) assign(role string, scope Ref, user string) {
	f.Helper()
	f.do(func(tx *db.Tx) error {
		return f.e.Assign(f.sys, tx, Assignment{Role: role, Scope: scope, Subject: Node{Ref{"user", user}, ""}})
	})
}

func (f *fixture) check(user, action, object string) Decision {
	f.Helper()
	o, err := ParseRef(object)
	if err != nil {
		f.Fatal(err)
	}
	r := Request{Principal: user, Action: action, Resource: Resource{Ref: o}, Explain: true}
	if o.Type == "app.document" {
		r.Resource.Attributes = map[string]any{"class": "x"}
	}
	d, err := f.e.Check(f.sys, f.tenant, []Request{r}, Options{})
	if err != nil {
		f.Fatal(err)
	}
	return d[0]
}

func (f *fixture) as(user string) context.Context {
	return audit.WithOrigin(context.Background(), "user:"+user, "", "")
}

func (f *fixture) here() Ref { return Ref{"tenant", f.tenant.String()} }

// The SQL facts, the in-memory facts and both lists agree with the reference evaluator (AZ-11).
func TestDatabaseAgreesWithReference(t *testing.T) {
	f := setup(t, "")
	users := []string{f.user("u1"), f.user("u2"), f.user("u3")}
	groups := []string{f.group("g1"), f.group("g2"), f.group("g3")}
	set := mustSet(t, testModel, "")
	app := Ref{"application", f.app.String()}
	f.do(func(tx *db.Tx) error {
		for name, p := range map[string][]string{"reader": {"app.*:read"}, "editor": {"app.document:write", "app.document:read"}, "boss": {"*:*"}} {
			if err := f.e.PutRole(f.sys, tx, Role{Name: name, Permissions: p}); err != nil {
				return err
			}
		}
		return nil
	})
	worlds := 60
	if testing.Short() {
		worlds = 5
	}
	for seed := range uint64(worlds) {
		w := randomWorld(rand.New(rand.NewPCG(seed, 2)), set.Model, users, groups, f.here(), app)
		f.do(func(tx *db.Tx) error {
			if _, err := tx.Exec(f.sys, `DELETE FROM tuples WHERE tenant_id = $1`, f.tenant); err != nil {
				return err
			}
			if err := tx.BumpRevision(f.sys); err != nil {
				return err
			}
			// An expired and a future-dated copy must behave like absent and present.
			past, future := time.Now().Add(-time.Second), time.Now().Add(time.Hour)
			for i := range w.tuples {
				if i%3 == 0 {
					w.tuples[i].ExpiresAt = &future
				}
			}
			dead := w.tuples[0]
			dead.Relation, dead.ExpiresAt = "role.boss", &past
			dead.Object = f.here()
			dead.Subject = Node{Ref{"user", users[0]}, ""}
			if !slices.ContainsFunc(w.tuples, func(t Tuple) bool { return t.String() == dead.String() }) {
				if err := put(f.sys, tx, []Tuple{dead}); err != nil {
					return err
				}
			}
			return put(f.sys, tx, w.tuples)
		})
		var reqs []Request
		var expect []string
		for _, u := range users {
			n := naive{set.Model, w.tuples, w.roles, u}
			for _, typ := range []string{"folder", "document", "team"} {
				for action := range set.Model.Types[typ].Actions {
					for id := range 4 {
						o := Ref{"app." + typ, string(rune('1' + id))}
						r := Request{Principal: u, Action: action, Resource: Resource{Ref: o}}
						if typ == "document" {
							r.Resource.Attributes = map[string]any{"class": "x"}
						}
						reqs, expect = append(reqs, r), append(expect, n.decide(action, o, f.here(), app))
					}
				}
			}
		}
		ds, err := f.e.Check(f.sys, f.tenant, reqs, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if seed%6 == 0 { // questions that share no query must get the same answers
			alone := slices.Clone(reqs)
			for i := range alone {
				alone[i].Explain = true
			}
			xs, err := f.e.Check(f.sys, f.tenant, alone, Options{})
			if err != nil {
				t.Fatal(err)
			}
			for i, x := range xs {
				if x.Result != ds[i].Result || x.Reason != ds[i].Reason {
					t.Fatalf("seed %d: %+v: alone %s %s, together %s %s", seed, reqs[i], x.Result, x.Reason, ds[i].Result, ds[i].Reason)
				}
			}
		}
		for i, d := range ds {
			if d.Result != expect[i] {
				t.Fatalf("seed %d: %+v: database says %s, reference %s\n%v", seed, reqs[i], d.Result, expect[i], w.tuples)
			}
		}
		f.do(func(tx *db.Tx) error {
			for i := 0; i < len(reqs); i += 4 { // one list per user, type and action
				l, err := f.e.ListObjects(f.sys, tx, reqs[i])
				if err != nil {
					return err
				}
				for j := i; j < i+4; j++ {
					o := reqs[j].Resource.Ref
					in := slices.Contains(l.IDs, o.ID) || l.All && !slices.Contains(l.Except, o)
					if in != (expect[j] == Allow) {
						t.Fatalf("seed %d: object list for %+v disagrees: %+v\n%v", seed, reqs[j], l, w.tuples)
					}
				}
			}
			for i := range len(reqs) / 3 { // the same question for each of the three users
				l, err := f.e.ListSubjects(f.sys, tx, reqs[i], 100, true)
				if err != nil {
					return err
				}
				for k, u := range users {
					want := slices.IndexFunc(reqs, func(r Request) bool {
						return r.Principal == u && r.Action == reqs[i].Action && r.Resource.Ref == reqs[i].Resource.Ref
					})
					in := slices.ContainsFunc(l.Users, func(s SubjectEntry) bool { return s.ID == u })
					if in && expect[want] != Allow || !in && expect[want] == Allow && !l.Everyone {
						t.Fatalf("seed %d: subject list for %+v disagrees about user %d: %+v\n%v", seed, reqs[i], k, l, w.tuples)
					}
				}
			}
			return nil
		})
	}
}

// AZ-03: once a revocation has committed, no check permits. Checks run in parallel throughout.
func TestRevokedAccessIsGoneAtOnce(t *testing.T) {
	f := setup(t, "")
	u, g := f.user("u"), f.group("g")
	f.write(tup("app.document:1#viewer@group:%s#member", g))
	member := tup("group:%s#member@user:%s", g, u)
	rounds := 300
	if testing.Short() {
		rounds = 20
	}
	var phase atomic.Int64 // odd while the access is revoked; a number, because a slow check may outlast a whole round
	var stale, checks, permits atomic.Int64
	ctx, stop := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for ctx.Err() == nil {
				before := phase.Load()
				d, err := f.e.Check(context.Background(), f.tenant, []Request{{Principal: u, Action: "read", Resource: Resource{Ref: Ref{"app.document", "1"}, Attributes: map[string]any{"class": "x"}}}}, Options{})
				if err != nil {
					t.Error(err)
					return
				}
				checks.Add(1)
				if d[0].Allowed {
					permits.Add(1)
					// The access was already revoked when the question was asked, and has not been given back since.
					if before%2 == 1 && phase.Load() == before {
						stale.Add(1)
					}
				}
			}
		})
	}
	for range rounds {
		f.write(member)
		if !f.check(u, "read", "app.document:1").Allowed {
			t.Fatal("granted access is not visible")
		}
		f.do(func(tx *db.Tx) error { return f.e.Write(f.sys, tx, "", nil, []Tuple{member}) })
		phase.Add(1)
		for range 5 {
			if f.check(u, "read", "app.document:1").Allowed {
				t.Fatal("revoked access is still permitted")
			}
		}
		phase.Add(1)
	}
	stop()
	wg.Wait()
	if stale.Load() > 0 || permits.Load() == 0 {
		t.Fatalf("%d stale permits, %d permits in %d checks", stale.Load(), permits.Load(), checks.Load())
	}
	t.Logf("%d parallel checks, %d permits, none stale", checks.Load(), permits.Load())
}

func TestExpiryNeedsNoJob(t *testing.T) {
	f := setup(t, "")
	u := f.user("u")
	x := tup("app.folder:1#viewer@user:%s", u)
	end := time.Now().Add(time.Hour)
	x.ExpiresAt = &end
	f.write(x)
	if !f.check(u, "read", "app.folder:1").Allowed {
		t.Fatal("not granted")
	}
	f.do(func(tx *db.Tx) error { // an hour later
		_, err := tx.Exec(f.sys, `UPDATE tuples SET expires_at = now() WHERE tenant_id = $1 AND expires_at IS NOT NULL`, f.tenant)
		return err
	})
	if f.check(u, "read", "app.folder:1").Allowed {
		t.Fatal("expired relationship still grants")
	}
}

// AZ-02, AZ-05: limits and failures refuse.
func TestLimitsAndFailuresRefuse(t *testing.T) {
	f := setup(t, "")
	u := f.user("u")
	f.write(tup("app.folder:0#viewer@user:%s", u), tup("app.document:deep#owner@user:%s", u))
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.sys, `INSERT INTO tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id)
			SELECT $1, 'app.folder', n::text, 'parent', 'app.folder', (n - 1)::text FROM generate_series(1, 200) n`, f.tenant)
		return err
	})
	if d := f.check(u, "read", "app.folder:90"); !d.Allowed {
		t.Fatalf("90 levels: %+v", d)
	}
	if d := f.check(u, "read", "app.folder:150"); d.Allowed || d.Reason != ReasonLimit {
		t.Fatalf("150 levels: %+v", d)
	}
	// In one request, a limit counts for the question that exceeds it. Only if nobody can tell whose
	// facts are missing is everything refused.
	many := func(folders ...string) (out []string) {
		var reqs []Request
		for _, id := range folders {
			reqs = append(reqs, Request{Principal: u, Action: "read", Resource: Resource{Ref: Ref{"app.folder", id}}})
		}
		ds, err := f.e.Check(f.sys, f.tenant, reqs, Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range ds {
			out = append(out, d.Result)
		}
		return out
	}
	if got := many("90", "150", "1"); !slices.Equal(got, []string{Allow, Indeterminate, Allow}) {
		t.Errorf("a deep folder among others: %v", got)
	}
	if got := many("200", "0"); !slices.Equal(got, []string{Indeterminate, Allow}) && !slices.Equal(got, []string{Indeterminate, Indeterminate}) {
		t.Errorf("a very deep folder: %v", got)
	}
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.sys, `INSERT INTO tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id)
			SELECT $1, 'group', gen_random_uuid()::text, 'member', 'user', $2 FROM generate_series(1, 10001)`, f.tenant, u)
		return err
	})
	if d := f.check(u, "read", "app.document:deep"); d.Allowed || d.Reason != ReasonLimit {
		t.Fatalf("too many groups: %+v", d)
	}
	ctx, cancel := context.WithCancel(f.sys)
	cancel()
	if d, err := f.e.Check(ctx, f.tenant, []Request{{Principal: u, Action: "read"}}, Options{}); err == nil || d != nil {
		t.Fatal("a cancelled check gave an answer")
	}
	for name, r := range map[string]Request{
		"no application": {Principal: u, Action: "read", Resource: Resource{Ref: Ref{"nope.document", "1"}}},
		"bad object":     {Principal: u, Action: "read", Resource: Resource{Ref: Ref{"app.document", ""}}},
		"bad principal":  {Principal: "' OR 1=1", Action: "read", Resource: Resource{Ref: Ref{"app.folder", "1"}}},
		"star principal": {Principal: "*", Action: "read", Resource: Resource{Ref: Ref{"app.folder", "1"}}},
		"tenant parent":  {Principal: u, Action: "read", Resource: Resource{Ref: Ref{"app.folder", "x"}, Parents: []Ref{f.here()}}},
	} {
		d, err := f.e.Check(f.sys, f.tenant, []Request{r}, Options{})
		if err != nil || d[0].Allowed {
			t.Errorf("%s: %+v %v", name, d, err)
		}
	}
	now := f.check(u, "read", "app.folder:1").Revision
	i := strings.LastIndexByte(now, '.')
	for _, rev := range []string{now[:i] + ".999999", "x", strings.Replace(now, ".1.", ".2.", 1), "000000000000" + now[12:]} {
		d, err := f.e.Check(f.sys, f.tenant, []Request{{Principal: u, Action: "read", Resource: Resource{Ref: Ref{"app.folder", "0"}}}}, Options{MinRevision: rev})
		if err != nil || d[0].Allowed || d[0].Reason != ReasonStale {
			t.Errorf("min_revision %s: %+v %v", rev, d, err)
		}
	}
}

func TestTenantsDoNotSeeEachOther(t *testing.T) {
	f := setup(t, "")
	u := f.user("u")
	f.write(tup("app.folder:1#viewer@user:%s", u))
	one := f.tenant
	f.tenant = testkit.Tenant(t, f.e.DB, "two")
	f.do(func(tx *db.Tx) error { return CreateBuiltinRoles(f.sys, tx) })
	f.application("app", testModel, "")
	if d := f.check(u, "read", "app.folder:1"); d.Allowed || d.Reason != ReasonUnknown {
		t.Fatalf("%+v", d)
	}
	if err := f.try(func(tx *db.Tx) error {
		return f.e.Write(f.sys, tx, "", []Tuple{tup("app.folder:1#viewer@user:%s", u)}, nil)
	}); err == nil {
		t.Fatal("a user of another tenant was accepted")
	}
	if err := f.try(func(tx *db.Tx) error {
		return f.e.Assign(f.sys, tx, Assignment{Role: "owner", Scope: Ref{"tenant", one.String()}, Subject: Node{Ref{"user", f.user("v")}, ""}})
	}); err == nil {
		t.Fatal("a role on another tenant was accepted")
	}
}

// AD-01: nobody can hand out, or take over, more than they hold.
func TestNoEscalation(t *testing.T) {
	f := setup(t, "")
	owner, admin, helper, victim := f.user("owner"), f.user("admin"), f.user("helper"), f.user("victim")
	g, staff := f.group("admins"), f.group("staff")
	f.assign("owner", f.here(), owner)
	f.assign("admin", f.here(), admin)
	f.assign("user_admin", f.here(), helper)
	f.do(func(tx *db.Tx) error {
		return f.e.Assign(f.sys, tx, Assignment{Role: "admin", Scope: f.here(), Subject: Node{Ref{"group", g}, "member"}})
	})
	f.write(tup("group:%s#member@group:%s#member", g, staff))
	sub := func(u string) Node { return Node{Ref{"user", u}, ""} }
	soon := time.Now().Add(time.Hour)
	temp, worker := f.user("temp"), f.user("worker")
	f.do(func(tx *db.Tx) error {
		return f.e.PutRole(f.sys, tx, Role{Name: "clerk", Permissions: []string{"app.document:read"}})
	})
	f.assign("clerk", f.here(), worker)
	f.do(func(tx *db.Tx) error {
		return f.e.Assign(f.sys, tx, Assignment{Role: "admin", Scope: f.here(), Subject: sub(temp), ExpiresAt: &soon})
	})
	later := soon.Add(time.Minute)
	for name, c := range map[string]struct {
		actor string
		fn    func(context.Context, *db.Tx) error
		ok    bool
	}{
		"owner makes an owner": {owner, func(c context.Context, tx *db.Tx) error {
			return f.e.Assign(c, tx, Assignment{Role: "owner", Scope: f.here(), Subject: sub(victim)})
		}, true},
		"admin makes an owner": {admin, func(c context.Context, tx *db.Tx) error {
			return f.e.Assign(c, tx, Assignment{Role: "owner", Scope: f.here(), Subject: sub(admin)})
		}, false},
		"admin makes an admin": {admin, func(c context.Context, tx *db.Tx) error {
			return f.e.Assign(c, tx, Assignment{Role: "admin", Scope: f.here(), Subject: sub(victim)})
		}, true},
		"helper makes an admin": {helper, func(c context.Context, tx *db.Tx) error {
			return f.e.Assign(c, tx, Assignment{Role: "admin", Scope: f.here(), Subject: sub(helper)})
		}, false},
		"helper joins the admin group": {helper, func(c context.Context, tx *db.Tx) error {
			return f.e.Write(c, tx, "", []Tuple{tup("group:%s#member@user:%s", g, helper)}, nil)
		}, false},
		"helper joins a group inside it": {helper, func(c context.Context, tx *db.Tx) error {
			return f.e.Write(c, tx, "", []Tuple{tup("group:%s#manager@user:%s", staff, helper)}, nil)
		}, false},
		"admin adds to the admin group": {admin, func(c context.Context, tx *db.Tx) error {
			return f.e.Write(c, tx, "", []Tuple{tup("group:%s#member@user:%s", g, victim)}, nil)
		}, true},
		"helper takes over an admin":      {helper, func(c context.Context, tx *db.Tx) error { return f.e.MayControl(c, tx, uuid.MustParse(admin)) }, false},
		"helper resets an ordinary user":  {helper, func(c context.Context, tx *db.Tx) error { return f.e.MayControl(c, tx, uuid.MustParse(victim)) }, true},
		"helper suspends an admin":        {helper, func(c context.Context, tx *db.Tx) error { return f.e.MayStop(c, tx, uuid.MustParse(admin)) }, false},
		"helper suspends an app's user":   {helper, func(c context.Context, tx *db.Tx) error { return f.e.MayStop(c, tx, uuid.MustParse(worker)) }, true},
		"helper takes over an app's user": {helper, func(c context.Context, tx *db.Tx) error { return f.e.MayControl(c, tx, uuid.MustParse(worker)) }, false},
		"admin suspends the owner":        {admin, func(c context.Context, tx *db.Tx) error { return f.e.MayStop(c, tx, uuid.MustParse(owner)) }, false},
		"for a while, ends what lasts": {temp, func(c context.Context, tx *db.Tx) error {
			return f.e.Unassign(c, tx, Assignment{Role: "admin", Scope: f.here(), Subject: sub(admin), ExpiresAt: &soon})
		}, false},
		"for a while, shortens what lasts": {temp, func(c context.Context, tx *db.Tx) error {
			return f.e.Assign(c, tx, Assignment{Role: "admin", Scope: f.here(), Subject: sub(admin), ExpiresAt: &soon})
		}, false},
		"for a while, ends what is shorter": {temp, func(c context.Context, tx *db.Tx) error {
			sooner := soon.Add(-time.Minute)
			if err := f.e.Assign(f.sys, tx, Assignment{Role: "admin", Scope: f.here(), Subject: sub(victim), ExpiresAt: &sooner}); err != nil {
				return err
			}
			return f.e.Unassign(c, tx, Assignment{Role: "admin", Scope: f.here(), Subject: sub(victim)})
		}, true},
		"admin removes the owner": {admin, func(c context.Context, tx *db.Tx) error {
			return f.e.Unassign(c, tx, Assignment{Role: "owner", Scope: f.here(), Subject: sub(owner)})
		}, false},
		"admin writes a wider role": {admin, func(c context.Context, tx *db.Tx) error {
			return f.e.PutRole(c, tx, Role{Name: "x", Permissions: []string{"*:*"}})
		}, false},
		"admin writes a role for app data": {admin, func(c context.Context, tx *db.Tx) error {
			return f.e.PutRole(c, tx, Role{Name: "x", Permissions: []string{"app.document:read"}})
		}, false},
		"admin writes a role within theirs": {admin, func(c context.Context, tx *db.Tx) error {
			return f.e.PutRole(c, tx, Role{Name: "x", Permissions: []string{"group:read"}})
		}, true},
		"temporary admin gives lasting": {temp, func(c context.Context, tx *db.Tx) error {
			return f.e.Assign(c, tx, Assignment{Role: "admin", Scope: f.here(), Subject: sub(temp)})
		}, false},
		"temporary admin gives longer": {temp, func(c context.Context, tx *db.Tx) error {
			return f.e.Assign(c, tx, Assignment{Role: "admin", Scope: f.here(), Subject: sub(victim), ExpiresAt: &later})
		}, false},
		"nobody at all": {"", func(c context.Context, tx *db.Tx) error {
			return f.e.Assign(context.Background(), tx, Assignment{Role: "auditor", Scope: f.here(), Subject: sub(victim)})
		}, false},
	} {
		undo := errors.New("undo")
		err := f.e.DB.InTenant(f.sys, f.tenant, func(tx *db.Tx) error {
			if err := c.fn(f.as(c.actor), tx); err != nil {
				return err
			}
			return undo
		})
		if c.ok && err != undo || !c.ok && !errors.Is(err, ErrEscalation) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLastOwnerStays(t *testing.T) {
	f := setup(t, "")
	a, b, g := f.user("a"), f.user("b"), f.group("g")
	f.assign("owner", f.here(), a)
	drop := func() error {
		return f.try(func(tx *db.Tx) error {
			return f.e.Unassign(f.sys, tx, Assignment{Role: "owner", Scope: f.here(), Subject: Node{Ref{"user", a}, ""}})
		})
	}
	if err := drop(); !errors.Is(err, ErrLastOwner) {
		t.Fatal(err)
	}
	soon := time.Now().Add(time.Hour)
	temporary := tup("group:%s#member@user:%s", g, b)
	temporary.ExpiresAt = &soon
	f.do(func(tx *db.Tx) error {
		return f.e.Assign(f.sys, tx, Assignment{Role: "owner", Scope: f.here(), Subject: Node{Ref{"group", g}, "member"}})
	})
	f.write(temporary)
	if err := drop(); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("a temporary owner counted: %v", err)
	}
	f.write(tup("group:%s#member@user:%s", g, b))
	if err := drop(); err != nil {
		t.Fatal(err)
	}
	if err := f.try(func(tx *db.Tx) error { return f.e.RemoveObject(f.sys, tx, Ref{"group", g}) }); !errors.Is(err, ErrLastOwner) {
		t.Fatal(err)
	}
}

// AZ-15: two assignments that are fine alone and wrong together never both commit (EXP-03).
func TestSeparationOfDutiesUnderConcurrency(t *testing.T) {
	f := setup(t, "")
	g := f.group("payers")
	f.do(func(tx *db.Tx) error {
		for _, r := range []Role{{Name: "submitter", Permissions: []string{"app.document:pay"}}, {Name: "releaser", Permissions: []string{"app.document:export"}}, {Name: "chief", Includes: []string{"releaser"}}} {
			if err := f.e.PutRole(f.sys, tx, r); err != nil {
				return err
			}
		}
		if err := f.e.Assign(f.sys, tx, Assignment{Role: "submitter", Scope: f.here(), Subject: Node{Ref{"group", g}, "member"}}); err != nil {
			return err
		}
		_, err := f.e.AddSoDRule(f.sys, tx, SoDRule{Name: "four eyes on payments", Roles: []string{"submitter", "releaser"}, MaxHeld: 1})
		return err
	})
	for i := range 20 {
		u := f.user(fmt.Sprintf("u%d", i))
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for k, fn := range []func(*db.Tx) error{
			func(tx *db.Tx) error {
				return f.e.Write(f.sys, tx, "", []Tuple{tup("group:%s#member@user:%s", g, u)}, nil)
			},
			func(tx *db.Tx) error {
				return f.e.Assign(f.sys, tx, Assignment{Role: "chief", Scope: Ref{"application", f.app.String()}, Subject: Node{Ref{"user", u}, ""}})
			},
		} {
			wg.Go(func() { errs[k] = f.try(fn) })
		}
		wg.Wait()
		var c ErrConflict
		if (errs[0] == nil) == (errs[1] == nil) || !errors.As(errors.Join(errs...), &c) {
			t.Fatalf("round %d: %v", i, errs)
		}
	}
}

// AZ-07 and AZ-09: gates, four eyes, immutability and rollback.
func TestPolicyLifecycle(t *testing.T) {
	f := setup(t, `@id("all") permit(principal, action == Action::"read", resource is folder);`)
	u, ann, ben := f.user("u"), f.user("ann"), f.user("ben")
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.sys, `UPDATE applications SET settings = '{"four_eyes": true}' WHERE tenant_id = $1 AND id = $2`, f.tenant, f.app)
		return err
	})
	if !f.check(u, "read", "app.folder:1").Allowed {
		t.Fatal("version 1 does not work")
	}
	draft := func(who, policies, suite string) (n int) {
		t.Helper()
		f.do(func(tx *db.Tx) (err error) {
			n, err = SaveDraft(f.as(who), tx, f.app, 0, Version{Model: []byte(testModel), Policies: policies, Scenarios: []byte(suite)})
			return err
		})
		return n
	}
	bad := draft(ann, `permit(principal, action, resource) when { resource.nope };`, "")
	var rej Rejected
	if err := f.try(func(tx *db.Tx) error { return Submit(f.as(ann), tx, f.app, bad) }); !errors.As(err, &rej) || len(rej.Problems) != 1 || rej.Problems[0].Line != 1 {
		t.Fatalf("%v", err)
	}
	wrong := draft(ann, "", `{"users":{"x":{}},"tests":[{"name":"x reads","principal":"x","action":"read","resource":{"type":"app.folder","id":"1"},"expect":"allow"}]}`)
	if err := f.try(func(tx *db.Tx) error { return Submit(f.as(ann), tx, f.app, wrong) }); !errors.As(err, &rej) || len(rej.Failed) != 1 {
		t.Fatalf("%v", err)
	}
	n := draft(ann, "", "")
	activate := func(who string, n int) error {
		return f.try(func(tx *db.Tx) error { return f.e.Activate(f.as(who), tx, f.app, n) })
	}
	if err := activate(ann, n); err == nil {
		t.Fatal("a draft was activated")
	}
	f.do(func(tx *db.Tx) error { return Submit(f.as(ann), tx, f.app, n) })
	if err := f.try(func(tx *db.Tx) error {
		_, err := SaveDraft(f.as(ann), tx, f.app, n, Version{Model: []byte(testModel)})
		return err
	}); err == nil {
		t.Fatal("a submitted version was changed")
	}
	if err := activate(ann, n); err == nil {
		t.Fatal("published without approval")
	}
	if err := f.try(func(tx *db.Tx) error { return Approve(f.as(ann), tx, f.app, n) }); err == nil {
		t.Fatal("the author approved")
	}
	f.do(func(tx *db.Tx) error { return Approve(f.as(ben), tx, f.app, n) })
	if err := activate(ann, n); err != nil {
		t.Fatal(err)
	}
	if d := f.check(u, "read", "app.folder:1"); d.Allowed || d.Version != n {
		t.Fatalf("version %d is not in force: %+v", n, d)
	}
	if err := activate(ben, 1); err != nil {
		t.Fatal(err)
	}
	if d := f.check(u, "read", "app.folder:1"); !d.Allowed || d.Version != 1 {
		t.Fatalf("rollback is not in force: %+v", d)
	}
	err := f.try(func(tx *db.Tx) error {
		_, err := tx.Exec(f.sys, `UPDATE policy_versions SET policies = 'x' WHERE tenant_id = $1 AND version = 1`, f.tenant)
		return err
	})
	if err == nil {
		t.Fatal("a published version was changed in the database")
	}
}

func TestPreviewReportsChangedAnswers(t *testing.T) {
	f := setup(t, "")
	a, b := f.user("a"), f.user("b")
	f.write(tup("app.folder:1#viewer@user:%s", a))
	var reqs []Request
	for _, u := range []string{a, b} {
		reqs = append(reqs, Request{Principal: u, Action: "read", Resource: Resource{Ref: Ref{"app.folder", "1"}}})
	}
	ds, err := f.e.Check(f.sys, f.tenant, reqs, Options{})
	if err != nil {
		t.Fatal(err)
	}
	f.e.Log(f.tenant, reqs, ds, true, true)
	f.e.Log(f.tenant, reqs[:1], ds[:1], true, false)
	f.e.FlushLog(f.sys)
	set := mustSet(t, testModel, `@id("b") permit(principal, action, resource is folder) when { principal.username == "b" }; @id("nota") forbid(principal, action, resource) when { principal.username == "a" };`)
	f.do(func(tx *db.Tx) error {
		im, err := f.e.Preview(f.sys, tx, set, 1000)
		if err != nil {
			return err
		}
		if im.Compared != 2 || im.Skipped != 1 || len(im.Changes) != 2 || im.Misfits != 0 {
			t.Errorf("%+v", im)
		}
		// A sign-in was as old as it was when the question was asked, however old the question is.
		if _, err := tx.Exec(f.sys, `UPDATE decision_log SET at = at - interval '2 hours', request = jsonb_set(request, '{session}', jsonb_build_object('present', true, 'aal', 1, 'auth_at', at - interval '2 hours')) WHERE tenant_id = $1 AND request IS NOT NULL`, f.tenant); err != nil {
			return err
		}
		fresh := mustSet(t, testModel, `@id("b") @obligation("reauthenticate 600") permit(principal, action, resource is folder) when { principal.username == "b" };`)
		if im, err = f.e.Preview(f.sys, tx, fresh, 1000); err != nil {
			return err
		}
		if len(im.Changes) != 1 || im.Changes[0].Principal != b || im.Changes[0].After != "allow" {
			t.Errorf("%+v", im)
		}
		// A model that knows fewer relationships does not delete them, and says so.
		fewer := mustSet(t, strings.Replace(testModel, `"viewer": {"subjects": ["user", "user:*", "group#member", "team#member"]`, `"viewer": {"subjects": ["group#member"]`, 1), "")
		if im, err = f.e.Preview(f.sys, tx, fewer, 1000); err != nil {
			return err
		}
		if im.Misfits != 1 || len(im.Examples) != 1 || im.Examples[0].String() != "app.folder:1#viewer@user:"+a {
			t.Errorf("%+v", im)
		}
		return nil
	})
}

// AZ-13: delegated authority is never more than the delegator has at that moment.
func TestDelegation(t *testing.T) {
	f := setup(t, `@id("no-interns") forbid(principal, action == Action::"write", resource) when { principal.username == "intern" };`)
	boss, aide, temp, intern := f.user("boss"), f.user("aide"), f.user("temp"), f.user("intern")
	own := tup("app.folder:1#owner@user:%s", boss)
	f.write(own)
	id := func(s string) *uuid.UUID { u := uuid.MustParse(s); return &u }
	give := func(d Delegation) (Delegation, string, error) {
		var out Delegation
		var tok string
		err := f.try(func(tx *db.Tx) (err error) { out, tok, err = f.e.Delegate(f.sys, tx, d); return err })
		return out, tok, err
	}
	hour := time.Now().Add(time.Hour)
	first, _, err := give(Delegation{DelegatorID: *id(boss), DelegateeID: id(aide), Actions: []string{"read", "write"}, ObjectType: "app.folder", ObjectID: "1", Redelegate: true, ExpiresAt: hour})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(r Request) Decision {
		t.Helper()
		r.Resource = Resource{Ref: Ref{"app.folder", cmpOr(r.Resource.ID, "1")}}
		d, err := f.e.Check(f.sys, f.tenant, []Request{r}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		return d[0]
	}
	if d := ask(Request{Principal: aide, OnBehalfOf: boss, Action: "write"}); !d.Allowed {
		t.Fatalf("%+v", d)
	}
	for name, r := range map[string]Request{
		"without naming the delegator": {Principal: aide, Action: "write"},
		"an action not included":       {Principal: aide, OnBehalfOf: boss, Action: "share"},
		"another object":               {Principal: aide, OnBehalfOf: boss, Action: "read", Resource: Resource{Ref: Ref{ID: "2"}}},
		"someone else":                 {Principal: temp, OnBehalfOf: boss, Action: "read"},
	} {
		if d := ask(r); d.Allowed {
			t.Errorf("%s: allowed", name)
		}
	}
	if _, _, err := give(Delegation{ParentID: &first.ID, DelegatorID: *id(aide), DelegateeID: id(temp), Actions: []string{"share"}, ObjectType: "app.folder", ObjectID: "1", ExpiresAt: hour}); err == nil {
		t.Error("passed on more than was received")
	}
	if _, _, err := give(Delegation{ParentID: &first.ID, DelegatorID: *id(aide), DelegateeID: id(temp), Actions: []string{"read"}, ObjectType: "app.folder", ObjectID: "1", ExpiresAt: hour.Add(time.Second)}); err == nil {
		t.Error("passed on for longer than received")
	}
	for _, who := range []string{temp, intern} {
		if _, _, err := give(Delegation{ParentID: &first.ID, DelegatorID: *id(aide), DelegateeID: id(who), Actions: []string{"read", "write"}, ObjectType: "app.folder", ObjectID: "1", ExpiresAt: hour}); err != nil {
			t.Fatal(err)
		}
	}
	if d := ask(Request{Principal: temp, OnBehalfOf: aide, Action: "write"}); !d.Allowed {
		t.Fatalf("second link: %+v", d)
	}
	if d := ask(Request{Principal: intern, OnBehalfOf: aide, Action: "write"}); d.Allowed || d.Reason != ReasonForbidden {
		t.Fatalf("a prohibition on the actor was ignored: %+v", d)
	}
	_, token, err := give(Delegation{DelegatorID: *id(boss), Actions: []string{"read"}, ObjectType: "app.folder", ObjectID: "1", ExpiresAt: hour})
	if err != nil {
		t.Fatal(err)
	}
	if d := ask(Request{Capability: token, Action: "read"}); !d.Allowed {
		t.Fatalf("capability: %+v", d)
	}
	if d := ask(Request{Capability: token, Action: "write"}); d.Allowed {
		t.Fatal("the capability gave more than it names")
	}
	if d := ask(Request{Capability: token + "x", Action: "read"}); d.Allowed {
		t.Fatal("a wrong capability worked")
	}
	f.do(func(tx *db.Tx) error { return f.e.RevokeDelegation(f.sys, tx, first.ID, *id(aide)) })
	if ask(Request{Principal: temp, OnBehalfOf: aide, Action: "read"}).Allowed {
		t.Fatal("revoking the first link left the second one working")
	}
	f.do(func(tx *db.Tx) error { return f.e.Write(f.sys, tx, "", nil, []Tuple{own}) })
	if ask(Request{Capability: token, Action: "read"}).Allowed {
		t.Fatal("the delegator lost access, the capability did not")
	}
}

func TestWriteValidation(t *testing.T) {
	f := setup(t, "")
	u, g := f.user("u"), f.group("g")
	for _, s := range []string{
		"app.document:1#owner@group:" + g + "#member", // owner accepts users only
		"app.document:1#nope@user:" + u,
		"app.nope:1#viewer@user:" + u,
		"other.document:1#viewer@user:" + u,
		"app.document:1#viewer@user:" + uuid.NewString(),
		"app.document:1#viewer@user:bob",
		"app.document:1#role.owner@user:" + u,
		"app.document:1#denied.burn@user:" + u,
		"group:" + g + "#member@user:*",
		"group:" + g + "#owner@user:" + u,
		"tenant:" + f.tenant.String() + "#role.owner@user:" + u,
		"tenant:" + f.tenant.String() + "#member@user:" + u,
		"app.document:1#parent@app.team:1",
	} {
		if err := f.try(func(tx *db.Tx) error { return f.e.Write(f.sys, tx, "", []Tuple{tup("%s", s)}, nil) }); !errors.As(err, new(Invalid)) {
			t.Errorf("%s: %v", s, err)
		}
	}
	if err := f.try(func(tx *db.Tx) error {
		return f.e.Write(f.sys, tx, "other", []Tuple{tup("app.document:1#viewer@user:%s", u)}, nil)
	}); err == nil {
		t.Error("a client wrote to another application")
	}
}

func TestExplanationShowsThePath(t *testing.T) {
	f := setup(t, "")
	u, a, b := f.user("u"), f.group("a"), f.group("b")
	f.write(tup("group:%s#member@user:%s", a, u), tup("group:%s#member@group:%s#member", b, a), tup("app.folder:1#viewer@group:%s#member", b), tup("app.document:1#parent@app.folder:1"))
	d := f.check(u, "read", "app.document:1")
	want := []string{"group:" + a + "#member@user:" + u, "group:" + b + "#member@group:" + a + "#member", "app.folder:1#viewer@group:" + b + "#member"}
	if !d.Allowed || len(d.Explanation.Relations) != 1 || !slices.Equal(d.Explanation.Relations[0].Via, want) {
		t.Fatalf("%+v", d.Explanation)
	}
	if n := f.check(f.user("v"), "read", "app.document:1"); n.Allowed || !slices.Equal(n.Explanation.WouldGrant, []string{"viewer"}) {
		t.Fatalf("%+v", n.Explanation)
	}
}

// Paging reaches every tuple once, whatever signs its ID contains.
func TestFindPages(t *testing.T) {
	f := setup(t, "")
	u := Node{Ref: Ref{"user", f.user("ann")}}
	want := map[string]bool{}
	for _, id := range []string{"a", "a:b", "a#viewer@user:x", "b@c", "B", "ü", "a b", "{}", "z"} {
		x := Tuple{Object: Ref{"app.folder", id}, Relation: "viewer", Subject: u}
		f.write(x)
		want[x.Object.ID] = true
	}
	f.assign("auditor", f.here(), u.ID)
	for _, typ := range []string{"app.*", "app.folder"} {
		got, after := map[string]bool{}, ""
		for n := 0; n < 9; n++ {
			var ts []Tuple
			f.do(func(tx *db.Tx) (err error) {
				ts, err = Find(f.sys, tx, Filter{Object: Ref{Type: typ}, After: after, Limit: 2})
				return err
			})
			for _, x := range ts {
				if got[x.Object.ID] || !want[x.Object.ID] {
					t.Errorf("%s: %q twice or unexpected", typ, x.Object.ID)
				}
				got[x.Object.ID] = true
				after = x.Cursor()
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: %d of %d", typ, len(got), len(want))
		}
	}
	if err := f.try(func(tx *db.Tx) error { _, err := Find(f.sys, tx, Filter{After: "x"}); return err }); err == nil {
		t.Error("an invented cursor was accepted")
	}
}

// An ID written in another way names nobody. If it did find the person, it would not find what is
// denied to them, because relationships are compared as text.
func TestIDsHaveOneSpelling(t *testing.T) {
	f := setup(t, `permit(principal, action == Action::"read", resource is document);`)
	u := f.user("u")
	f.write(tup("app.document:1#denied@user:%s", u))
	for _, id := range []string{u, strings.ToUpper(u), "urn:uuid:" + u, "{" + u + "}", strings.ReplaceAll(u, "-", "")} {
		if d := f.check(id, "read", "app.document:1"); d.Allowed {
			t.Errorf("%s: %+v", id, d)
		}
		if id == u {
			continue
		}
		if err := f.try(func(tx *db.Tx) error {
			return f.e.Write(f.sys, tx, "app", []Tuple{tup("app.document:2#denied@user:%s", id)}, nil)
		}); err == nil {
			t.Errorf("a denial for %s was stored and would never apply", id)
		}
	}
}

// What one caller sends cannot cost the log the entries of the others.
func TestLogSurvivesStrangeText(t *testing.T) {
	f := setup(t, "")
	u := f.user("u")
	good := Request{Principal: u, Action: "read", Resource: Resource{Ref: Ref{"app.folder", "1"}}}
	bad := Request{Principal: "x\x00", Action: "a\x00\xff", Resource: Resource{Ref: Ref{"app.folder", "1"}}}
	written := func(want, inputs int) {
		t.Helper()
		f.e.FlushLog(f.sys)
		f.do(func(tx *db.Tx) error {
			var n, in int
			if err := tx.QueryRow(f.sys, `SELECT count(*), count(request) FROM decision_log WHERE tenant_id = $1`, f.tenant).Scan(&n, &in); err != nil || n != want || in != inputs || f.e.Dropped.Load() != 0 {
				t.Errorf("%d entries, %d with inputs, %d dropped, %v", n, in, f.e.Dropped.Load(), err)
			}
			return nil
		})
	}
	f.e.Log(f.tenant, []Request{good, bad}, []Decision{{Result: Deny}, {Result: Deny, Version: 1 << 40, Reason: "\x00"}}, true, false)
	written(2, 0)
	// The holder of a capability is nobody, and a zero byte fits into no JSON of the database.
	bearer, zero := good, good
	bearer.Principal = ""
	zero.Resource.Attributes = map[string]any{"class": "a\x00"}
	f.e.Log(f.tenant, []Request{good, bearer, zero, good}, []Decision{{Result: Allow, Allowed: true}, {Result: Allow, Allowed: true}, {Result: Deny}, {Result: Deny}}, true, true)
	written(6, 3)
	f.do(func(tx *db.Tx) error {
		used, err := db.Column[string](f.sys, tx, `SELECT principal_id::text FROM permission_usage WHERE tenant_id = $1`, f.tenant)
		if err != nil || len(used) != 1 || used[0] != u {
			t.Error("used by", used, err)
		}
		return nil
	})
}

// The limit of a list of people is one of answers: those who are refused come first here. What could not be decided makes
// a list incomplete.
func TestListsSayWhatTheyLeaveOut(t *testing.T) {
	f := setup(t, "")
	var ts []Tuple
	for i := range 2*checkChunk + 10 {
		ts = append(ts, tup("app.folder:1#viewer@user:%s", f.user(fmt.Sprint("viewer", i))))
	}
	f.write(ts...)
	last := f.user("editor")
	f.write(tup("app.folder:1#editor@user:%s", last))
	who := func(action, folder string, limit int) (l SubjectList) {
		t.Helper()
		f.do(func(tx *db.Tx) (err error) {
			l, err = f.e.ListSubjects(f.sys, tx, Request{Action: action, Resource: Resource{Ref: Ref{"app.folder", folder}}}, limit, true)
			return err
		})
		return l
	}
	if l := who("write", "1", 5); len(l.Users) != 1 || l.Users[0].ID != last || !l.Complete {
		t.Errorf("who can write: %+v", l)
	}
	if l := who("read", "1", 5); len(l.Users) != 5 || l.Complete {
		t.Errorf("who can read: %d, complete %v", len(l.Users), l.Complete)
	}
	ts = nil
	for i := range maxAncestors + 1 {
		ts = append(ts, tup("app.folder:deep#parent@app.folder:up%d", i))
	}
	f.write(append(ts, tup("app.folder:deep#viewer@user:%s", last))...)
	if l := who("read", "deep", 5); len(l.Users) != 0 || l.Complete {
		t.Errorf("who can read what is in too many folders: %+v", l)
	}
	f.do(func(tx *db.Tx) error {
		l, err := f.e.ListObjects(f.sys, tx, Request{Principal: last, Action: "read", Resource: Resource{Ref: Ref{Type: "app.folder"}}})
		if len(l.IDs) != 1 || l.Complete {
			t.Errorf("what the editor can read: %+v", l)
		}
		return err
	})
}

// A list may not promise what depends on something only the application knows, whatever its name.
func TestListsKnowWhatTheyDoNotKnow(t *testing.T) {
	f := setup(t, "")
	model := strings.Replace(testModel, `"context": {`, `"context": {"sysmaint": "bool?", `, 1)
	if model == testModel {
		t.Fatal("the model has no context")
	}
	app := f.application("two", model, `forbid(principal, action, resource) when { context has sysmaint && context.sysmaint };`)
	u := f.user("u")
	f.do(func(tx *db.Tx) error {
		o := tup("two.folder:1#viewer@user:%s", u)
		if err := f.e.Write(f.sys, tx, "two", []Tuple{o}, nil); err != nil {
			return err
		}
		l, err := f.e.ListObjects(f.sys, tx, Request{Principal: u, Action: "read", Resource: Resource{Ref: Ref{"two.folder", ""}}})
		if err != nil || len(l.IDs) != 0 || !slices.Equal(l.Conditional, []string{"1"}) {
			t.Errorf("%s: %+v %v", app, l, err)
		}
		return nil
	})
}

// What was delegated or approved for an object ends with it: neither an object nor an application that gets the same
// name later inherits it.
func TestDeletedObjectsLeaveNoAuthority(t *testing.T) {
	f := setup(t, `@id("big") permit(principal, action == Action::"read", resource is folder) when { context.sys.approvals >= 1 };`)
	boss, aide := f.user("boss"), f.user("aide")
	give := func() {
		f.write(tup("app.folder:1#owner@user:%s", boss), tup("app.folder:2#owner@user:%s", boss))
		f.do(func(tx *db.Tx) error {
			for _, o := range []string{"1", "2"} {
				if _, _, err := f.e.Delegate(f.sys, tx, Delegation{DelegatorID: uuid.MustParse(boss), DelegateeID: new(uuid.MustParse(aide)), Actions: []string{"read"}, ObjectType: "app.folder", ObjectID: o, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
					return err
				}
				if _, err := tx.Exec(f.sys, `WITH r AS (INSERT INTO access_requests (tenant_id, kind, requester_id, action, object_type, object_id, reason, minutes, needed, state, expires_at)
					VALUES ($1,'operation',$2,'read','app.folder',$3,'because',60,1,'approved',now() + interval '1 hour') RETURNING id)
					INSERT INTO approvals (tenant_id, request_id, approver_id, approve) SELECT $1, id, $4, true FROM r`, f.tenant, aide, o, boss); err != nil {
					return err
				}
			}
			return nil
		})
	}
	want := func(when, object string, allowed bool) {
		t.Helper()
		for name, r := range map[string]Request{"delegated": {Principal: aide, OnBehalfOf: boss, Action: "read"}, "approved": {Principal: aide, Action: "read"}} {
			r.Resource = Resource{Ref: Ref{"app.folder", object}}
			ds, err := f.e.Check(f.sys, f.tenant, []Request{r}, Options{})
			if err != nil || ds[0].Allowed != allowed {
				t.Errorf("%s, %s, folder %s: %+v %v", when, name, object, ds, err)
			}
		}
	}
	give()
	want("before", "1", true)
	f.do(func(tx *db.Tx) error { return f.e.RemoveObject(f.sys, tx, Ref{"app.folder", "1"}) })
	f.write(tup("app.folder:1#owner@user:%s", boss))
	want("object made again", "1", false)
	want("object made again", "2", true)
	f.do(func(tx *db.Tx) error { return f.e.DeleteApp(f.sys, tx, f.app) })
	f.app = f.application("app", testModel, `@id("big") permit(principal, action == Action::"read", resource is folder) when { context.sys.approvals >= 1 };`)
	f.write(tup("app.folder:2#owner@user:%s", boss))
	want("application made again", "2", false)
}

// A delegation whose giver has lost the right does not hide another one that still works.
func TestEveryDelegationCounts(t *testing.T) {
	f := setup(t, "")
	boss, chief, aide := f.user("boss"), f.user("chief"), f.user("aide")
	a, b := tup("app.folder:1#owner@user:%s", boss), tup("app.folder:1#owner@user:%s", chief)
	f.write(a, b)
	var second Delegation
	hour := time.Now().Add(time.Hour)
	f.do(func(tx *db.Tx) (err error) {
		first, _, err := f.e.Delegate(f.sys, tx, Delegation{DelegatorID: uuid.MustParse(chief), DelegateeID: new(uuid.MustParse(boss)), Actions: []string{"read"}, ObjectType: "app.folder", ObjectID: "1", Redelegate: true, ExpiresAt: hour})
		if err != nil {
			return err
		}
		if second, _, err = f.e.Delegate(f.sys, tx, Delegation{ParentID: &first.ID, DelegatorID: uuid.MustParse(boss), DelegateeID: new(uuid.MustParse(aide)), Actions: []string{"read"}, ObjectType: "app.folder", ObjectID: "1", ExpiresAt: hour}); err != nil {
			return err
		}
		return nil
	})
	f.do(func(tx *db.Tx) error { // the newest one, which is tried first
		_, _, err := f.e.Delegate(f.sys, tx, Delegation{DelegatorID: uuid.MustParse(boss), DelegateeID: new(uuid.MustParse(aide)), Actions: []string{"read"}, ObjectType: "app.folder", ObjectID: "1", ExpiresAt: hour})
		return err
	})
	ask := func() Decision {
		ds, err := f.e.Check(f.sys, f.tenant, []Request{{Principal: aide, OnBehalfOf: boss, Action: "read", Resource: Resource{Ref: Ref{"app.folder", "1"}}, Explain: true}}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		return ds[0]
	}
	// Somebody else hands out as many as they like.
	mallory := f.user("mallory")
	f.do(func(tx *db.Tx) error {
		for _, action := range []string{"zzz", "read"} {
			for range 101 {
				if _, _, err := f.e.Delegate(f.sys, tx, Delegation{DelegatorID: uuid.MustParse(mallory), DelegateeID: new(uuid.MustParse(aide)), Actions: []string{action}, ObjectType: "app.folder", ObjectID: "*", ExpiresAt: hour}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if d := ask(); !d.Allowed {
		t.Fatalf("delegations of others hide the one that counts: %+v", d)
	}
	f.do(func(tx *db.Tx) error { return f.e.Write(f.sys, tx, "", nil, []Tuple{a}) })
	if d := ask(); !d.Allowed || d.Explanation.Delegation[0] != second.ID.String() {
		t.Fatalf("the older delegation comes from someone who still has the right: %+v", d)
	}
	f.do(func(tx *db.Tx) error { return f.e.Write(f.sys, tx, "", nil, []Tuple{b}) })
	if d := ask(); d.Allowed {
		t.Fatalf("nobody in either chain has the right: %+v", d)
	}
}

// A change of a role holds the tenant while it looks for the owners: not for as long as there are relationships.
func TestOwnersAreFoundAmongMany(t *testing.T) {
	f := setup(t, "")
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.sys, `INSERT INTO tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_rel)
			SELECT $1, 'app.doc', n::text, 'viewer', 'user', n::text, '' FROM generate_series(1, 20000) n`, tx.Tenant)
		return err
	})
	own, err := pgx.ConnectConfig(f.sys, f.e.DB.Pool.Config().ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close(f.sys)
	if _, err := own.Exec(f.sys, `ANALYZE tuples`); err != nil {
		t.Fatal(err)
	}
	f.do(func(tx *db.Tx) error {
		plan, err := db.Column[string](f.sys, tx, `EXPLAIN `+holdersSQL, tx.Tenant, []string{"role.owner"}, true)
		if !strings.Contains(strings.Join(plan, "\n"), "tuples_roles") {
			t.Error(strings.Join(plan, "\n"))
		}
		return err
	})
}

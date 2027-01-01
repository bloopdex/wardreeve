package authz

import (
	"slices"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/google/uuid"
)

// The database goes away before every single query of a question and of a change. A question is answered as always or not
// at all, never with more; a change happened wholly or not, and if it was answered as done, it was.
func TestEveryQueryMayBeTheLast(t *testing.T) {
	f := setup(t, `@id("count") forbid(principal, action, resource) when { context.sys.approvals == 99 };`)
	boss, aide, staff := f.user("boss"), f.user("aide"), f.group("staff")
	// The aide reads folder 1 through the group. In folder 2 a denial through the group is all that stands against it.
	base := []Tuple{tup("group:%s#member@user:%s", staff, aide), tup("app.folder:1#viewer@group:%s#member", staff), tup("app.folder:2#viewer@user:%s", aide), tup("app.folder:2#denied@group:%s#member", staff), tup("app.folder:3#owner@user:%s", boss)}
	f.write(base...)
	f.do(func(tx *db.Tx) error {
		_, _, err := f.e.Delegate(f.sys, tx, Delegation{DelegatorID: uuid.MustParse(boss), DelegateeID: new(uuid.MustParse(aide)), Actions: []string{"read"}, ObjectType: "app.folder", ObjectID: "3", ExpiresAt: time.Now().Add(time.Hour)})
		return err
	})
	question := func(folder string) Request {
		return Request{Principal: aide, Action: "read", Resource: Resource{Ref: Ref{"app.folder", folder}}}
	}
	delegated := question("3")
	delegated.OnBehalfOf = boss
	asked := []Request{question("1"), question("2"), question("3"), delegated}
	answers := func(ds []Decision) (out []string) {
		for _, d := range ds {
			out = append(out, d.Result+" "+d.Reason)
		}
		return out
	}
	truth, err := f.e.Check(f.sys, f.tenant, asked, Options{})
	if err != nil || !truth[0].Allowed || truth[1].Allowed || truth[2].Allowed || !truth[3].Allowed {
		t.Fatal(truth, err)
	}
	var ds []Decision
	testkit.Cut(t, f.e.DB, func() (err error) { ds, err = f.e.Check(f.sys, f.tenant, asked, Options{}); return err }, func(n int, err error) {
		if err == nil && !slices.Equal(answers(ds), answers(truth)) {
			t.Errorf("without query %d: %q, not %q", n, answers(ds), answers(truth))
		}
	})
	var whole ObjectList
	f.do(func(tx *db.Tx) (err error) { whole, err = f.e.ListObjects(f.sys, tx, question("")); return err })
	var l ObjectList
	testkit.Cut(t, f.e.DB, func() error {
		return f.try(func(tx *db.Tx) (err error) { l, err = f.e.ListObjects(f.sys, tx, question("")); return err })
	}, func(n int, err error) {
		if err == nil && (!slices.Equal(l.IDs, whole.IDs) || l.All != whole.All || l.Complete != whole.Complete) {
			t.Errorf("list without query %d: %+v, not %+v", n, l, whole)
		}
	})

	// Changes: taking the aide out of the group, which ends one access and gives another.
	member := base[0]
	state := func() (one, two bool) {
		ds, err := f.e.Check(f.sys, f.tenant, asked[:2], Options{})
		if err != nil {
			t.Fatal(err)
		}
		return ds[0].Allowed, ds[1].Allowed
	}
	testkit.Cut(t, f.e.DB, func() error {
		return f.try(func(tx *db.Tx) error {
			return f.e.Write(f.sys, tx, "", []Tuple{tup("app.folder:4#viewer@user:%s", aide)}, []Tuple{member})
		})
	}, func(n int, err error) {
		if one, two := state(); one == two || err == nil && one {
			t.Errorf("change cut before query %d: %v, folder 1 %v, folder 2 %v", n, err, one, two)
		}
		f.do(func(tx *db.Tx) error {
			return f.e.Write(f.sys, tx, "", []Tuple{member}, []Tuple{tup("app.folder:4#viewer@user:%s", aide)})
		})
	})
}

package authz

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/internal/db"
)

// "*" is how people write every object. As the ID of one it would open all of them in lists, so no object has it.
func TestNoObjectIsCalledStar(t *testing.T) {
	f := setup(t, "")
	u := f.user("u")
	f.write(tup("app.folder:1#viewer@user:%s", u))
	star := tup("app.folder:2#viewer@user:%s", u)
	star.Object.ID = "*"
	if err := f.try(func(tx *db.Tx) error { return f.e.Write(f.sys, tx, "app", []Tuple{star}, nil) }); err == nil {
		t.Error("a relationship to *")
	}
	if err := f.try(func(tx *db.Tx) error {
		return f.e.Assign(f.sys, tx, Assignment{Role: "admin", Scope: star.Object, Subject: star.Subject})
	}); err == nil {
		t.Error("a role at *")
	}
	f.do(func(tx *db.Tx) error { // one from before
		if err := errors.Join(tx.BumpRevision(f.sys), put(f.sys, tx, []Tuple{star})); err != nil {
			return err
		}
		l, err := f.e.ListObjects(f.sys, tx, Request{Principal: u, Action: "read", Resource: Resource{Ref: Ref{"app.folder", ""}}})
		if l.All || l.AllIf {
			t.Errorf("everything is open: %+v", l)
		}
		return err
	})
}

// A rule about the groups or attributes of somebody else than the one who asks would never apply.
func TestPoliciesSeeOnlyPrincipal(t *testing.T) {
	for policy, sound := range map[string]bool{
		`forbid(principal, action, resource is document) when { resource has owner && resource.owner in Group::"vips" };`:                                                                                  false,
		`forbid(principal, action, resource is document) when { resource has owner && resource.owner has department && resource.owner.department == "hr" };`:                                               false,
		`forbid(principal, action, resource is document) when { resource has owner && resource.owner is User in Group::"vips" };`:                                                                          false,
		`forbid(principal, action, resource is document) when { resource has owner && (if resource.class == "x" then resource.owner else principal) in Group::"vips" };`:                                   false,
		`forbid(principal, action, resource) when { User::"6b1f0d4e-7d0b-4c51-9a0e-000000000000" in Group::"vips" };`:                                                                                      false,
		`forbid(principal, action, resource is document) when { resource has owner && resource.owner == principal && principal in Group::"vips" && principal has department && resource in folder::"1" };`: true,
	} {
		_, _, problems := Inspect("app", 1, []byte(testModel), policy, []byte(`{"tests":[]}`))
		if (len(problems) == 0) != sound || !sound && !strings.Contains(problems[0].Message, "principal only") {
			t.Errorf("%s: %v", policy, problems)
		}
		// What is published already goes on deciding.
		m, _ := UnmarshalModel([]byte(testModel))
		if _, problems := Compile("app", 1, m, policy); len(problems) > 0 {
			t.Errorf("%s: %v", policy, problems)
		}
	}
}

// However an application writes the ID of a person, it is the same person.
func TestOwnersInCapitals(t *testing.T) {
	f := setup(t, `forbid(principal, action, resource is document) when { resource has owner && resource.owner == principal };`)
	u := f.user("u")
	f.write(tup("app.document:1#viewer@user:%s", u))
	for _, id := range []string{u, strings.ToUpper(u), "user:" + strings.ToUpper(u)} {
		ds, err := f.e.Check(f.sys, f.tenant, []Request{{Principal: u, Action: "read", Resource: Resource{Ref: Ref{"app.document", "1"}, Attributes: map[string]any{"class": "a", "owner": id}}}}, Options{})
		if err != nil || ds[0].Allowed {
			t.Errorf("%s: %+v %v", id, ds, err)
		}
	}
}

// A tenant that was deleted and comes back from an export may publish another text under a number that this server knows.
func TestPoliciesOfAnotherEpoch(t *testing.T) {
	f := setup(t, `permit(principal, action, resource);`)
	u := f.user("u")
	ask := func() bool {
		t.Helper()
		ds, err := f.e.Check(f.sys, f.tenant, []Request{{Principal: u, Action: "read", Resource: Resource{Ref: Ref{"app.folder", "1"}}}}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		return ds[0].Allowed
	}
	if !ask() {
		t.Fatal("refused")
	}
	m, _ := UnmarshalModel([]byte(testModel))
	before, _ := Compile("app", 1, m, `forbid(principal, action, resource);`)
	f.e.sets.Range(func(k, _ any) bool { f.e.sets.Store(k, before); return true })
	if ask() {
		t.Fatal("what is in memory does not decide")
	}
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.sys, `UPDATE tenants SET epoch = epoch + 1 WHERE id = $1`, f.tenant)
		return err
	})
	if !ask() {
		t.Error("the text from before decides")
	}
}

// A scenario counts hours where its time says that it is.
func TestScenariosHaveTheirZone(t *testing.T) {
	suite, err := ParseSuite([]byte(`{"users":{"ana":{}},"tests":[
		{"name":"evening there","at":"2027-01-04T23:30:00+02:00","principal":"ana","action":"read","resource":{"type":"app.folder","id":"1"},"expect":"allow"},
		{"name":"evening in London","at":"2027-01-04T21:30:00Z","principal":"ana","action":"read","resource":{"type":"app.folder","id":"1"},"expect":"deny"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := UnmarshalModel(json.RawMessage(testModel))
	set, problems := Compile("app", 1, m, `permit(principal, action, resource) when { context.sys.hour == 23 };`)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	outs, err := suite.Run(set)
	for _, o := range outs {
		if !o.Passed {
			t.Errorf("%s: %s", o.Name, o.Problem)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}

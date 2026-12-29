package authz

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/bloopdex/aegis/internal/db"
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

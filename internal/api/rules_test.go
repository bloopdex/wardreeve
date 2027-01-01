package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/google/uuid"
)

// Each of these is a guard that no other test noticed when it was switched off.

// token gets a client's token for a resource.
func (f *fix) token(sp *space, id, pass, resource string) string {
	f.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "resource": {resource}}
	r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(id, pass)
	w := httptest.NewRecorder()
	f.OAuth.Token(w, r, sp.site)
	_, rest, _ := strings.Cut(w.Body.String(), `"access_token":"`)
	t, _, ok := strings.Cut(rest, `"`)
	if !ok {
		f.Fatalf("no token: %d %s", w.Code, w.Body)
	}
	return t
}

func TestCallerRules(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	// What a page of another site can cause: the cookie, but not the header.
	for _, method := range []string{"GET", "POST"} {
		r := httptest.NewRequest(method, "/api/v1/groups", strings.NewReader(`{"name":"evil"}`))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "sid", Value: sp.ownerSID})
		w := httptest.NewRecorder()
		if f.handler(w, r, sp.site); w.Code != 401 {
			t.Errorf("%s with nothing but the cookie: %d", method, w.Code)
		}
	}

	f.ok(sp, sp.ownerSID, "PATCH", "/api/v1/applications/docs", m{"audience": "https://docs.test"})
	cl := f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications/docs/clients", m{"client_name": "S", "grant_types": []string{"client_credentials"}, "scopes": []string{"admin", "authz.check"}})
	app, api := f.token(sp, cl.str("client_id"), cl.str("client_secret"), "https://docs.test"), f.token(sp, cl.str("client_id"), cl.str("client_secret"), sp.site.API())
	f.no(sp, "auth Bearer "+app, "GET", "/api/v1/me", nil, 401, "invalid_token") // a token for the application, sent to Wardreeve
	svc := f.service(sp, "docs", "authz.check")
	ask := func(q m) answer { return f.call(sp, svc, "POST", "/api/v1/check", m{"requests": []any{q}}) }
	about := q("", "read", "docs.document", "1")
	about["token"] = api // a token for Wardreeve, sent to the application
	if a := ask(about); a.status != 400 || a.str("code") != "invalid_subject_token" {
		t.Error("another audience:", a.status, a.raw)
	}
	about["token"] = app
	if a := ask(about); a.status != 200 {
		t.Error("the right audience:", a.status, a.raw)
	}
	about["principal"] = sp.user.ID.String()
	if a := ask(about); a.status != 400 || a.str("code") != "invalid" {
		t.Error("a token and somebody else's name:", a.status, a.raw)
	}

	// Tokens for scripts.
	good := func() m { return m{"name": "ci", "scopes": []string{"admin"}, "days": 1} }
	for name, change := range map[string]m{"no name": {"name": ""}, "long name": {"name": strings.Repeat("x", 101)}, "no days": {"days": 0}, "many days": {"days": 367}, "no scopes": {"scopes": []string{}}, "unknown scope": {"scopes": []string{"openid"}}} {
		in := good()
		for k, v := range change {
			in[k] = v
		}
		f.no(sp, sp.ownerSID, "POST", "/api/v1/me/tokens", in, 400, "invalid")
		_ = name
	}
	bot := f.ok(sp, sp.ownerSID, "POST", "/api/v1/users", m{"username": "bot", "kind": "service"}).str("id")
	f.no(sp, sp.ownerSID, "POST", "/api/v1/users/"+sp.user.ID.String()+"/tokens", good(), 400, "invalid") // a person's
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/users/"+bot+"/tokens", good())
	tok := f.ok(sp, sp.ownerSID, "POST", "/api/v1/me/tokens", good()).str("token")
	f.ok(sp, "auth Bearer "+tok, "GET", "/api/v1/users", nil)
	f.no(sp, "auth Bearer "+tok, "POST", "/api/v1/users/"+bot+"/tokens", good(), 403, "forbidden") // a token that would outlive itself
	if a := f.ok(sp, sp.ownerSID, "GET", "/api/v1/me/tokens", nil); !strings.Contains(a.raw, "last_used_at") {
		t.Error("nobody can see that a token is in use:", a.raw)
	}

	// The own activity shows that an administrator acted, not from where.
	f.ok(sp, sp.ownerSID, "PATCH", "/api/v1/users/"+sp.user.ID.String(), m{"name": "Ulf"})
	f.ok(sp, sp.userSID, "PATCH", "/api/v1/me", m{"name": "Ulf U"})
	for _, x := range f.ok(sp, sp.userSID, "GET", "/api/v1/me/activity", nil).items() {
		row := x.(m)
		if own := row["actor"] == "user:"+sp.user.ID.String(); own != (row["personal"] != nil) {
			t.Error("activity:", row)
		}
	}

	// A new address or number is not a proven one.
	mia := f.ok(sp, sp.ownerSID, "POST", "/api/v1/users", m{"username": "mia", "phone": "+4915112345678", "phone_verified": true})
	if a := f.ok(sp, sp.ownerSID, "PATCH", "/api/v1/users/"+mia.str("id"), m{"phone": "+4915112345679"}); mia.body["phone_verified"] != true || a.body["phone_verified"] != false {
		t.Error("phone:", mia.raw, a.raw)
	}
}

func TestApplicationRules(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	f.ok(sp, o, "POST", "/api/v1/applications", m{"slug": "pay", "name": "Pay"}) // without a policy
	const docs = "/api/v1/applications/docs"
	cl := f.ok(sp, o, "POST", docs+"/clients", m{"client_name": "S", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.check"}}).str("client_id")
	many := make([]any, 1001)
	for i := range many {
		many[i] = tuple("docs.document:1", "viewer", "user:"+uuid.NewString())
	}
	for name, c := range map[string][3]any{
		"own id":             {"POST", "/api/v1/applications", m{"slug": "x", "name": "x", "id": uuid.New()}},
		"new short name":     {"PATCH", docs, m{"slug": "other"}},
		"audience is us":     {"PATCH", docs, m{"audience": sp.site.Base}},
		"overlap":            {"POST", docs + "/clients/" + cl + "/secret", m{"overlap_minutes": 7*24*60 + 1}},
		"negative overlap":   {"POST", docs + "/clients/" + cl + "/secret", m{"overlap_minutes": -1}},
		"another's type":     {"GET", docs + "/relations?object_type=pay.document", nil},
		"tenant's roles":     {"GET", docs + "/relations?object_type=tenant", nil},
		"too many relations": {"POST", docs + "/relations", m{"add": many}},
		"full type":          {"DELETE", docs + "/objects/docs.document/1", nil},
		"no policy":          {"GET", "/api/v1/applications/pay/permissions?type=document&id=1&principal=" + sp.user.ID.String(), nil},
		"no such type":       {"GET", docs + "/permissions?type=nope&id=1&principal=" + sp.user.ID.String(), nil},
		"signing algorithm":  {"POST", "/api/v1/keys/rotate", m{"alg": "none"}},
		"role's place":       {"POST", "/api/v1/assignments", m{"role": "owner", "scope": m{"type": "planet", "id": "1"}, "subject": m{"type": "user", "id": sp.user.ID}}},
	} {
		if a := f.call(sp, o, c[0].(string), c[1].(string), c[2]); a.status != 400 || a.str("code") != "invalid" {
			t.Errorf("%s: %d %s", name, a.status, a.raw)
		}
	}
	f.no(sp, o, "PUT", docs+"/versions/0", m{"note": "x"}, 404, "not_found")
	assign := func(tenant any) m {
		return m{"role": "auditor", "scope": m{"type": "tenant", "id": tenant}, "subject": m{"type": "user", "id": sp.user.ID}}
	}
	f.no(sp, o, "POST", "/api/v1/assignments", assign(f.other.site.Tenant.ID), 404, "not_found")
	f.ok(sp, o, "POST", "/api/v1/assignments", assign(sp.site.Tenant.ID))
	for _, short := range []m{{"role": "helper", "scope": m{"type": "tenant", "id": ""}, "subject": m{"type": "user", "id": sp.user.ID}}, {"role": "*", "scope": sp.tenant(), "subject": m{"type": "user", "id": sp.user.ID}}, {"role": "helper", "scope": sp.tenant(), "subject": m{"type": "user", "id": sp.user.ID, "relation": "member"}}} {
		if a := f.call(sp, o, "POST", "/api/v1/assignments/remove", short); a.status < 400 {
			t.Errorf("removed: %v", short)
		}
	}

	// Searches of AuthZEN stay inside the applications.
	for _, typ := range []string{"tenant", "pay.document"} {
		if a := f.call(sp, o, "POST", "/access/v1/search/resource", m{"subject": m{"type": "user", "id": sp.user.ID}, "action": m{"name": "read"}, "resource": m{"type": typ}}); a.status != 400 {
			t.Errorf("search in %s: %d %s", typ, a.status, a.raw)
		}
	}

	// Who asked for access is shown to those who decide, and to nobody else.
	f.ok(sp, o, "PUT", "/api/v1/roles/reader", m{"description": "", "permissions": []string{"tenant:users.read"}, "includes": []string{}, "settings": m{"requestable": true, "max_minutes": 60, "approvals": 1}})
	mia := f.person(sp, "mia")
	if a := f.call(sp, f.login(sp, mia, 2), "POST", "/api/v1/me/requests", m{"kind": "role", "role": "reader", "object": m{"type": "tenant", "id": sp.site.Tenant.ID}, "reason": "Quarterly audit", "minutes": 60}); a.status >= 300 {
		t.Fatal(a.raw)
	}
	see := func(sid string) int { return len(f.ok(sp, sid, "GET", "/api/v1/requests", nil).items()) }
	stranger := f.login(sp, f.person(sp, "sam"), 2)
	if see(o) != 1 || see(stranger) != 0 {
		t.Errorf("requests: the owner sees %d, a stranger %d", see(o), see(stranger))
	}
}

func TestSCIMRules(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	tok := "auth Bearer " + f.ok(sp, sp.ownerSID, "POST", "/api/v1/me/tokens", m{"name": "x", "scopes": []string{"scim"}, "days": 1}).str("token")
	bad := func(what, method, path string, body any, status int) {
		t.Helper()
		if a := f.call(sp, tok, method, path, body); a.status != status {
			t.Errorf("%s: %d %s", what, a.status, a.raw)
		}
	}
	const users, groups = "/scim/v2/Users", "/scim/v2/Groups"
	bad("two values", "POST", users, `{"userName":"a"}{"userName":"b"}`, 400)
	bad("no name", "POST", users, m{"displayName": "A"}, 400)
	bad("empty name", "POST", users, m{"userName": ""}, 400)
	bad("active is a word", "POST", users, m{"userName": "a", "active": "perhaps"}, 400)

	a := f.ok(sp, tok, "POST", users, m{"userName": "ann", "externalId": "e1", "emails": []any{m{"value": "first@acme.test"}, m{"value": "main@acme.test", "primary": true}}, "phoneNumbers": []any{m{"value": "+49 (151) 123-45678"}}})
	id := a.str("id")
	path := users + "/" + id
	if !strings.Contains(a.raw, "main@acme.test") || strings.Contains(a.raw, "first@") || !strings.Contains(a.raw, "+4915112345678") || a.str("externalId") != "e1" {
		t.Error(a.raw)
	}
	bad("unknown operation", "PATCH", path, patchOp(m{"op": "move", "path": "displayName", "value": "x"}), 400)
	bad("removal without a path", "PATCH", path, patchOp(m{"op": "remove", "value": m{"displayName": "x"}}), 400)
	bad("name removed", "PATCH", path, patchOp(m{"op": "remove", "path": "userName"}), 400)
	if a := f.ok(sp, tok, "PATCH", path, patchOp(m{"op": "remove", "path": "externalId", "value": "e1"}, m{"op": "remove", "path": "phoneNumbers"})); a.str("externalId") != "" || strings.Contains(a.raw, "phoneNumbers") {
		t.Error("removed attributes:", a.raw)
	}
	// Whom SCIM made it may delete, with whatever rights they hold in applications.
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications/docs/relations", m{"add": []any{tuple("docs.document:1", "owner", "user:"+id)}})

	// A service account is no person.
	bot := f.ok(sp, sp.ownerSID, "POST", "/api/v1/users", m{"username": "bot", "kind": "service"}).str("id")
	bad("service account", "GET", users+"/"+bot, nil, 404)
	bad("service account", "DELETE", users+"/"+bot, nil, 404)
	if a := f.ok(sp, tok, "GET", users, nil); strings.Contains(a.raw, bot) || !strings.Contains(a.raw, id) {
		t.Error("list of people:", a.raw)
	}
	if a := f.ok(sp, tok, "GET", users+"?count=1&startIndex=2", nil); a.body["itemsPerPage"] != 1.0 || a.body["startIndex"] != 2.0 || a.body["totalResults"].(float64) < 3 {
		t.Error("a page:", a.raw)
	}

	// Members: once each, groups in groups, replaced, removed, and all removed.
	inner := f.ok(sp, tok, "POST", groups, m{"displayName": "Inner"}).str("id")
	g := f.ok(sp, tok, "POST", groups, m{"displayName": "Outer", "externalId": "g", "members": []any{m{"value": id}, m{"value": strings.ToUpper(id)}, m{"value": inner}}})
	gp := groups + "/" + g.str("id")
	members := func(want ...string) {
		t.Helper()
		a := f.ok(sp, tok, "GET", gp, nil)
		list, _ := a.body["members"].([]any)
		for _, w := range want {
			if !strings.Contains(a.raw, w) {
				t.Errorf("%s is missing: %s", w, a.raw)
			}
		}
		if len(list) != len(want) || a.str("externalId") != "g" {
			t.Errorf("want %d members: %s", len(want), a.raw)
		}
	}
	members(id, inner)
	f.in(sp, func(tx *db.Tx) error {
		var n int
		if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM tuples WHERE tenant_id = $1 AND object_id = $2 AND subject_type = 'group' AND subject_id = $3`, tx.Tenant, g.str("id"), inner).Scan(&n); err != nil || n != 1 {
			t.Error("a group in a group is stored as something else", n, err)
		}
		return nil
	})
	f.ok(sp, tok, "PATCH", gp, patchOp(m{"op": "replace", "path": "members", "value": m{"value": id}})) // one, not in a list
	members(id)
	bad("member without an id", "PATCH", gp, patchOp(m{"op": "add", "path": "members", "value": []any{m{"value": "ann"}}}), 400)
	bad("attribute", "PATCH", gp, patchOp(m{"op": "replace", "path": "roles", "value": "x"}), 400)
	f.ok(sp, tok, "PATCH", gp, patchOp(m{"op": "replace", "path": "displayName", "value": "Outside"}))
	if a := f.ok(sp, tok, "GET", gp, nil); a.str("displayName") != "Outside" {
		t.Error("a new name:", a.raw)
	}
	f.ok(sp, tok, "PATCH", gp, patchOp(m{"op": "remove", "path": "members"}))
	members()

	f.assign(sp, sp.user, "auditor", sp.tenant())
	f.ok(sp, tok, "DELETE", path, nil)
	f.in(sp, func(tx *db.Tx) error {
		ts, err := authz.Find(f.ctx, tx, authz.Filter{Subject: authz.Ref{Type: "user", ID: id}, Limit: 10})
		if len(ts) > 0 {
			t.Error("a deleted person still has rights:", ts)
		}
		return err
	})
}

// Only the platform's own tenant manages tenants: an owner elsewhere holds the same permissions.
func TestTenantsAreManagedInOnePlace(t *testing.T) {
	f := setup(t)
	id := f.other.site.Tenant.ID.String()
	calls := func(sp *space) (out []int) {
		for _, c := range [][3]any{
			{"GET", "/api/v1/tenants", nil},
			{"POST", "/api/v1/tenants", m{"slug": "third", "name": "Third", "owner": m{"username": "tina"}}},
			{"PUT", "/api/v1/tenants/" + id + "/status", m{"status": "suspended"}},
			{"PUT", "/api/v1/tenants/" + id + "/limits", m{"users": 1}},
			{"PUT", "/api/v1/tenants/" + id + "/deletion", m{"slug": "other"}},
			{"PUT", "/api/v1/tenants/" + id + "/status", m{"status": "active"}}, // not while it is going to be deleted
			{"DELETE", "/api/v1/tenants/" + id + "/deletion", nil},
			{"PUT", "/api/v1/tenants/" + id + "/deletion", m{"slug": "wrong"}},
			{"PUT", "/api/v1/tenants/" + id + "/deletion", m{"slug": "other", "days": 0}},
		} {
			out = append(out, f.call(sp, sp.ownerSID, c[0].(string), c[1].(string), c[2]).status)
		}
		return out
	}
	status := func() (s string) {
		all, err := tenant.List(f.ctx, f.OAuth.DB)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range all {
			s += x.Slug + " " + x.Status + ", "
		}
		return s
	}
	before := status()
	if got := calls(&f.acme); !slices.Equal(got, []int{404, 404, 404, 404, 404, 404, 404, 404, 404}) || status() != before {
		t.Errorf("the owner of an ordinary tenant: %v, tenants now: %s", got, status())
	}
	platform := f.space(tenant.System)
	if got := calls(&platform); !slices.Equal(got, []int{200, 201, 204, 204, 200, 400, 200, 400, 400}) || !strings.Contains(status(), "other suspended") || !strings.Contains(status(), "third active") {
		t.Errorf("the owner of the platform's tenant: %v, tenants now: %s", got, status())
	}
}

// What the operator allows a tenant is all it gets, and it does not notice until then.
func TestTenantLimits(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	if err := tenant.SetLimits(f.ctx, f.OAuth.DB, sp.site.Tenant.ID, tenant.Limits{Users: 3, Applications: 3, Relationships: 4}); err != nil {
		t.Fatal(err)
	}
	f.ok(sp, o, "POST", "/api/v1/users", m{"username": "third"})
	f.no(sp, o, "POST", "/api/v1/users", m{"username": "fourth"}, 409, "limit_reached")
	f.ok(sp, o, "POST", "/api/v1/applications", m{"slug": "one", "name": "One"}) // after cli and docs
	f.no(sp, o, "POST", "/api/v1/applications", m{"slug": "two", "name": "Two"}, 409, "limit_reached")
	refused := false
	for i := range 6 {
		a := f.call(sp, o, "POST", "/api/v1/applications/docs/relations", m{"add": []any{tuple(fmt.Sprint("docs.document:", i), "viewer", "user:"+sp.user.ID.String())}})
		refused = refused || a.str("code") == "limit_reached"
	}
	if !refused {
		t.Error("relationships have no limit")
	}
	if a := f.ok(sp, o, "GET", "/api/v1/tenant", nil); a.body["limits"].(m)["users"] != 3.0 {
		t.Error("the tenant does not see its limits:", a.raw)
	}
	f.ok(&f.other, f.other.ownerSID, "POST", "/api/v1/users", m{"username": "third"})
	f.ok(&f.other, f.other.ownerSID, "POST", "/api/v1/users", m{"username": "fourth"})
	platform := f.space(tenant.System)
	if err := tenant.SetLimits(f.ctx, f.OAuth.DB, platform.site.Tenant.ID, tenant.Limits{Requests: 1}); err == nil {
		t.Error("the platform's administrators can lock themselves out")
	}
}

func TestLogoUpload(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	var good, wide bytes.Buffer
	png.Encode(&good, image.NewGray(image.Rect(0, 0, 9, 9)))
	png.Encode(&wide, image.NewGray(image.Rect(0, 0, 2001, 1)))
	f.ok(sp, o, "PUT", "/api/v1/tenant/logo", m{"image": good.Bytes()})
	hash := func() any {
		return f.ok(sp, o, "GET", "/api/v1/tenant", nil).body["settings"].(m)["branding"].(m)["logo"]
	}
	if h, _ := hash().(string); len(h) != 32 {
		t.Error(h)
	}
	for _, b := range [][]byte{nil, []byte("<svg onload='x()'/>"), wide.Bytes(), append(good.Bytes(), make([]byte, 256<<10)...)} {
		f.no(sp, o, "PUT", "/api/v1/tenant/logo", m{"image": b}, 400, "invalid")
	}
	f.no(sp, o, "PATCH", "/api/v1/tenant", m{"settings": m{"branding": m{"logo": "https://elsewhere.test/x.png"}}}, 400, "invalid")
	f.no(sp, o, "PATCH", "/api/v1/tenant", m{"settings": m{"branding": m{"logo_url": "https://elsewhere.test/x.png"}}}, 400, "invalid")
	f.no(sp, f.acme.userSID, "PUT", "/api/v1/tenant/logo", m{"image": good.Bytes()}, 403, "")
	f.ok(sp, o, "PATCH", "/api/v1/tenant", m{"settings": m{"branding": m{"support": "Ask Olga"}}})
	f.ok(sp, o, "DELETE", "/api/v1/tenant/logo", nil)
	if b := f.ok(sp, o, "GET", "/api/v1/tenant", nil).body["settings"].(m)["branding"].(m); b["logo"] != nil || b["support"] != "Ask Olga" {
		t.Error(b)
	}
}

// Policies decide by attributes, so whoever may only look after accounts must not be able to change them.
func TestAttributesNeedTheirOwnPermission(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	f.ok(sp, o, "PUT", "/api/v1/roles/helpdesk", m{"description": "", "permissions": []string{"tenant:users.read", "tenant:users.write"}})
	help := f.person(sp, "hedda")
	f.assign(sp, help, "helpdesk", sp.tenant())
	h, ulf := f.login(sp, help, 2), "/api/v1/users/"+sp.user.ID.String()
	f.ok(sp, h, "PATCH", ulf, m{"name": "Ulf"})
	for _, spelled := range []string{"attributes", "Attributes", "ATTRIBUTES", "attribute\u017f"} { // encoding/json takes them all
		f.no(sp, h, "PATCH", ulf, m{spelled: m{"clearance": 9}}, 403, "forbidden")
	}
	f.no(sp, h, "POST", "/api/v1/users", m{"username": "new", "attributes": m{"clearance": 9}}, 403, "forbidden")
	f.ok(sp, h, "POST", "/api/v1/users", m{"username": "new"})
	if a := f.ok(sp, o, "PATCH", ulf, m{"attributes": m{"clearance": 1}}); a.body["attributes"].(m)["clearance"] != 1.0 {
		t.Error(a.raw)
	}
}

// A question may carry the person's token instead of a name. What it says about the sign-in, and the
// risk Wardreeve noted for the session, reach the policies.
func TestDecisionsSeeTheSession(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	const docs = "/api/v1/applications/docs"
	f.ok(sp, o, "PATCH", docs, m{"audience": "https://docs.test"})
	n := f.ok(sp, o, "POST", docs+"/versions", m{"note": "", "model": json.RawMessage(model), "policies": `@id("strong") forbid (principal, action == Action::"read", resource is document) unless { context.sys.aal >= 2 };
@id("calm") forbid (principal, action == Action::"read", resource is document) when { context.sys.risk >= 50 };`}).body["version"].(float64)
	f.ok(sp, o, "POST", fmt.Sprintf("%s/versions/%v/submit", docs, n), nil)
	f.ok(sp, o, "POST", fmt.Sprintf("%s/versions/%v/activate", docs, n), nil)

	cl := f.ok(sp, o, "POST", docs+"/clients", m{"client_name": "S", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.check"}}).str("client_id")
	var who string
	f.in(sp, func(tx *db.Tx) error {
		return tx.QueryRow(f.ctx, `SELECT user_id::text FROM clients WHERE id = $1`, cl).Scan(&who)
	})
	f.ok(sp, o, "POST", docs+"/relations", m{"add": []any{tuple("docs.document:1", "viewer", "user:"+who)}})
	ask := func(acr string, risk int) bool {
		var tok string
		f.in(sp, func(tx *db.Tx) (err error) {
			var sid string
			if err = tx.QueryRow(f.ctx, `UPDATE sessions SET risk = $1 WHERE tenant_id = $2 AND user_id = $3 RETURNING id::text`, risk, tx.Tenant, sp.user.ID).Scan(&sid); err != nil {
				return err
			}
			now := time.Now().Unix()
			tok, err = f.OAuth.Keys.Sign(f.ctx, tx, "ES256", "at+jwt", oauth.Claims{Issuer: sp.site.Issuer(), Subject: who, Audience: "https://docs.test", Client: cl, Issued: now, Expires: now + 60, ID: uuid.NewString(), Session: sid, AuthTime: now, ACR: acr})
			return err
		})
		about := q("", "read", "docs.document", "1")
		about["token"] = tok
		a := f.ok(sp, o, "POST", "/api/v1/check", m{"requests": []any{about}})
		return a.body["decisions"].([]any)[0].(m)["allowed"].(bool)
	}
	if weak, risky, good := ask("aal1", 0), ask("aal2", 50), ask("aal2", 0); weak || risky || !good {
		t.Errorf("without a second factor %v, risky %v, neither %v", weak, risky, good)
	}
}

func TestAssignmentsOnObjects(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	who := m{"type": "user", "id": sp.user.ID}
	f.ok(sp, o, "POST", "/api/v1/assignments", m{"role": "auditor", "scope": sp.tenant(), "subject": who})
	f.ok(sp, o, "POST", "/api/v1/assignments", m{"role": "app_admin", "scope": m{"type": "application", "id": sp.app.ID}, "subject": who})
	list := func(query string) int { return len(f.ok(sp, o, "GET", "/api/v1/assignments?"+query, nil).items()) }
	if a, b, c := list("role=auditor"), list("subject_type=user&subject_id="+sp.user.ID.String()), list("role=nobody"); a != 1 || b != 2 || c != 0 {
		t.Errorf("filters: by role %d, by person %d, unknown role %d", a, b, c)
	}
	gone := "/api/v1/groups/" + sp.group.ID.String() + "/members/user/" + sp.user.ID.String()
	f.no(sp, o, "DELETE", gone, nil, 404, "not_found") // never a member
}

// A host name belongs to the tenant that proves control of it; claiming it keeps nobody else out.
func TestDomainsBelongToWhoProvesThem(t *testing.T) {
	f := setup(t)
	const host = "id.shop.test"
	published := map[string]bool{}
	f.LookupTXT = func(_ context.Context, name string) (out []string, _ error) {
		if name != "_wardreeve-challenge."+host {
			t.Error("asked for", name)
		}
		for s := range published {
			out = append(out, s)
		}
		return out, nil
	}
	claim := func(sp *space) string {
		return f.ok(sp, sp.ownerSID, "POST", "/api/v1/domains", m{"host": host}).str("token")
	}
	prove := func(sp *space) int {
		return f.call(sp, sp.ownerSID, "POST", "/api/v1/domains/"+host+"/verify", nil).status
	}
	owner := func() string {
		ten, _ := tenant.ByHost(f.ctx, f.OAuth.DB, host)
		return ten.Slug
	}
	squatter, real := claim(&f.other), claim(&f.acme)
	published[real] = true
	if prove(&f.other) < 400 || owner() != "" {
		t.Error("proved with somebody else's record")
	}
	if c := prove(&f.acme); c >= 300 || owner() != "acme" {
		t.Error("the owner is kept out:", c, owner())
	}
	published[squatter] = true
	if c := prove(&f.other); c != 400 || owner() != "acme" {
		t.Error("the name changed hands:", c, owner())
	}
	f.no(&f.acme, f.acme.ownerSID, "DELETE", "/api/v1/domains/id.nobody.test", nil, 404, "")
	f.ok(&f.other, f.other.ownerSID, "DELETE", "/api/v1/domains/"+host, nil) // theirs, which was never proved
	if owner() != "acme" {
		t.Error("removed for everybody")
	}
	f.ok(&f.acme, f.acme.ownerSID, "DELETE", "/api/v1/domains/"+host, nil)
	if owner() != "" {
		t.Error("the name still leads to the tenant")
	}
}

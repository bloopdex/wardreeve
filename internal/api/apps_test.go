package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/google/uuid"
)

// service registers a confidential client with scopes and returns its Authorization header.
func (f *fix) service(sp *space, app string, scopes ...string) string {
	f.Helper()
	c := f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications/"+app+"/clients", m{"client_name": "Service", "grant_types": []string{"client_credentials"}, "scopes": scopes})
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {strings.Join(scopes, " ")}, "resource": {sp.site.API()}}
	r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(c.str("client_id")+":"+c.str("client_secret"))))
	w := httptest.NewRecorder()
	f.OAuth.Token(w, r, sp.site)
	tok := answer{raw: w.Body.String()}
	if _, rest, ok := strings.Cut(tok.raw, `"access_token":"`); ok {
		t, _, _ := strings.Cut(rest, `"`)
		return "auth Bearer " + t
	}
	f.Fatalf("no token: %d %s", w.Code, tok.raw)
	return ""
}

func tuple(obj, rel, sub string) m {
	ot, oi, _ := strings.Cut(obj, ":")
	st, si, _ := strings.Cut(sub, ":")
	si, rs, _ := strings.Cut(si, "#")
	return m{"object": m{"type": ot, "id": oi}, "relation": rel, "subject": m{"type": st, "id": si, "relation": rs}}
}

func q(who, action, typ, id string) m {
	return m{"principal": who, "action": action, "resource": m{"type": typ, "id": id}}
}

func TestDecisions(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	ulf := sp.user.ID.String()
	svc := f.service(sp, "docs", "authz.check", "authz.write")
	a := f.ok(sp, svc, "POST", "/api/v1/applications/docs/relations", m{"add": []any{tuple("docs.document:1", "viewer", "user:"+ulf), tuple("docs.document:2", "owner", "user:"+ulf)}})
	rev := a.head.Get("X-Authz-Revision")

	allowed := func(a answer) (out string) {
		t.Helper()
		ds, _ := a.body["decisions"].([]any)
		for _, d := range ds {
			out += map[bool]string{true: "+", false: "-"}[d.(m)["allowed"].(bool)]
		}
		return out
	}
	ask := m{"min_revision": rev, "requests": []any{q(ulf, "read", "docs.document", "1"), q(ulf, "write", "docs.document", "1"), q(ulf, "write", "docs.document", "2"), q(f.person(sp, "mia").ID.String(), "read", "docs.document", "1"), q(uuid.NewString(), "read", "docs.document", "1")}}
	if got := allowed(f.ok(sp, svc, "POST", "/api/v1/check", ask)); got != "+-+--" {
		t.Error("check:", got)
	}
	for name, r := range map[string]m{"unknown application": q(ulf, "read", "nope.document", "1"), "nobody": q("", "read", "docs.document", "1")} {
		if a := f.call(sp, svc, "POST", "/api/v1/check", m{"requests": []any{r}}); a.status != 400 {
			t.Errorf("%s: %d %s", name, a.status, a.raw)
		}
	}
	f.no(sp, svc, "POST", "/api/v1/check", m{"requests": []any{}}, 400, "invalid")
	// Explanations reveal more than the scope permits.
	why := q(ulf, "read", "docs.document", "1")
	why["explain"] = true
	f.no(sp, svc, "POST", "/api/v1/check", m{"requests": []any{why}}, 403, "")
	if a := f.ok(sp, sp.ownerSID, "POST", "/api/v1/check", m{"requests": []any{why}}); !strings.Contains(a.raw, `"explanation"`) {
		t.Error(a.raw)
	}
	// Nor does it reach what the application does not own.
	f.no(sp, svc, "POST", "/api/v1/check", m{"requests": []any{q(ulf, "users.read", "tenant", sp.site.Tenant.ID.String())}}, 403, "")
	f.no(sp, sp.userSID, "POST", "/api/v1/check", m{"requests": []any{q(ulf, "read", "docs.document", "1")}}, 403, "")

	if a := f.ok(sp, svc, "POST", "/api/v1/list-objects", q(ulf, "read", "docs.document", "")); a.raw != "" && !strings.Contains(a.raw, `"ids":["1","2"]`) {
		t.Error(a.raw)
	}
	if a := f.ok(sp, svc, "POST", "/api/v1/list-subjects", m{"action": "read", "resource": m{"type": "docs.document", "id": "1"}}); !strings.Contains(a.raw, ulf) {
		t.Error(a.raw)
	}
	if a := f.ok(sp, svc, "GET", "/api/v1/applications/docs/permissions?type=document&id=2&principal="+ulf, nil); len(a.body["actions"].(m)) != 3 || a.body["actions"].(m)["write"].(m)["allowed"] != true {
		t.Error(a.raw)
	}
	if a := f.ok(sp, svc, "GET", "/api/v1/applications/docs/relations?object_type=docs.document&object_id=1", nil); len(a.items()) != 1 {
		t.Error(a.raw)
	}

	// Another application of the same tenant is out of reach, for its clients and by its types.
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications", m{"slug": "pay", "name": "Pay"})
	pay := f.service(sp, "pay", "authz.check", "authz.write")
	f.no(sp, pay, "POST", "/api/v1/check", m{"requests": []any{q(ulf, "read", "docs.document", "1")}}, 403, "")
	f.no(sp, pay, "POST", "/api/v1/applications/docs/relations", m{"add": []any{tuple("docs.document:1", "owner", "user:"+ulf)}}, 403, "")
	if a := f.call(sp, pay, "POST", "/api/v1/applications/pay/relations", m{"add": []any{tuple("docs.document:1", "owner", "user:"+ulf)}}); a.status < 400 {
		t.Error("an application writes relationships of another:", a.raw)
	}
	if a := f.call(sp, svc, "POST", "/api/v1/applications/docs/relations", m{"add": []any{tuple("tenant:"+sp.site.Tenant.ID.String(), "role.owner", "user:"+ulf)}}); a.status < 400 {
		t.Error("an application gives out roles of the tenant:", a.raw)
	}
	f.no(sp, pay, "GET", "/api/v1/applications/docs/relations?object_type=docs.document", nil, 403, "")
	f.no(sp, svc, "GET", "/api/v1/users", nil, 403, "")

	f.ok(sp, svc, "DELETE", "/api/v1/applications/docs/objects/document/2", nil)
	if a := f.ok(sp, sp.ownerSID, "GET", "/api/v1/audit?type=relationships.changed&limit=1", nil); !strings.Contains(a.raw, "docs.document:2#") {
		t.Error("what went with the object is not in the log:", a.raw)
	}
	if got := allowed(f.ok(sp, svc, "POST", "/api/v1/check", m{"requests": []any{q(ulf, "write", "docs.document", "2")}})); got != "-" {
		t.Error("a forgotten object still permits")
	}

	// A consistency token from the future or of another installation refuses rather than guesses.
	if a := f.call(sp, svc, "POST", "/api/v1/check", m{"min_revision": "x", "requests": []any{q(ulf, "read", "docs.document", "1")}}); a.status == 200 && allowed(a) != "-" {
		t.Error("min_revision is ignored:", a.raw)
	}
}

func TestAuthZEN(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	ulf := sp.user.ID.String()
	svc := f.service(sp, "docs", "authz.check", "authz.write")
	f.ok(sp, svc, "POST", "/api/v1/applications/docs/relations", m{"add": []any{tuple("docs.document:1", "viewer", "user:"+ulf)}})
	z := func(action, id string) m {
		return m{"subject": m{"type": "user", "id": ulf}, "action": m{"name": action}, "resource": m{"type": "docs.document", "id": id}}
	}
	if a := f.ok(sp, svc, "POST", "/access/v1/evaluation", z("read", "1")); a.body["decision"] != true {
		t.Error(a.raw)
	}
	if a := f.ok(sp, svc, "POST", "/access/v1/evaluation", z("write", "1")); a.body["decision"] != false {
		t.Error(a.raw)
	}
	batch := z("read", "1")
	batch["evaluations"] = []any{m{}, m{"action": m{"name": "write"}}, m{"resource": m{"type": "docs.document", "id": "1"}}}
	n := func(sem string) int {
		batch["options"] = m{"evaluations_semantic": sem}
		return len(f.ok(sp, svc, "POST", "/access/v1/evaluations", batch).body["evaluations"].([]any))
	}
	if n("execute_all") != 3 || n("deny_on_first_deny") != 2 || n("permit_on_first_permit") != 1 {
		t.Error("the semantics of a batch")
	}
	batch["later"] = m{"unknown": "fields are ignored"}
	n("execute_all")
	batch["options"] = m{"evaluations_semantic": "x"}
	f.no(sp, svc, "POST", "/access/v1/evaluations", batch, 400, "")
	claims := z("read", "9")
	claims["subject"].(m)["properties"] = m{"role": "admin"}
	if a := f.ok(sp, svc, "POST", "/access/v1/evaluation", claims); a.body["decision"] != false || !strings.Contains(a.raw, `"ignored":["subject.properties"]`) {
		t.Error(a.raw)
	}
	if a := f.ok(sp, svc, "POST", "/access/v1/evaluations", z("read", "1")); a.body["decision"] != true || a.body["evaluations"] != nil {
		t.Error(a.raw)
	}
	robot := z("read", "1")
	robot["subject"] = m{"type": "robot", "id": ulf}
	if a := f.ok(sp, svc, "POST", "/access/v1/evaluation", robot); a.body["decision"] != false {
		t.Error(a.raw)
	}
	if a := f.ok(sp, svc, "POST", "/access/v1/search/action", z("", "1")); len(a.body["results"].([]any)) != 1 || !strings.Contains(a.raw, `{"name":"read"}`) {
		t.Error(a.raw)
	}
	ship := z("read", "1")
	ship["resource"] = m{"type": "spaceship", "id": "1"}
	for _, what := range []string{"action", "resource", "subject"} {
		if a := f.ok(sp, svc, "POST", "/access/v1/search/"+what, ship); len(a.body["results"].([]any)) != 0 {
			t.Error(a.raw)
		}
		f.no(sp, svc, "POST", "/access/v1/search/"+what, m{"subject": m{"type": "user", "id": ulf}}, 400, "")
	}
	res := z("read", "")
	if a := f.ok(sp, svc, "POST", "/access/v1/search/resource", res); len(a.body["results"].([]any)) != 1 || a.body["context"].(m)["complete"] != true {
		t.Error(a.raw)
	}
	if a := f.ok(sp, svc, "POST", "/access/v1/search/subject", z("read", "1")); len(a.body["results"].([]any)) != 2 || !strings.Contains(a.raw, ulf) { // and the owner of the tenant
		t.Error(a.raw)
	}
	// Whoever is refused, because the standard has no words to say what the application can do, is not in a list either.
	vs := "/api/v1/applications/docs/versions"
	next := fmt.Sprint(vs, "/", f.ok(sp, sp.ownerSID, "POST", vs, m{"model": json.RawMessage(model), "policies": `@id("masked") @obligation("mask_fields iban") permit (principal, action == Action::"read", resource is document);`}).body["version"])
	f.ok(sp, sp.ownerSID, "POST", next+"/submit", nil)
	f.ok(sp, sp.ownerSID, "POST", next+"/activate", nil)
	if a := f.ok(sp, svc, "POST", "/access/v1/evaluation", z("read", "1")); a.body["decision"] != false {
		t.Error(a.raw)
	}
	for _, what := range []string{"action", "resource", "subject"} {
		a := f.ok(sp, svc, "POST", "/access/v1/search/"+what, z("read", "1"))
		if more, said := a.body["context"].(m); len(a.body["results"].([]any)) != 0 || said && more["complete"] != false {
			t.Errorf("%s: %s", what, a.raw)
		}
	}
	if a := f.ok(sp, "", "GET", "/.well-known/authzen-configuration", nil); a.str("access_evaluation_endpoint") != sp.site.Base+"/access/v1/evaluation" {
		t.Error(a.raw)
	}
}

// The administrator of one application must not reach the tenant through a client they register.
func TestApplicationAdminCannotEscalate(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	dev := f.person(sp, "dev")
	f.assign(sp, dev, "app_admin", authz.Ref{Type: "application", ID: sp.app.ID.String()})
	sid := f.login(sp, dev, 2)
	const cs = "/api/v1/applications/docs/clients"
	web := m{"client_name": "Web", "redirect_uris": []string{"https://docs.test/cb"}}
	id := f.ok(sp, sid, "POST", cs, web).str("client_id")
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications", m{"slug": "pay", "name": "Pay", "audience": "https://pay.test"})
	for name, more := range map[string]m{
		"scope admin":            {"scopes": []string{"openid", "admin"}},
		"another's audience":     {"resources": []string{"https://pay.test"}},
		"admin with credentials": {"scopes": []string{"admin"}, "grant_types": []string{"client_credentials"}},
	} {
		set := m{"client_name": "Web", "redirect_uris": []string{"https://docs.test/cb"}}
		for k, v := range more {
			set[k] = v
		}
		if a := f.call(sp, sid, "POST", cs, set); a.status != 403 && a.status != 400 {
			t.Errorf("%s: registered: %d %s", name, a.status, a.raw)
		}
		if a := f.call(sp, sid, "PATCH", cs+"/"+id, m{"settings": more}); a.status != 403 && a.status != 400 {
			t.Errorf("%s: changed: %d %s", name, a.status, a.raw)
		}
	}
	// A client whose service account an owner gave a role: its secret is the owner's to renew.
	strong := f.ok(sp, sp.ownerSID, "POST", cs, m{"client_name": "Sync", "grant_types": []string{"client_credentials"}, "scopes": []string{"admin"}}).str("client_id")
	f.no(sp, sid, "POST", cs+"/"+strong+"/secret", m{"overlap_minutes": 0}, 403, "")
	f.no(sp, sid, "PATCH", cs+"/"+strong, m{"settings": m{"client_name": "Mine"}}, 403, "")
	f.no(sp, sid, "POST", "/api/v1/applications/pay/clients", web, 403, "")
	f.no(sp, sid, "GET", "/api/v1/users", nil, 403, "")
	// The client of one application is not found through another.
	f.no(sp, sp.ownerSID, "GET", "/api/v1/applications/pay/clients/"+id, nil, 404, "")
	if a := f.ok(sp, sid, "GET", "/api/v1/applications", nil); len(a.items()) != 1 {
		t.Error("shows applications beyond the role:", a.raw)
	}
	// No answer carries a stored hash.
	if a := f.ok(sp, sp.ownerSID, "GET", cs, nil); strings.Contains(a.raw, `"hash"`) {
		t.Error(a.raw)
	}
}

// A client has a secret or something better. Changing between them leaves nothing behind, and no way is half gone.
func TestSecretOrProof(t *testing.T) {
	f := setup(t)
	sp, cs := &f.acme, "/api/v1/applications/docs/clients"
	id := f.ok(sp, sp.ownerSID, "POST", cs, m{"client_name": "Job", "grant_types": []string{"client_credentials"}, "token_endpoint_auth_method": "client_secret_basic"}).str("client_id")
	job := m{"settings": m{"token_endpoint_auth_method": "private_key_jwt", "workloads": []m{{"issuer": "https://ci.test", "jwks_uri": "https://ci.test/keys", "audience": "https://id.test", "subject": "job"}}}}
	secrets := func() int {
		t.Helper()
		list, _ := f.ok(sp, sp.ownerSID, "GET", cs+"/"+id, nil).body["secrets"].([]any)
		return len(list)
	}
	later := func(ago string) {
		f.in(sp, func(tx *db.Tx) error {
			_, err := tx.Exec(f.ctx, `UPDATE sessions SET auth_time = now() - $2::interval WHERE tenant_id = $1`, tx.Tenant, ago)
			return err
		})
	}
	// What lets somebody act as the client is changed only by somebody who has just signed in.
	later("2 hours")
	f.no(sp, sp.ownerSID, "PATCH", cs+"/"+id, job, 403, "step_up_required")
	f.ok(sp, sp.ownerSID, "PATCH", cs+"/"+id, m{"settings": m{"client_name": "Nightly"}})
	later("0 hours")
	f.ok(sp, sp.ownerSID, "PATCH", cs+"/"+id, job)
	if n := secrets(); n != 0 {
		t.Error("secrets outlive the change to something better:", n)
	}
	// Old versions kept them: they do not come back either.
	f.in(sp, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE clients SET secrets = '[{"hash": "", "hint": "left", "created_at": "2026-01-01T00:00:00Z"}]' WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id)
		return err
	})
	f.ok(sp, sp.ownerSID, "PATCH", cs+"/"+id, m{"settings": m{"token_endpoint_auth_method": "client_secret_post", "workloads": nil}})
	if n := secrets(); n != 0 {
		t.Error("a forgotten secret counts again:", n)
	}
	f.ok(sp, sp.ownerSID, "PATCH", cs+"/"+id, job)
	// Back in one step: all of it or nothing.
	back := m{"overlap_minutes": 0, "token_endpoint_auth_method": "client_secret_basic"}
	f.no(sp, sp.ownerSID, "POST", cs+"/"+id+"/secret", m{"overlap_minutes": 0}, 400, "invalid")
	f.no(sp, sp.ownerSID, "POST", cs+"/"+id+"/secret", m{"token_endpoint_auth_method": "none"}, 400, "invalid")
	later("2 hours")
	f.no(sp, sp.ownerSID, "POST", cs+"/"+id+"/secret", back, 403, "step_up_required")
	later("0 hours")
	if a := f.ok(sp, sp.ownerSID, "GET", cs+"/"+id, nil); !strings.Contains(a.raw, "ci.test/keys") {
		t.Error("a refused change took the trust away:", a.raw)
	}
	if a := f.ok(sp, sp.ownerSID, "POST", cs+"/"+id+"/secret", back); !strings.HasPrefix(a.str("client_secret"), "ags_") || secrets() != 1 {
		t.Error(a.raw)
	}
	if a := f.ok(sp, sp.ownerSID, "GET", cs+"/"+id, nil); strings.Contains(a.raw, "ci.test") || !strings.Contains(a.raw, "client_secret_basic") {
		t.Error("what was trusted is still there:", a.raw)
	}
}

func TestRegistration(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	tok := f.ok(sp, sp.ownerSID, "POST", "/api/v1/me/tokens", m{"name": "dcr", "scopes": []string{"clients.register"}, "days": 1}).str("token")
	a := f.ok(sp, "auth Bearer "+tok, "POST", "/api/v1/applications/docs/register", m{"client_name": "New", "redirect_uris": []string{"https://n.test/cb"}, "token_endpoint_auth_method": "client_secret_basic", "grant_types": []string{"authorization_code"}, "tos_uri": "https://n.test/tos", "scope": "openid"})
	if a.status != 201 || a.str("client_id") == "" || a.str("client_secret") == "" || a.body["client_secret_expires_at"] != 0.0 || a.str("scope") != "openid" {
		t.Error(a.raw)
	}
	f.no(sp, "auth Bearer "+tok, "GET", "/api/v1/applications/docs/clients", nil, 403, "")
	f.no(sp, "", "POST", "/api/v1/applications/docs/register", m{"client_name": "New"}, 401, "")
}

func TestPolicyLifecycle(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	const vs = "/api/v1/applications/docs/versions"
	if a := f.ok(sp, o, "POST", "/api/v1/applications/docs/validate", m{"model": m{"types": m{}}, "policies": "permit("}); a.body["ok"] != false || len(a.body["problems"].([]any)) == 0 {
		t.Error(a.raw)
	}
	var mod any = parsed(model)
	n := f.ok(sp, o, "POST", vs, m{"model": mod, "policies": `@id("no-secret") forbid (principal, action, resource is document) when { resource has class && resource.class == "secret" };`, "note": "secrets",
		"scenarios": m{"tests": []any{m{"name": "secret", "principal": sp.user.ID.String(), "action": "read", "resource": m{"type": "docs.document", "id": "1", "attributes": m{"class": "secret"}}, "expect": "deny"}}}})
	num := n.body["version"]
	if num != 2.0 {
		t.Fatal(n.raw)
	}
	f.ok(sp, o, "PATCH", "/api/v1/applications/docs", m{"settings": m{"four_eyes": true}})
	f.ok(sp, o, "POST", vs+"/2/submit", nil)
	f.no(sp, o, "POST", vs+"/2/activate", nil, 400, "invalid")
	f.no(sp, o, "POST", vs+"/2/approve", nil, 400, "invalid") // the author
	second := f.person(sp, "anna")
	f.assign(sp, second, "owner", sp.tenant())
	sid := f.login(sp, second, 2)
	f.ok(sp, sid, "POST", vs+"/2/approve", nil)
	if a := f.ok(sp, sid, "GET", vs+"/2/compare?with=1", nil); !strings.Contains(a.raw, "no-secret") {
		t.Error(a.raw)
	}
	f.ok(sp, sid, "GET", vs+"/2/impact", nil)
	f.ok(sp, sid, "POST", vs+"/2/activate", nil)
	if a := f.ok(sp, o, "GET", "/api/v1/applications/docs", nil); a.body["active_version"] != 2.0 {
		t.Error(a.raw)
	}
	f.ok(sp, sid, "POST", vs+"/1/activate", nil) // back
	// Nobody who wrote part of a version approves it, whoever saved it last.
	f.ok(sp, o, "POST", vs, m{"model": mod, "policies": "", "note": "olga's"})
	f.ok(sp, sid, "PUT", vs+"/3", m{"model": mod, "policies": "", "note": "anna's"})
	f.ok(sp, o, "POST", vs+"/3/submit", nil)
	f.no(sp, o, "POST", vs+"/3/approve", nil, 400, "invalid")
	f.no(sp, sid, "POST", vs+"/3/approve", nil, 400, "invalid")
	third := f.person(sp, "tara")
	f.assign(sp, third, "owner", sp.tenant())
	f.ok(sp, f.login(sp, third, 2), "POST", vs+"/3/approve", nil)
	if a := f.call(sp, o, "POST", "/api/v1/applications/docs/relations", m{"remove": []any{tuple("docs.document:1", "role.admin", "user:"+sp.user.ID.String())}}); a.status != 400 || !strings.Contains(a.raw, "assignments") {
		t.Error("a role is taken away like a relationship:", a.raw)
	}
	// What somebody has read under a number may have been thrown away meanwhile. Another text does not get that number.
	f.ok(sp, o, "POST", vs, m{"model": mod, "policies": ""})
	f.ok(sp, o, "DELETE", vs+"/4", nil)
	if a := f.ok(sp, o, "POST", vs, m{"model": mod, "policies": ""}); a.body["version"] != 5.0 {
		t.Error("a number is given again:", a.raw)
	}
	// Four eyes can only be switched off by who could have set the application up.
	dev := f.person(sp, "dev")
	f.assign(sp, dev, "app_admin", authz.Ref{Type: "application", ID: sp.app.ID.String()})
	f.no(sp, f.login(sp, dev, 2), "PATCH", "/api/v1/applications/docs", m{"settings": m{"four_eyes": false}}, 403, "")
}

func TestGraph(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	g := f.ok(sp, sp.ownerSID, "POST", "/api/v1/groups", m{"name": "writers"}).str("id")
	f.ok(sp, sp.ownerSID, "PUT", "/api/v1/groups/"+g+"/members/user/"+sp.user.ID.String(), m{})
	svc := f.service(sp, "docs", "authz.write")
	f.ok(sp, svc, "POST", "/api/v1/applications/docs/relations", m{"add": []any{tuple("docs.document:1", "viewer", "group:"+g+"#member"), tuple("docs.document:1", "viewer", "user:"+sp.owner.ID.String())}})
	a := f.ok(sp, sp.ownerSID, "GET", "/api/v1/graph?type=docs.document&id=1", nil)
	if len(a.body["edges"].([]any)) != 3 || a.body["complete"] != true || a.body["names"].(m)[g] != "writers" || a.body["names"].(m)[sp.user.ID.String()] != "ulf" {
		t.Error(a.raw)
	}
	f.in(sp, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `INSERT INTO tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_rel) SELECT $1, 'docs.document', '2', 'viewer', 'user', gen_random_uuid()::text, '' FROM generate_series(1, 501)`, tx.Tenant)
		return err
	})
	if a := f.ok(sp, sp.ownerSID, "GET", "/api/v1/graph?type=docs.document&id=2", nil); len(a.body["edges"].([]any)) != 500 || a.body["complete"] != false {
		t.Error("a part of the graph passes for the whole:", a.raw)
	}
	if a := f.ok(sp, sp.ownerSID, "GET", "/api/v1/graph?type=user&id="+sp.user.ID.String()+"&up=true", nil); !strings.Contains(a.raw, "docs.document") {
		t.Error(a.raw)
	}
}

// Only an application's own agent gets its bundle, and may report decisions.
func TestAgents(t *testing.T) {
	f := setup(t)
	sp, foreign := &f.acme, &f.other
	const bundle, made = "/api/v1/applications/docs/bundle", "/api/v1/applications/docs/decisions"
	agent := f.service(sp, "docs", "authz.check", "authz.sync")
	a := f.ok(sp, agent, "GET", bundle, nil)
	var b authz.Bundle
	raw, _ := json.Marshal(a.body["data"])
	if err := json.Unmarshal(raw, &b); err != nil || b.App.Slug != "docs" || b.Tenant != sp.site.Tenant.ID || len(b.Users) == 0 || b.After != "" {
		t.Fatalf("%+v %v", b, err)
	}
	if strings.Contains(a.raw, foreign.site.Tenant.ID.String()) || strings.Contains(a.raw, foreign.user.ID.String()) {
		t.Error("the bundle knows another tenant")
	}
	for name, cred := range map[string]string{"owner": sp.ownerSID, "user": sp.userSID, "check only": f.service(sp, "docs", "authz.check")} {
		if a := f.call(sp, cred, "GET", bundle, nil); a.status != 403 {
			t.Errorf("%s gets the bundle: %d", name, a.status)
		}
		if a := f.call(sp, cred, "POST", made, m{"decisions": []any{}}); a.status != 403 {
			t.Errorf("%s reports decisions: %d", name, a.status)
		}
	}
	f.no(foreign, agent, "GET", bundle, nil, 401, "")
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications", m{"slug": "wiki", "name": "Wiki"})
	f.no(sp, agent, "GET", "/api/v1/applications/wiki/bundle", nil, 403, "forbidden")
	f.no(sp, agent, "POST", "/api/v1/applications/wiki/decisions", m{"decisions": []any{}}, 403, "forbidden")

	// It waits for a change, and tells only what is new.
	b.Revision = f.ok(sp, agent, "GET", bundle, nil).body["data"].(m)["revision"].(string)
	start := time.Now()
	a = f.ok(sp, agent, "GET", bundle+"?wait=1&after="+url.QueryEscape(b.Revision), nil)
	if d := a.body["data"].(m); d["revision"] != b.Revision || d["after"] != b.Revision || d["users"] != nil || time.Since(start) < time.Second {
		t.Errorf("nothing new: %s after %v", a.raw, time.Since(start))
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		f.call(sp, sp.ownerSID, "POST", "/api/v1/applications/docs/relations", m{"add": []any{tuple("docs.document:1", "viewer", "user:"+sp.user.ID.String())}})
	}()
	start = time.Now()
	a = f.ok(sp, agent, "GET", bundle+"?wait=20&after="+url.QueryEscape(b.Revision), nil)
	if d := a.body["data"].(m); d["changes"] == nil || time.Since(start) > 10*time.Second {
		t.Errorf("a change: %s after %v", a.raw, time.Since(start))
	}
	// A server that stops lets nobody wait, or it would have to hang up on them.
	stopping := make(chan struct{})
	close(stopping)
	f.Stopping = stopping
	b.Revision, start = a.body["data"].(m)["revision"].(string), time.Now()
	if a = f.ok(sp, agent, "GET", bundle+"?wait=20&after="+url.QueryEscape(b.Revision), nil); a.body["data"].(m)["revision"] != b.Revision || time.Since(start) > 10*time.Second {
		t.Errorf("while the server stops: %s after %v", a.raw, time.Since(start))
	}

	// Reports about others, of other days and with invented results are refused as a whole.
	who := sp.user.ID.String()
	d := func(more m) m {
		x := m{"at": time.Now().UTC().Format(time.RFC3339Nano), "principal": who, "action": "read", "object": "docs.document:1", "result": "allow", "reason": "permitted", "policy_version": 1, "revision": b.Revision}
		maps.Copy(x, more)
		return x
	}
	f.ok(sp, agent, "POST", made, m{"decisions": []any{d(nil), d(m{"result": "deny", "principal": "nobody"})}})
	for _, bad := range []m{{"object": "wiki.page:1"}, {"object": "docs"}, {"result": "yes"}, {"principal": "nobody"}, {"at": time.Now().Add(-25 * time.Hour).UTC().Format(time.RFC3339)}, {"at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}, {"reason": strings.Repeat("x", 101)}} {
		f.no(sp, agent, "POST", made, m{"decisions": []any{d(nil), d(bad)}}, 400, "")
	}

	// The copy holds every user and relationship, so an application's own administrator cannot give it away.
	boss := f.person(sp, "boss")
	f.assign(sp, boss, "admin", authz.Ref{Type: "application", ID: b.App.ID.String()})
	sid := f.login(sp, boss, 2)
	f.ok(sp, sid, "POST", "/api/v1/applications/docs/clients", m{"client_name": "x", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.check"}})
	f.no(sp, sid, "POST", "/api/v1/applications/docs/clients", m{"client_name": "x", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.sync"}}, 403, "")
}

// Someone who manages the clients of an application gets no further through them than they are themselves.
func TestClientAuthority(t *testing.T) {
	f := setup(t)
	sp, docs := &f.acme, "/api/v1/applications/docs/clients"
	f.ok(sp, sp.ownerSID, "PUT", "/api/v1/roles/client_admin", m{"description": "", "permissions": []string{"application:clients.write"}, "includes": []string{}})
	keeper := f.person(sp, "keeper")
	f.assign(sp, keeper, "client_admin", authz.Ref{Type: "application", ID: sp.app.ID.String()})
	sid := f.login(sp, keeper, 2)
	service := func(scopes ...string) m {
		return m{"client_name": "x", "grant_types": []string{"client_credentials"}, "scopes": scopes}
	}
	id := f.ok(sp, sid, "POST", docs, service()).str("client_id")
	for _, scope := range []string{"authz.check", "authz.write", "admin"} {
		f.no(sp, sid, "POST", docs, service(scope), 403, "")
		f.no(sp, sid, "PATCH", docs+"/"+id, m{"settings": m{"scopes": []string{scope}}}, 403, "")
	}
	// Sight of where everybody is signed in belongs to those who look after people, not after one application.
	account := func(scopes ...string) m {
		return m{"client_name": "x", "redirect_uris": []string{"https://x.test/back"}, "scopes": append(scopes, "openid")}
	}
	f.ok(sp, sid, "POST", docs, account())
	f.no(sp, sid, "POST", docs, account("account"), 403, "")
	seeing := docs + "/" + f.ok(sp, sp.ownerSID, "POST", docs, account("account")).str("client_id")
	f.no(sp, sid, "PATCH", seeing, m{"settings": m{"redirect_uris": []string{"https://evil.test/back"}}}, 403, "")
	f.no(sp, sid, "POST", seeing+"/secret", m{"overlap_minutes": 0}, 403, "")
	f.ok(sp, sp.ownerSID, "POST", seeing+"/secret", m{"overlap_minutes": 0})
	f.ok(sp, sid, "POST", docs+"/"+id+"/secret", m{"overlap_minutes": 0})
	// Once its account may do more, its secret is worth more than its keeper.
	robot := f.ok(sp, sp.ownerSID, "GET", docs+"/"+id, nil).str("service_account_id")
	f.assign(sp, directory.User{ID: uuid.MustParse(robot)}, "auditor", sp.tenant())
	f.no(sp, sid, "POST", docs+"/"+id+"/secret", m{"overlap_minutes": 0}, 403, "")
	f.no(sp, sid, "PATCH", docs+"/"+id, m{"settings": m{"client_name": "y"}}, 403, "")
}

// A service that also manages keeps what its scopes give for its own application, and gets nothing in another.
func TestMoreScopesNeverMeanLess(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications", m{"slug": "wiki", "name": "Wiki"})
	c := f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications/docs/clients", m{"client_name": "S", "grant_types": []string{"client_credentials"}, "scopes": []string{"admin", "authz.check", "authz.write"}})
	svc := "auth Bearer " + f.token(sp, c.str("client_id"), c.str("client_secret"), sp.site.API())
	ask := func(typ string) m {
		return m{"requests": []any{m{"principal": sp.user.ID, "action": "read", "resource": m{"type": typ, "id": "1"}}}}
	}
	f.ok(sp, svc, "POST", "/api/v1/check", ask("docs.document"))
	f.no(sp, svc, "POST", "/api/v1/check", ask("wiki.page"), 403, "")
	f.no(sp, svc, "GET", "/api/v1/users", nil, 403, "")
}

// People name each other; a name that nobody has never turns into a token for whoever holds it.
func TestDelegateByName(t *testing.T) {
	f := setup(t)
	sp, mine := &f.acme, "/api/v1/me/delegations"
	d := func(more m) m {
		out := m{"actions": []string{"read"}, "object_type": "docs.document", "object_id": "1", "expires_at": time.Now().Add(time.Hour)}
		maps.Copy(out, more)
		return out
	}
	for _, name := range []string{"ulf", "ulf@acme.test"} {
		a := f.ok(sp, sp.ownerSID, "POST", mine, d(m{"delegatee": name}))
		if a.str("delegatee_id") != sp.user.ID.String() || a.str("token") != "" {
			t.Errorf("%s: %s", name, a.raw)
		}
	}
	for _, bad := range []m{{"delegatee": "nobody"}, {"delegatee": "olga@other.test"}, {"delegatee": "ulf", "delegatee_id": sp.owner.ID}} {
		f.no(sp, sp.ownerSID, "POST", mine, d(bad), 400, "")
	}
	a := f.ok(sp, sp.userSID, "GET", mine, nil)
	if len(a.items()) != 2 || !strings.Contains(a.raw, "olga") {
		t.Error(a.raw)
	}
}

// Whoever is being signed out leaves nothing behind that lets them in again, not even in the same moment.
func TestNothingIsLeftBehind(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	share := m{"actions": []string{"read"}, "object_type": "docs.document", "object_id": "1", "expires_at": time.Now().Add(time.Hour)}
	key := m{"name": "x", "scopes": []string{"authz.check"}, "days": 1}
	f.ok(sp, sp.userSID, "POST", "/api/v1/me/delegations", share)
	if m := f.lastMail(sp); m.To != "ulf@acme.test" || !strings.Contains(m.Body, "lets its holder use") {
		t.Error("the person is not told:", m.To, m.Body)
	}
	kept := f.ok(sp, sp.userSID, "POST", "/api/v1/me/delegations", m{"delegatee": "olga", "actions": []string{"read"}, "object_type": "docs.document", "object_id": "1", "expires_at": time.Now().Add(time.Hour)}).str("id")
	left := func() (out []string) {
		f.in(sp, func(tx *db.Tx) (err error) {
			out, err = db.Column[string](f.ctx, tx, `SELECT id::text FROM delegations WHERE tenant_id = $1 AND delegator_id = $2 AND revoked_at IS NULL
				UNION ALL SELECT 'token' FROM api_tokens WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL
				UNION ALL SELECT purpose FROM one_time_tokens WHERE tenant_id = $1 AND user_id = $2 AND consumed_at IS NULL`, tx.Tenant, sp.user.ID)
			return err
		})
		return out
	}
	strong := f.login(sp, sp.user, 2)
	if f.ok(sp, strong, "POST", "/api/v1/me/tokens", key); len(left()) != 3 {
		t.Fatal(left())
	}
	got := make(chan answer, 3)
	f.in(sp, func(tx *db.Tx) error {
		if err := session.EndUser(f.ctx, tx, sp.user.ID, "test", uuid.Nil); err != nil {
			return err
		}
		go func() { got <- f.call(sp, strong, "POST", "/api/v1/me/tokens", key) }()
		go func() { got <- f.call(sp, strong, "PUT", "/api/v1/me/email", m{"email": "thief@other.test"}) }()
		go func() { got <- f.call(sp, strong, "POST", "/api/v1/me/delegations", share) }()
		testkit.Waiting(f.T, f.OAuth.DB, 3)
		return nil
	})
	for range 3 {
		if a := <-got; a.status != 401 {
			t.Error(a.status, a.raw)
		}
	}
	if l := left(); !slices.Equal(l, []string{kept}) {
		t.Error("what somebody was given in person stays, nothing else:", l, kept)
	}
	// The same if the account is not ended, but deleted.
	f.assign(sp, sp.user, "admin", sp.tenant())
	admin := f.login(sp, sp.user, 2)
	f.in(sp, func(tx *db.Tx) error {
		if err := f.OAuth.Authn.Dir.DeleteUser(authz.AsSystem(f.ctx), tx, sp.user.ID); err != nil {
			return err
		}
		go func() { got <- f.call(sp, admin, "POST", "/api/v1/users", m{"username": "friend"}) }()
		testkit.Waiting(f.T, f.OAuth.DB, 1)
		return nil
	})
	if a := <-got; a.status != 401 {
		t.Error("somebody who is deleted leaves an account behind:", a.status, a.raw)
	}
}

// Many changes at once with one API token wait for each other and for nothing else: one that waits for the tenant holds
// nothing that the one before it still needs.
func TestOneTokenManyChanges(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	key := "auth Bearer " + f.ok(sp, sp.ownerSID, "POST", "/api/v1/me/tokens", m{"name": "x", "scopes": []string{"admin"}, "days": 1}).str("token")
	got := make(chan answer, 1)
	f.in(sp, func(tx *db.Tx) error {
		if err := tx.BumpRevision(f.ctx); err != nil {
			return err
		}
		go func() { got <- f.call(sp, key, "POST", "/api/v1/users", m{"username": "u"}) }()
		testkit.Waiting(f.T, f.OAuth.DB, 1)
		_, err := tx.Exec(f.ctx, `SELECT 1 FROM api_tokens WHERE tenant_id = $1 FOR SHARE NOWAIT`, tx.Tenant)
		return err
	})
	if a := <-got; a.status != 201 {
		t.Error(a.status, a.raw)
	}
	if a := f.ok(sp, sp.ownerSID, "GET", "/api/v1/me/tokens", nil); !strings.Contains(a.raw, "last_used_at") {
		t.Error("nobody sees that the token is used:", a.raw)
	}
}

// The account page leads back only to an application of this tenant, and tells nothing else about it.
func TestHomeOfClient(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	id := f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications/docs/clients", m{"client_name": "Docs web", "client_uri": "https://docs.test/", "redirect_uris": []string{"https://docs.test/back"}, "scopes": []string{"openid"}}).str("client_id")
	if a := f.ok(sp, sp.userSID, "GET", "/api/v1/me/clients/"+id, nil); a.str("client_uri") != "https://docs.test/" || a.str("name") != "Docs web" || len(a.body) != 2 {
		t.Error(a.raw)
	}
	f.no(&f.other, f.other.userSID, "GET", "/api/v1/me/clients/"+id, nil, 404, "")
	f.no(sp, sp.userSID, "GET", "/api/v1/me/clients/nothing", nil, 404, "")
}

// An application says which programs it takes that nobody registered. What it can give them has limits,
// and administrators see and stop them like any other client.
func TestPublishedClientsAPI(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	for name, p := range map[string]m{
		"nothing": {}, "no scopes": {"hosts": []string{"a.test"}}, "an address": {"hosts": []string{"https://a.test"}, "scopes": []string{"x"}}, "a star inside": {"hosts": []string{"a.*.test"}, "scopes": []string{"x"}},
		"administration": {"hosts": []string{"a.test"}, "scopes": []string{"admin"}}, "decisions": {"hosts": []string{"a.test"}, "scopes": []string{"authz.check"}}, "own pages": {"hosts": []string{"a.test"}, "scopes": []string{"login"}}} {
		if a := f.call(sp, sp.ownerSID, "PATCH", "/api/v1/applications/docs", m{"settings": m{"published_clients": p}}); a.status != 400 {
			t.Error(name, a.status, a.raw)
		}
	}
	f.ok(sp, sp.ownerSID, "PATCH", "/api/v1/applications/docs", m{"settings": m{"published_clients": m{"hosts": []string{"a.test", "*.b.test"}, "scopes": []string{"tools.use"}}}})
	const id = "https://a.test/client.json"
	f.in(sp, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `INSERT INTO clients (tenant_id, id, app_id, settings) SELECT $1, $2, id, '{"client_name":"Helper","token_endpoint_auth_method":"none","grant_types":["authorization_code"],"scopes":[],"redirect_uris":["https://a.test/cb"],"document_until":"2026-01-01T00:00:00Z"}' FROM applications WHERE tenant_id = $1 AND slug = 'docs'`, tx.Tenant, id)
		return err
	})
	path := "/api/v1/applications/docs/clients/" + url.PathEscape(id)
	if a := f.ok(sp, sp.ownerSID, "GET", path, nil); a.str("client_id") != id {
		t.Error(a.raw)
	}
	f.no(sp, sp.ownerSID, "PATCH", path, m{"settings": m{"trusted": true}}, 400, "")
	if a := f.ok(sp, sp.ownerSID, "PATCH", path, m{"enabled": false}); a.body["enabled"] != false {
		t.Error(a.raw)
	}
	f.ok(sp, sp.ownerSID, "DELETE", path, nil)
	f.ok(sp, sp.ownerSID, "PATCH", "/api/v1/applications/docs", m{"settings": m{"published_clients": nil}})
	if a := f.ok(sp, sp.ownerSID, "GET", "/api/v1/applications/docs", nil); strings.Contains(a.raw, "published_clients") {
		t.Error(a.raw)
	}
}

// Attributes reach a client's tokens only if whoever arranges it may see people.
func TestClaimsNeedARight(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	c := f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications/docs/clients", m{"client_name": "Web", "redirect_uris": []string{"https://a.test/cb"}})
	f.ok(sp, sp.ownerSID, "PUT", "/api/v1/roles/keeper", m{"permissions": []string{"application:read", "application:clients.write"}})
	who := f.person(sp, "kim")
	f.assign(sp, who, "keeper", authz.Ref{Type: "tenant", ID: sp.site.Tenant.ID.String()})
	sid := f.login(sp, who, 2)
	path := "/api/v1/applications/docs/clients/" + c.str("client_id")
	f.ok(sp, sid, "PATCH", path, m{"settings": m{"client_name": "Website"}})
	f.no(sp, sid, "PATCH", path, m{"settings": m{"claims": m{"pay": "salary"}}}, 403, "")
	f.ok(sp, sp.ownerSID, "PATCH", path, m{"settings": m{"claims": m{"pay": "salary"}}})
	f.ok(sp, sid, "PATCH", path, m{"settings": m{"client_name": "Web"}})
}

// An application asks for the approval of an operation, for the person who is there, and learns what became of it.
func TestApplicationAsksForApproval(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	const docs = "/api/v1/applications/docs"
	f.ok(sp, o, "PATCH", docs, m{"audience": "https://docs.test"})
	n := f.ok(sp, o, "POST", docs+"/versions", m{"note": "", "model": json.RawMessage(model), "policies": `@id("two") @obligation("require_approval 1") permit (principal, action == Action::"read", resource is document);`}).body["version"].(float64)
	f.ok(sp, o, "POST", fmt.Sprintf("%s/versions/%v/submit", docs, n), nil)
	f.ok(sp, o, "POST", fmt.Sprintf("%s/versions/%v/activate", docs, n), nil)
	svc := f.service(sp, "docs", "authz.check")
	token := func(audience string) (tok string) {
		f.in(sp, func(tx *db.Tx) (err error) {
			now := time.Now().Unix()
			tok, err = f.OAuth.Keys.Sign(f.ctx, tx, "ES256", "at+jwt", oauth.Claims{Issuer: sp.site.Issuer(), Subject: sp.user.ID.String(), Audience: audience, Client: uuid.NewString(), Issued: now, Expires: now + 60, ID: uuid.NewString()})
			return err
		})
		return tok
	}
	res := m{"type": "docs.document", "id": "1"}
	may := func() bool {
		about := q(sp.user.ID.String(), "read", "docs.document", "1")
		return f.ok(sp, svc, "POST", "/api/v1/check", m{"requests": []any{about}}).body["decisions"].([]any)[0].(m)["allowed"].(bool)
	}
	if may() {
		t.Fatal("allowed without an approval")
	}
	body := m{"token": token("https://docs.test"), "action": "read", "resource": res, "reason": "the auditor asks"}
	with := func(k string, v any) m { c := maps.Clone(body); c[k] = v; return c }
	f.no(sp, svc, "POST", docs+"/requests", with("token", ""), 400, "invalid")
	f.no(sp, svc, "POST", docs+"/requests", with("token", token("https://other.test")), 400, "invalid_subject_token")
	f.no(sp, svc, "POST", docs+"/requests", with("resource", m{"type": "other.document", "id": "1"}), 400, "invalid")
	f.no(sp, svc, "POST", docs+"/requests", with("resource", sp.tenant()), 400, "invalid")
	r := f.ok(sp, svc, "POST", docs+"/requests", body)
	at := docs + "/requests/" + r.str("id")
	if s := f.ok(sp, svc, "GET", at, nil).str("state"); s != "pending" || may() {
		t.Error(s)
	}
	f.no(sp, svc, "POST", "/api/v1/requests/"+r.str("id")+"/decide", m{"approve": true}, 403, "")
	f.ok(sp, o, "POST", "/api/v1/requests/"+r.str("id")+"/decide", m{"approve": true})
	if s := f.ok(sp, svc, "GET", at, nil).str("state"); s != "approved" || !may() {
		t.Error(s)
	}
	// An approval is used once, also when several ask at the same moment.
	does := m{"token": body["token"], "action": "read", "resource": m{"type": "docs.document", "id": "1", "attributes": m{"class": "x"}}}
	for name, x := range map[string]m{"another action": {"action": "write"}, "another object": {"resource": m{"type": "docs.document", "id": "2"}}, "another person": {"token": "", "principal": uuid.NewString()}} {
		b := maps.Clone(does)
		maps.Copy(b, x)
		if r := f.call(sp, svc, "POST", at+"/use", b); r.status != 409 {
			t.Errorf("an approval is used up for %s: %d", name, r.status)
		}
	}
	codes := make(chan int)
	for range 5 {
		go func() { codes <- f.call(sp, svc, "POST", at+"/use", does).status }()
	}
	got := map[int]int{}
	for range 5 {
		got[<-codes]++
	}
	if got[204] != 1 || got[409] != 4 || may() {
		t.Error("used", got)
	}
	// Requests that are not for an operation of the application are nobody's business there.
	f.ok(sp, o, "PUT", "/api/v1/roles/handy", m{"description": "", "permissions": []string{"tenant:audit.read"}, "includes": []string{}, "settings": m{"requestable": true, "max_minutes": 30, "approvals": 1}})
	other := f.ok(sp, f.login(sp, f.person(sp, "nora"), 2), "POST", "/api/v1/me/requests", m{"kind": "role", "role": "handy", "object": sp.tenant(), "reason": "the audit"})
	f.no(sp, svc, "GET", docs+"/requests/"+other.str("id"), nil, 404, "not_found")
	f.no(sp, svc, "POST", docs+"/requests/"+other.str("id")+"/use", does, 404, "not_found")
}

// The guide for approvals, done as it says: docs/authorization/policies.md.
func TestGuideForApprovals(t *testing.T) {
	raw, err := os.ReadFile("../../docs/authorization/policies.md")
	if err != nil {
		t.Fatal(err)
	}
	_, guide, _ := strings.Cut(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n## Approvals\n")
	block := func(kind string) string {
		_, s, _ := strings.Cut(guide, "```"+kind+"\n")
		s, _, _ = strings.Cut(s, "```")
		return s
	}
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	const bank = "/api/v1/applications/bank"
	f.ok(sp, o, "POST", "/api/v1/applications", m{"slug": "bank", "name": "Bank", "audience": "https://bank.test"})
	n := f.ok(sp, o, "POST", bank+"/versions", m{"model": json.RawMessage(`{"types": {"team": {"relations": {"head": {"subjects": ["user"]}}, "actions": {"see": ["head"]}}, ` + block("json") + `}}`),
		"policies": block("cedar") + `@id("large") forbid (principal, action == Action::"sign", resource is payment) when { resource.amount.greaterThan(decimal("1000.0")) };`}).body["version"].(float64)
	f.ok(sp, o, "POST", fmt.Sprintf("%s/versions/%v/submit", bank, n), nil)
	f.ok(sp, o, "POST", fmt.Sprintf("%s/versions/%v/activate", bank, n), nil)
	clara, hana, hugo := f.person(sp, "clara"), f.person(sp, "hana"), f.person(sp, "hugo")
	tuple := func(typ, id, rel, subject string, who any) m {
		return m{"object": m{"type": "bank." + typ, "id": id}, "relation": rel, "subject": m{"type": subject, "id": who}}
	}
	f.ok(sp, o, "POST", bank+"/relations", m{"add": []m{tuple("team", "a", "head", "user", hana.ID), tuple("team", "a", "head", "user", hugo.ID),
		tuple("payment", "1", "clerk", "user", clara.ID), tuple("payment", "1", "parent", "bank.team", "a")}})
	svc := f.service(sp, "bank", "authz.check")
	about := func(amount string) m {
		return m{"principal": clara.ID, "action": "release", "resource": m{"type": "bank.payment", "id": "1", "attributes": m{"amount": amount}}}
	}
	may := func(amount string) string {
		d := f.ok(sp, svc, "POST", "/api/v1/check", m{"requests": []any{about(amount)}}).body["decisions"].([]any)[0].(m)
		return fmt.Sprint(d["allowed"], " ", d["reason"])
	}
	if s := may("500.00"); s != "false approval_required" {
		t.Fatal(s)
	}
	token := ""
	f.in(sp, func(tx *db.Tx) (err error) {
		now := time.Now().Unix()
		token, err = f.OAuth.Keys.Sign(f.ctx, tx, "ES256", "at+jwt", oauth.Claims{Issuer: sp.site.Issuer(), Subject: clara.ID.String(), Audience: "https://bank.test", Client: uuid.NewString(), Issued: now, Expires: now + 60, ID: uuid.NewString()})
		return err
	})
	ask := func(amount string) string {
		return f.ok(sp, svc, "POST", bank+"/requests", m{"token": token, "action": "release", "resource": m{"type": "bank.payment", "id": "1"}, "details": m{"attributes": m{"amount": amount}}, "reason": "rent for May", "minutes": 60}).str("id")
	}
	id := ask("500.00")
	for _, head := range []directory.User{hana, hugo} {
		if s := may("500.00"); s != "false approval_required" {
			t.Error(s)
		}
		f.ok(sp, f.login(sp, head, 2), "POST", "/api/v1/requests/"+id+"/decide", m{"approve": true})
	}
	if a, b := may("500.00"), may("50000.00"); !strings.HasPrefix(a, "true") || b != "false approval_required" {
		t.Error(a, b)
	}
	f.no(sp, svc, "POST", bank+"/requests/"+id+"/use", about("50000.00"), 409, "")
	f.ok(sp, svc, "POST", bank+"/requests/"+id+"/use", about("500.00"))
	if s := may("500.00"); s != "false approval_required" {
		t.Error(s)
	}
	f.no(sp, f.login(sp, hana, 2), "POST", "/api/v1/requests/"+ask("5000.00")+"/decide", m{"approve": true}, 403, "")
}

// A database that goes away while a token is looked at does not make it an invalid one, which its holder would throw away.
func TestABrokenDatabaseRefusesNoToken(t *testing.T) {
	f := setup(t)
	svc := f.service(&f.acme, "docs", "authz.check")
	ask := m{"requests": []any{q(f.acme.user.ID.String(), "read", "docs.document", "1")}}
	var a answer
	testkit.Cut(t, f.OAuth.DB, func() error {
		if a = f.call(&f.acme, svc, "POST", "/api/v1/check", ask); a.status != 200 {
			return fmt.Errorf("%s", a.raw)
		}
		return nil
	}, func(n int, _ error) {
		if a.status != 200 && a.status != 503 {
			t.Errorf("cut before query %d: %d %s", n, a.status, a.raw)
		}
	})
}

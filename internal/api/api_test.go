package api

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/google/uuid"
)

// Every endpoint names a permission of the table, or is on this list for a reason.
func TestEveryRouteHasAPermission(t *testing.T) {
	f := setup(t)
	open := []string{"/api/v1/permissions", "/api/v1/names", "/api/v1/requests", "/api/v1/applications"} // these filter what they show
	seen := map[string]bool{}
	for _, rt := range f.Routes() {
		name := rt.Method + " " + rt.Path
		if seen[operationID(&rt)] {
			t.Errorf("%s: the operation ID is used twice", name)
		}
		seen[operationID(&rt)] = true
		if rt.Summary == "" {
			t.Errorf("%s has no summary", name)
		}
		if strings.HasPrefix(rt.Path, "/api/v1/login") { // for applications, not people: the scope is the permission, and an owner gives it
			if rt.Scope != oauth.ScopeLogin {
				t.Errorf("%s does not need the scope", name)
			}
			continue
		}
		if rt.Need == "" && !strings.HasPrefix(rt.Path, "/api/v1/me") && !slices.Contains(open, rt.Path) {
			t.Errorf("%s needs no permission", name)
		}
		for need := range strings.SplitSeq(rt.Need, "|") {
			if typ, act, ok := strings.Cut(need, ":"); ok && authz.Management[typ][act] == "" {
				t.Errorf("%s needs the unknown permission %q", name, need)
			}
		}
		for i := range rt.in.NumField() {
			if n := rt.in.Field(i).Tag.Get("path"); n != "" && !strings.Contains(rt.Path, "{"+n+"}") {
				t.Errorf("%s has no path parameter %s", name, n)
			}
		}
	}
	for _, r := range authz.BuiltinRoles {
		for _, p := range r.Permissions {
			if typ, act, _ := strings.Cut(p, ":"); act != "*" && authz.Management[typ][act] == "" {
				t.Errorf("role %s has the unknown permission %s", r.Name, p)
			}
		}
	}
}

var param = regexp.MustCompile(`\{([a-z]+)\}`)

// fill puts the IDs of a tenant's objects into a path.
func (f *fix) fill(path string, sp *space, ids map[string]string) string {
	return param.ReplaceAllStringFunc(path, func(p string) string {
		if v := ids[p]; v != "" {
			return v
		}
		switch {
		case p == "{user}":
			return sp.user.ID.String()
		case p == "{group}":
			return sp.group.ID.String()
		case p == "{app}":
			return sp.app.ID.String()
		case p == "{n}":
			return "1"
		case p == "{type}":
			return "user"
		case p == "{host}":
			return "id." + sp.site.Tenant.Slug + ".test"
		case p == "{name}", p == "{client}":
			return "cli"
		}
		return uuid.NewString()
	})
}

// The owner of one tenant gets nowhere with the IDs of another tenant's objects (TN-02).
func TestTwoTenants(t *testing.T) {
	f := setup(t)
	a, b := &f.acme, &f.other
	// Objects of tenant b for every kind of ID. Nothing below may read or change them.
	made := map[string]string{}
	made["/webhooks/"] = f.ok(b, b.ownerSID, "POST", "/api/v1/webhooks", m{"url": "http://127.0.0.1:1/x", "events": []string{"*"}, "enabled": true}).str("id")
	made["/deliveries/"] = f.ok(b, b.ownerSID, "POST", "/api/v1/webhooks/"+made["/webhooks/"]+"/test", nil).str("id")
	made["/connections/"] = f.ok(b, b.ownerSID, "POST", "/api/v1/connections", m{"slug": "corp", "kind": "github", "name": "Corp", "settings": m{"client_id": "x"}, "secret": "y", "enabled": true}).str("id")
	made["/sod-rules/"] = f.ok(b, b.ownerSID, "POST", "/api/v1/sod-rules", m{"name": "x", "roles": []string{"auditor", "approver"}, "max_held": 1}).str("id")
	made["/me/tokens/"] = f.ok(b, b.ownerSID, "POST", "/api/v1/me/tokens", m{"name": "x", "scopes": []string{"admin"}, "days": 1}).str("id")
	made["/delegations/"] = f.ok(b, b.ownerSID, "POST", "/api/v1/me/delegations", m{"delegator_id": uuid.Nil, "delegatee_id": b.user.ID, "actions": []string{"read"}, "object_type": "docs.document", "object_id": "1", "redelegate": false, "reason": "", "expires_at": time.Now().Add(time.Hour), "not_before": time.Now(), "id": uuid.Nil, "created_at": time.Now()}).str("id")
	f.ok(b, b.ownerSID, "PUT", "/api/v1/roles/oncall", m{"description": "", "permissions": []string{"group:read"}, "includes": []string{}, "settings": m{"requestable": true, "max_minutes": 60, "approvals": 1}})
	made["/requests/"] = f.ok(b, b.userSID, "POST", "/api/v1/me/requests", m{"kind": "role", "role": "oncall", "object": m{"type": "tenant", "id": b.site.Tenant.ID}, "reason": "on call today"}).str("id")
	f.ok(b, b.ownerSID, "PUT", "/api/v1/groups/"+b.group.ID.String()+"/members/user/"+b.user.ID.String(), m{"relation": "member"})
	made["/reviews/"] = f.ok(b, b.ownerSID, "POST", "/api/v1/reviews", m{"name": "all", "filter": m{}, "due_at": time.Now().Add(time.Hour)}).str("id")
	f.ok(b, b.ownerSID, "POST", "/api/v1/domains", m{"host": "id.other.test"})
	bs := f.ok(b, b.ownerSID, "GET", "/api/v1/me", nil).body["session"].(m)["id"].(string)
	made["/sessions/"], made["/me/sessions/"] = bs, bs
	made["/keys/"] = f.ok(b, b.ownerSID, "GET", "/api/v1/keys", nil).items()[0].(m)["id"].(string)
	made["/tokens/"] = made["/me/tokens/"]
	cl := f.ok(b, b.ownerSID, "POST", "/api/v1/applications/docs/clients", m{"client_name": "Web", "redirect_uris": []string{"https://x.test/cb"}}).str("client_id")
	before := f.state(b)

	tried := 0
	for _, rt := range f.Routes() {
		if !strings.Contains(rt.Path, "{") {
			continue
		}
		ids := map[string]string{"{client}": cl}
		for part, id := range made {
			if strings.Contains(rt.Path, part) {
				ids["{id}"] = id
			}
		}
		path := f.fill(rt.Path, b, ids)
		body := any(nil)
		if hasBody(rt.in) {
			body = f.sample(&rt)
		}
		switch got := f.call(a, a.ownerSID, rt.Method, path, body); {
		case rt.Path == "/api/v1/roles/{name}", // a name of one's own tenant
			strings.HasPrefix(rt.Path, "/api/v1/me/consents/"): // withdrawing nothing
		case rt.Path == "/api/v1/users/{user}/sessions" && rt.Method == "GET", rt.Path == "/api/v1/users/{user}/tokens" && rt.Method == "GET", rt.Path == "/api/v1/users/{user}/delegations":
			if got.status == 200 && len(got.items()) > 0 {
				t.Errorf("%s %s shows another tenant's data: %s", rt.Method, rt.Path, got.raw)
			}
		case got.status != 404 && got.status != 400:
			t.Errorf("%s %s with another tenant's IDs: %d %s", rt.Method, rt.Path, got.status, got.raw)
		case strings.Contains(got.raw, "unknown field"), strings.Contains(got.raw, "JSON body"):
			t.Errorf("%s %s was not really tried: %s", rt.Method, rt.Path, got.raw)
		}
		// Neither does a session of one tenant count in the other.
		if got := f.call(b, a.ownerSID, rt.Method, path, body); got.status != 401 {
			t.Errorf("%s %s accepts another tenant's session: %d", rt.Method, rt.Path, got.status)
		}
		tried++
	}
	if tried < 60 {
		t.Errorf("only %d routes tried", tried)
	}
	if after := f.state(b); after != before {
		t.Errorf("the other tenant changed:\n%s\n%s", before, after)
	}
}

// state is a fingerprint of everything a tenant holds.
func (f *fix) state(sp *space) (s string) {
	f.in(sp, func(tx *db.Tx) error {
		return tx.QueryRow(f.ctx, `SELECT concat_ws(' ', (SELECT revision FROM tenants WHERE id = $1), (SELECT md5(string_agg(t::text, '' ORDER BY id)) FROM users t WHERE tenant_id = $1),
			(SELECT md5(string_agg(t::text, '' ORDER BY id)) FROM clients t WHERE tenant_id = $1), (SELECT md5(string_agg(t::text, '' ORDER BY id)) FROM connections t WHERE tenant_id = $1),
			(SELECT md5(string_agg(t::text, '' ORDER BY id)) FROM webhooks t WHERE tenant_id = $1), (SELECT count(*) FROM sessions WHERE tenant_id = $1 AND revoked_at IS NULL),
			(SELECT count(*) FROM api_tokens WHERE tenant_id = $1 AND revoked_at IS NULL), (SELECT count(*) FROM audit_events WHERE tenant_id = $1), (SELECT count(*) FROM tenant_domains WHERE tenant_id = $1),
			(SELECT md5(string_agg(t::text, '' ORDER BY id)) FROM signing_keys t WHERE tenant_id = $1), (SELECT md5(string_agg(t::text, '' ORDER BY version)) FROM policy_versions t WHERE tenant_id = $1),
			(SELECT md5(string_agg(t::text, '' ORDER BY id)) FROM access_requests t WHERE tenant_id = $1), (SELECT md5(string_agg(t::text, '' ORDER BY n)) FROM review_items t WHERE tenant_id = $1))`, sp.site.Tenant.ID).Scan(&s)
	})
	return s
}

// sample is a body that the route accepts as far as its form goes.
func (f *fix) sample(rt *Route) any {
	switch p := rt.Path; {
	case strings.HasSuffix(p, "/decide"):
		return m{"approve": true}
	case strings.HasSuffix(p, "/review"):
		return m{"comment": "fine"}
	case strings.Contains(p, "/items/"):
		return m{"keep": true}
	case strings.HasSuffix(p, "/secret"):
		return m{"overlap_minutes": 0}
	case strings.HasSuffix(p, "/test"):
		return m{"login": "x"}
	case strings.HasSuffix(p, "/password"):
		return m{"password": "correct horse battery staple"}
	case strings.HasSuffix(p, "/tokens"):
		return m{"name": "x", "scopes": []string{"admin"}, "days": 1}
	case strings.Contains(p, "/members/"):
		return m{"relation": "member"}
	case strings.HasSuffix(p, "/versions"), strings.HasSuffix(p, "/validate"), strings.Contains(p, "/versions/{n}"):
		return m{"model": json.RawMessage(model), "policies": ""}
	case strings.HasSuffix(p, "/clients"), strings.HasSuffix(p, "/register"):
		return m{"client_name": "x", "redirect_uris": []string{"https://x.test/cb"}}
	case strings.Contains(p, "/roles/"):
		return m{"description": "", "permissions": []string{"group:read"}, "includes": []string{}, "settings": m{}}
	case strings.HasSuffix(p, "/deletion"):
		return m{"slug": "other"}
	case strings.HasSuffix(p, "/limits"):
		return m{"users": 1}
	case strings.HasSuffix(p, "/status"):
		return m{"status": "suspended"}
	case strings.Contains(p, "/webhooks/"):
		return m{"url": "http://127.0.0.1:1/y", "events": []string{"*"}, "enabled": false}
	case strings.HasSuffix(p, "/relations"):
		return m{"add": []any{}}
	case strings.HasSuffix(p, "/me/passkeys"):
		return m{"ceremony": "x", "name": "x", "response": m{}}
	}
	return m{"name": "changed"}
}

// Someone without roles, and an auditor, are refused by every endpoint that is not for them.
func TestPermissionsAreEnforced(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	aud := f.person(sp, "audrey")
	f.assign(sp, aud, "auditor", sp.tenant())
	auditor := f.login(sp, aud, 2)
	reads := []string{"POST /api/v1/audit/verify", "POST /api/v1/applications/{app}/validate", "POST /api/v1/tokens/inspect"} // POST only because of their body
	before := f.state(sp)
	for _, rt := range f.Routes() {
		if rt.Need == "" || rt.Need == "body" || strings.HasPrefix(rt.Path, "/api/v1/tenants") {
			continue
		}
		body := any(nil)
		if hasBody(rt.in) {
			body = f.sample(&rt)
		}
		path := f.fill(rt.Path, sp, nil)
		if a := f.call(sp, sp.userSID, rt.Method, path, body); a.status != 403 {
			t.Errorf("anyone may %s %s: %d %s", rt.Method, rt.Path, a.status, a.raw)
		}
		if rt.Method != "GET" && !slices.Contains(reads, rt.Method+" "+rt.Path) {
			if a := f.call(sp, auditor, rt.Method, path, body); a.status != 403 {
				t.Errorf("an auditor may %s %s: %d %s", rt.Method, rt.Path, a.status, a.raw)
			}
		}
		if a := f.call(sp, "", rt.Method, path, body); a.status != 401 {
			t.Errorf("without a session: %s %s: %d", rt.Method, rt.Path, a.status)
		}
	}
	if after := f.state(sp); after != before {
		t.Error("something changed")
	}
}

func TestCallers(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	// A cookie without the header, as another site could cause it, is no session.
	f.no(sp, "", "GET", "/api/v1/me", nil, 401, "invalid_token")
	f.no(sp, "auth Bearer agt_nonsense", "GET", "/api/v1/me", nil, 401, "invalid_token")
	f.no(sp, "auth Bearer nonsense", "GET", "/api/v1/me", nil, 401, "invalid_token")
	f.ok(sp, sp.ownerSID, "GET", "/api/v1/me", nil)

	tok := f.ok(sp, sp.ownerSID, "POST", "/api/v1/me/tokens", m{"name": "ci", "scopes": []string{"authz.check"}, "days": 1})
	bearer := "auth Bearer " + tok.str("token")
	f.no(sp, bearer, "GET", "/api/v1/users", nil, 403, "insufficient_scope")
	f.no(&f.other, bearer, "GET", "/api/v1/me", nil, 401, "")
	full := f.ok(sp, sp.ownerSID, "POST", "/api/v1/me/tokens", m{"name": "ci", "scopes": []string{"admin"}, "days": 1})
	fb := "auth Bearer " + full.str("token")
	f.ok(sp, fb, "GET", "/api/v1/users", nil)
	f.no(sp, fb, "POST", "/api/v1/me/tokens", m{"name": "ci", "scopes": []string{"admin"}, "days": 1}, 403, "browser_only")
	f.no(sp, fb, "PUT", "/api/v1/me/password", m{"password": "correct horse battery staple"}, 403, "browser_only")
	if a := f.ok(sp, sp.ownerSID, "GET", "/api/v1/me/tokens", nil); strings.Contains(a.raw, "agt_") || len(a.items()) != 2 {
		t.Error("token list:", a.raw)
	}
	f.ok(sp, sp.ownerSID, "DELETE", "/api/v1/me/tokens/"+full.str("id"), nil)
	f.no(sp, fb, "GET", "/api/v1/users", nil, 401, "")

	// Administration needs the second factor, unless the tenant decided otherwise.
	weak := f.login(sp, sp.owner, 1)
	if a := f.no(sp, weak, "GET", "/api/v1/users", nil, 403, "step_up_required"); !strings.Contains(a.raw, "require_aal") {
		t.Error("the refusal does not say what to do:", a.raw)
	}
	// Sensitive changes need a recent sign-in.
	f.in(sp, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE sessions SET auth_time = now() - interval '2 hours' WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	f.ok(sp, sp.ownerSID, "GET", "/api/v1/users", nil)
	f.no(sp, sp.ownerSID, "DELETE", "/api/v1/users/"+sp.user.ID.String(), nil, 403, "step_up_required")
	f.no(sp, sp.ownerSID, "PATCH", "/api/v1/users/"+sp.user.ID.String(), m{"email": "thief@acme.test", "email_verified": true}, 403, "step_up_required")
	f.ok(sp, sp.ownerSID, "PATCH", "/api/v1/users/"+sp.user.ID.String(), m{"name": "Ulf"})

	// The API answers other origins, but never lets their pages use the cookie header.
	a := f.call(sp, "", "OPTIONS", "/api/v1/users", nil)
	if a.head.Get("Access-Control-Allow-Origin") != "*" || strings.Contains(strings.ToLower(a.head.Get("Access-Control-Allow-Headers")), "requested") || a.head.Get("Access-Control-Allow-Credentials") != "" {
		t.Error("CORS:", a.head)
	}
}

func TestInputIsStrict(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	for name, c := range map[string][3]any{
		"unknown field":  {"POST", "/api/v1/groups", `{"name":"x","nmae":"y"}`},
		"two values":     {"POST", "/api/v1/groups", `{"name":"x"}{"name":"y"}`},
		"no body":        {"POST", "/api/v1/groups", ``},
		"own id":         {"POST", "/api/v1/users", m{"username": "x", "id": uuid.New()}},
		"own group id":   {"POST", "/api/v1/groups", m{"name": "x", "id": uuid.New()}},
		"unknown query":  {"GET", "/api/v1/users?serach=x", nil},
		"bad query":      {"GET", "/api/v1/users?limit=x", nil},
		"NUL":            {"POST", "/api/v1/groups", `{"name":"a\u0000b"}`},
		"NUL in JSON":    {"POST", "/api/v1/users", `{"username":"nul","attributes":{"a":"\u0000"}}`},
		"NUL in a query": {"GET", "/api/v1/users?search=%00", nil},
		"not UTF-8":      {"GET", "/api/v1/users?search=%ff", nil},
		"patch array":    {"PATCH", "/api/v1/tenant", `[]`},
		"patch unknown":  {"PATCH", "/api/v1/tenant", `{"setings":{}}`},
		"patch type":     {"PATCH", "/api/v1/tenant", `{"name":5}`},
		"audience of us": {"POST", "/api/v1/applications", m{"slug": "x", "name": "x", "audience": sp.site.Base + "/api"}},
	} {
		if a := f.call(sp, o, c[0].(string), c[1].(string), c[2]); a.status != 400 || a.str("code") != "invalid" {
			t.Errorf("%s: %d %s", name, a.status, a.raw)
		}
	}
	f.no(sp, o, "GET", "/api/v1/users/not-an-id", nil, 404, "not_found")
	f.no(sp, o, "GET", "/api/v1/nothing", nil, 404, "not_found")
	if a := f.call(sp, o, "POST", "/api/v1/groups", `{"name":"`+strings.Repeat("x", 5<<20)+`"}`); a.status != 413 {
		t.Error("large body:", a.status)
	}

	// Merge patch: absent stays, null removes, whole numbers stay exact.
	id := f.ok(sp, o, "POST", "/api/v1/users", m{"username": "max", "email": "max@acme.test", "email_verified": true, "attributes": json.RawMessage(`{"n":9007199254740993,"a":1,"team":{"x":1,"y":2}}`)}).str("id")
	a := f.ok(sp, o, "PATCH", "/api/v1/users/"+id, `{"attributes":{"a":null,"team":{"x":3}},"name":"Max"}`)
	if !strings.Contains(a.raw, "9007199254740993") || strings.Contains(a.raw, `"a":`) || !strings.Contains(a.raw, `"y":2`) || a.str("name") != "Max" || a.str("username") != "max" || a.body["email_verified"] != true {
		t.Error("merge:", a.raw)
	}
	if a.head.Get("X-Authz-Revision") == "" {
		t.Error("a change does not return its revision")
	}
	if a = f.ok(sp, o, "PATCH", "/api/v1/users/"+id, m{"email": "new@acme.test"}); a.body["email_verified"] != false {
		t.Error("a new address counts as confirmed:", a.raw)
	}
	// Other capitals mean the same field, as everywhere, but in a map they are another name.
	if a = f.ok(sp, o, "PATCH", "/api/v1/users/"+id, m{"Status": "suspended", "Attributes": m{"Team": 1}}); a.str("status") != "suspended" || !strings.Contains(a.raw, `"Team":1`) || !strings.Contains(a.raw, `"team":{`) {
		t.Error("a field in capitals changed nothing:", a.raw)
	}
	f.no(sp, o, "PATCH", "/api/v1/users/"+id, `{"status":"active","STATUS":"suspended"}`, 400, "invalid")
	if a = f.ok(sp, o, "PATCH", "/api/v1/tenant", `{"Settings":{"Branding":{"SUPPORT":"help@acme.test"}}}`); !strings.Contains(a.raw, `"support":"help@acme.test"`) {
		t.Error(a.raw)
	}
}

// The description and the program cannot differ, because one table makes both; the stored copy
// makes a change to the public interface visible in review.
func TestOpenAPIDocument(t *testing.T) {
	f := setup(t)
	a := f.ok(&f.acme, "", "GET", "/api/v1/openapi.json", nil)
	var pretty []byte
	var v any
	json.Unmarshal([]byte(a.raw), &v)
	pretty, _ = json.MarshalIndent(v, "", " ")
	const file = "../../docs/openapi.json"
	if os.Getenv("UPDATE_GOLDEN") != "" {
		os.WriteFile(file, append(pretty, '\n'), 0o644)
	}
	old, _ := os.ReadFile(file)
	if strings.TrimSpace(strings.ReplaceAll(string(old), "\r\n", "\n")) != string(pretty) {
		t.Error("docs/openapi.json is out of date; run the test with UPDATE_GOLDEN=1 and review the difference")
	}
	// Every reference has a target.
	for _, ref := range regexp.MustCompile(`#/components/schemas/([A-Za-z0-9_]+)`).FindAllStringSubmatch(string(pretty), -1) {
		if a.body["components"].(m)["schemas"].(m)[ref[1]] == nil {
			t.Error("no schema", ref[1])
		}
	}
	if s := a.body["components"].(m)["schemas"].(m)["Problem"].(m)["properties"].(m); s["code"] == nil || s["status"] == nil {
		t.Error("errors are described by the schema of something else:", s)
	}
}

func TestOwnAccount(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	me := func(method, path string, body any) answer {
		t.Helper()
		return f.ok(sp, sp.userSID, method, "/api/v1/me"+path, body)
	}
	me("PUT", "/password", m{"password": "correct horse battery staple"})
	f.no(sp, sp.userSID, "PUT", "/api/v1/me/password", m{"password": "short"}, 400, "invalid")
	if a := me("GET", "", nil); a.body["factors"].(m)["password"] != true || a.body["user"].(m)["username"] != "ulf" {
		t.Error(a.raw)
	}
	second := f.login(sp, sp.user, 1)
	me("PUT", "/password", m{"password": "another horse battery staple"})
	f.no(sp, second, "GET", "/api/v1/me", nil, 401, "") // a new password ends the other sessions
	// With a second factor on the account, a session without it cannot change how one signs in (AN-07).
	key := me("POST", "/totp", nil)
	if key.str("key") == "" {
		t.Fatal(key.raw)
	}
	f.no(sp, sp.userSID, "POST", "/api/v1/me/totp/confirm", m{"name": "phone", "code": "000000"}, 400, "")
	f.in(sp, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE totps SET confirmed_at = now() WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	f.no(sp, sp.userSID, "PUT", "/api/v1/me/password", m{"password": "third horse battery staple"}, 403, "step_up_required")
	f.no(sp, sp.userSID, "POST", "/api/v1/me/recovery-codes", nil, 403, "step_up_required")
	f.no(sp, sp.userSID, "PUT", "/api/v1/me/email", m{"email": "evil@acme.test"}, 403, "step_up_required")
	strong := f.login(sp, sp.user, 2)
	if a := f.ok(sp, strong, "POST", "/api/v1/me/recovery-codes", nil); len(a.body["recovery_codes"].([]any)) != 10 {
		t.Error(a.raw)
	}
	if a := f.ok(sp, strong, "PUT", "/api/v1/me/email", m{"email": "ulf2@acme.test"}); a.str("pending_email") != "ulf2@acme.test" || a.str("email") != "ulf@acme.test" || f.ok(sp, strong, "GET", "/api/v1/me", nil).str("pending_email") != "ulf2@acme.test" {
		t.Error(a.raw)
	}
	f.no(sp, strong, "PATCH", "/api/v1/me", m{"name": "x", "status": "active"}, 400, "invalid") // only the name
	// Passkey ceremonies belong to one person and work once.
	opt := f.ok(sp, strong, "POST", "/api/v1/me/passkeys/options", nil)
	f.no(sp, sp.ownerSID, "POST", "/api/v1/me/passkeys", m{"ceremony": opt.str("ceremony"), "name": "x", "response": m{}}, 400, "invalid")
	if a := f.ok(sp, strong, "GET", "/api/v1/me/activity", nil); !strings.Contains(a.raw, "credential.password_set") || !strings.Contains(a.raw, "A password was set") {
		t.Error(a.raw)
	}
	// Whatever is a new way in is told to the person, who may not be the one who did it.
	f.ok(sp, strong, "POST", "/api/v1/me/tokens", m{"name": "backup job", "scopes": []string{"authz.check"}, "days": 3})
	if got := f.lastMail(sp); got.To != "ulf@acme.test" || !strings.Contains(got.Body, "The API token “backup job” was made for your account.") {
		t.Error(got)
	}
	f.ok(sp, sp.ownerSID, "PATCH", "/api/v1/users/"+sp.user.ID.String(), m{"phone": "+4930123456", "phone_verified": true})
	if got := f.lastMail(sp); got.To != "ulf@acme.test" || !strings.Contains(got.Body, "The phone number of your account was changed to +4930123456.") {
		t.Error(got)
	}
	f.ok(sp, sp.ownerSID, "PATCH", "/api/v1/users/"+sp.user.ID.String(), m{"email": "new@acme.test", "email_verified": true})
	if got := f.lastMail(sp); got.To != "ulf@acme.test" || !strings.Contains(got.Body, "was changed to new@acme.test.") {
		t.Error("the old address does not hear of it:", got)
	}
	f.ok(sp, sp.ownerSID, "PATCH", "/api/v1/users/"+sp.user.ID.String(), m{"email": "thief@acme.test", "email_verified": true, "phone": "+4930999999", "phone_verified": true})
	if got := f.lastMails(sp); len(got) != 2 || got[0].To != "new@acme.test" || got[1].To != "new@acme.test" || !strings.Contains(got[0].Body+got[1].Body, "+4930999999") {
		t.Error("both at once: the old address does not hear of the phone number:", got)
	}
	// The providers one can link: names, never the settings.
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/connections", m{"slug": "corp", "kind": "github", "name": "Corp", "settings": m{"client_id": "cid"}, "secret": "y", "enabled": true})
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/connections", m{"slug": "off", "kind": "github", "name": "Off", "settings": m{"client_id": "cid"}, "secret": "y"})
	if a := f.ok(sp, strong, "GET", "/api/v1/me/connections", nil); len(a.items()) != 1 || !strings.Contains(a.raw, "Corp") || strings.Contains(a.raw, "cid") {
		t.Error(a.raw)
	}
	// Ending all other sessions keeps this one.
	f.ok(sp, strong, "DELETE", "/api/v1/me/sessions", nil)
	f.no(sp, sp.userSID, "GET", "/api/v1/me", nil, 401, "")
	f.ok(sp, strong, "GET", "/api/v1/me", nil)
	var list []session.Session
	f.in(sp, func(tx *db.Tx) (err error) { list, err = session.List(f.ctx, tx, sp.owner.ID); return err })
	f.no(sp, strong, "DELETE", "/api/v1/me/sessions/"+list[0].ID.String(), nil, 404, "") // somebody else's
	// One that they do not know goes with what an application got in it for when nobody is there.
	var unknown session.Session
	f.in(sp, func(tx *db.Tx) (err error) {
		if unknown, _, err = session.Create(f.ctx, tx, session.New{UserID: sp.user.ID, AMR: []string{"pwd"}, AAL: 1, Idle: time.Hour, Max: time.Hour}); err != nil {
			return err
		}
		if _, err = tx.Exec(f.ctx, `INSERT INTO clients (tenant_id, id, app_id, settings) SELECT $1, 'reader', id, '{}' FROM applications WHERE tenant_id = $1 LIMIT 1`, tx.Tenant); err != nil {
			return err
		}
		_, err = tx.Exec(f.ctx, `INSERT INTO grants (tenant_id, client_id, user_id, session_id, scopes, offline, auth_time, aal, amr, expires_at) VALUES ($1, 'reader', $2, $3, '{}', true, now(), 1, '{}', now() + interval '1 day')`, tx.Tenant, sp.user.ID, unknown.ID)
		return err
	})
	f.ok(sp, strong, "DELETE", "/api/v1/me/sessions/"+unknown.ID.String(), nil)
	f.in(sp, func(tx *db.Tx) error {
		left, err := db.Column[string](f.ctx, tx, `SELECT client_id FROM grants WHERE tenant_id = $1 AND session_id = $2 AND revoked_at IS NULL`, tx.Tenant, unknown.ID)
		if len(left) > 0 {
			t.Error("offline access outlives the session that was thrown out")
		}
		return err
	})
}

// People get everything about themselves and can leave, where their organization allows it.
func TestLeaving(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	strong := f.login(sp, sp.user, 2)
	if a := f.ok(sp, strong, "GET", "/api/v1/me/export", nil); !strings.Contains(a.raw, `"username": "ulf"`) || strings.Contains(a.raw, sp.owner.ID.String()) {
		t.Error(a.raw)
	}
	// Where an administrator was when they changed something is not theirs.
	f.ok(sp, sp.ownerSID, "PATCH", "/api/v1/users/"+sp.user.ID.String(), m{"name": "Ulf B"})
	var mine struct {
		Activity []struct {
			Type    string
			Details m
		}
	}
	json.Unmarshal([]byte(f.ok(sp, strong, "GET", "/api/v1/me/export", nil).raw), &mine)
	if len(mine.Activity) == 0 || mine.Activity[0].Type != "user.updated" || mine.Activity[0].Details == nil || mine.Activity[0].Details["ip"] != nil || mine.Activity[0].Details["user_agent"] != nil {
		t.Errorf("%+v", mine.Activity)
	}
	for _, name := range []string{"", "ACME, unlock at https://evil.test/", "see WWW.evil.test", strings.Repeat("x", 101), "a\nb"} {
		f.no(sp, sp.ownerSID, "PATCH", "/api/v1/tenant", m{"name": name, "settings": m{}}, 400, "")
	}
	f.no(sp, strong, "DELETE", "/api/v1/me", nil, 403, "not_allowed")
	f.ok(sp, sp.ownerSID, "PATCH", "/api/v1/tenant", m{"settings": m{"lifecycle": m{"self_delete": true}}})
	sp.site.Tenant.Settings.Lifecycle.SelfDelete = true // the server reads it anew for each request
	if a := f.ok(sp, strong, "GET", "/api/v1/me", nil); a.body["self_delete"] != true {
		t.Error(a.raw)
	}
	f.no(sp, sp.ownerSID, "DELETE", "/api/v1/me", nil, 409, "last_owner")
	f.in(sp, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE users SET managed_by = 'scim' WHERE tenant_id = $1 AND id = $2`, tx.Tenant, sp.user.ID)
		return err
	})
	f.no(sp, strong, "DELETE", "/api/v1/me", nil, 403, "not_allowed")
	f.in(sp, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE users SET managed_by = '' WHERE tenant_id = $1 AND id = $2`, tx.Tenant, sp.user.ID)
		return err
	})
	f.ok(sp, strong, "DELETE", "/api/v1/me", nil)
	f.no(sp, strong, "GET", "/api/v1/me", nil, 401, "")
	f.no(sp, sp.ownerSID, "GET", "/api/v1/users/"+sp.user.ID.String(), nil, 404, "")
}

// An end in a user's record is set and taken away like any other field, by those who may suspend them.
func TestAccountEndByAPI(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	path := "/api/v1/users/" + sp.user.ID.String()
	if a := f.ok(sp, sp.ownerSID, "PATCH", path, m{"valid_until": "2099-01-01T00:00:00Z"}); !strings.Contains(a.str("valid_until"), "99-01-01T") || a.body["status"] != "active" {
		t.Error(a.raw)
	}
	if a := f.ok(sp, sp.ownerSID, "PATCH", path, m{"valid_until": nil}); a.body["valid_until"] != nil {
		t.Error(a.raw)
	}
	f.no(sp, sp.ownerSID, "PATCH", "/api/v1/users/"+sp.owner.ID.String(), m{"valid_until": "2099-01-01T00:00:00Z"}, 409, "last_owner")
	if a := f.ok(sp, sp.ownerSID, "PATCH", path, m{"valid_until": "2001-01-01T00:00:00Z"}); a.body["status"] != "suspended" {
		t.Error(a.raw)
	}
	f.no(sp, sp.userSID, "GET", "/api/v1/me", nil, 401, "")
	f.no(sp, sp.ownerSID, "PATCH", path, m{"status": "active"}, 400, "invalid")
	f.no(sp, sp.ownerSID, "POST", "/api/v1/users", m{"username": "late", "valid_until": "2001-01-01T00:00:00Z"}, 400, "invalid")
}

package oauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
)

// somebody is a host on the web that publishes descriptions of clients.
type somebody struct {
	*httptest.Server
	doc    map[string]any
	status int
	head   map[string]string
	asked  atomic.Int64
}

func publisher(t *testing.T) *somebody {
	p := &somebody{status: 200, head: map[string]string{"Content-Type": "application/json"}}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.asked.Add(1)
		for k, v := range p.head {
			w.Header().Set(k, v)
		}
		w.WriteHeader(p.status)
		json.NewEncoder(w).Encode(p.doc)
	}))
	t.Cleanup(p.Close)
	p.doc = map[string]any{"client_id": p.id(), "client_name": "Helper", "redirect_uris": []string{"http://localhost/cb", "http://127.0.0.1/cb"}, "grant_types": []string{"authorization_code", "refresh_token"}, "token_endpoint_auth_method": "none"}
	return p
}

func (p *somebody) id() string { return p.URL + "/client.json" }

// open lets published clients of hosts use the shop.
func (f *fix) open(app authz.App, hosts []string, scopes ...string) authz.App {
	f.Helper()
	app.Settings.Published = nil
	if hosts != nil {
		app.Settings.Published = &authz.PublishedClients{Hosts: hosts, Scopes: scopes}
	}
	f.do(func(tx *db.Tx) (err error) { app, err = authz.SaveApp(f.ctx, tx, app); return err })
	return app
}

// again forgets when a document was read, and that it was read just now.
func (f *fix) again(id string) {
	f.attempts.at = nil
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE clients SET settings = settings - 'document_until' WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id)
		return err
	})
}

const anyPort = "http://localhost:49152/cb"

func (f *fix) stranger(id string, kv ...string) reply {
	return f.authorize(Client{ID: id, Settings: Settings{RedirectURIs: []string{anyPort}}}, append([]string{"resource", "https://shop.test", "scope", "openid tools.use"}, kv...)...)
}

// agree says yes on the consent page and returns the code.
func (f *fix) agree(r reply) string {
	f.Helper()
	parts := strings.Fields(r.Body.String())
	if len(parts) < 2 || parts[0] != "CONSENT" {
		f.Fatalf("no consent page: %d %s %v", r.Code, r.Body, r.Q)
	}
	q := httptest.NewRequest("POST", f.site.Base+"/oauth/authorize", strings.NewReader(vals("rid", parts[1], "user", f.user.ID.String(), "answer", "allow").Encode()))
	q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	q.Header.Set("X-Own", "1")
	q.AddCookie(&http.Cookie{Name: "sid", Value: f.cookie})
	return f.send(q).Q.Get("code")
}

// A program that nobody registered signs somebody in, for the application that lets it, and no other.
func TestPublishedClient(t *testing.T) {
	f, p := setup(t), publisher(t)
	discovery := func() any {
		r := httptest.NewRequest("GET", f.site.Base+"/.well-known/openid-configuration", nil)
		return f.send(r).J["client_id_metadata_document_supported"]
	}
	if r := f.stranger(p.id()); r.Code != 401 || !strings.Contains(r.Body.String(), "not known") || p.asked.Load() != 0 || discovery() != false {
		t.Fatal("closed by default", r.Code, r.Body, p.asked.Load())
	}
	f.app = f.open(f.app, []string{"127.0.0.1"}, "openid", "tools.use", "offline_access")
	var other authz.App
	f.do(func(tx *db.Tx) (err error) {
		other, err = authz.SaveApp(f.ctx, tx, authz.App{Slug: "stock", Name: "Stock", Audience: "https://stock.test"})
		return err
	})
	if discovery() != true {
		t.Error("not announced")
	}
	r := f.stranger(p.id())
	if !strings.HasPrefix(r.Body.String(), "CONSENT") || !strings.HasSuffix(strings.TrimSpace(r.Body.String()), "openid,tools.use Shop") {
		t.Fatal(r.Code, r.Body, r.Q)
	}
	// Its home page may be shown, but Wardreeve leads nobody there by itself, such as after a new password.
	f.do(func(tx *db.Tx) error {
		if _, err := tx.Exec(f.ctx, `UPDATE clients SET settings = settings || '{"client_uri": "https://assistant.example/"}' WHERE id = $1`, p.id()); err != nil {
			return err
		}
		to, err := authn.Home(f.ctx, tx, p.id())
		if to != "" {
			t.Error("people are sent to", to)
		}
		return err
	})
	redeem := func(code string, kv ...string) reply {
		return f.post("/oauth/token", vals(append([]string{"client_id", p.id(), "grant_type", grantCode, "code", code, "redirect_uri", anyPort, "code_verifier", verifier}, kv...)...))
	}
	tok := redeem(f.agree(r), "resource", "https://shop.test")
	tok.want(t, 200, "")
	at := str(tok.J, "access_token")
	if c := claimsOf(t, at); c["aud"] != "https://shop.test" || c["client_id"] != p.id() || c["scope"] != "openid tools.use" {
		t.Error(c)
	}
	if f.userinfo(at) != 200 {
		t.Error("userinfo")
	}
	if n := p.asked.Load(); n != 1 {
		t.Error("the document was read", n, "times")
	}
	refresh := func(token string) reply {
		return f.post("/oauth/token", vals("client_id", p.id(), "grant_type", grantRefresh, "refresh_token", token))
	}
	next := refresh(str(tok.J, "refresh_token"))
	next.want(t, 200, "")

	// People are asked every time, and silence is no agreement.
	if r := f.stranger(p.id()); !strings.HasPrefix(r.Body.String(), "CONSENT") {
		t.Error("not asked again", r.Q)
	}
	if r := f.stranger(p.id(), "prompt", "none"); r.Q.Get("error") != "consent_required" {
		t.Error(r.Q)
	}
	// Nothing beyond the one application, and nothing of Wardreeve's own.
	for _, res := range []string{other.Audience, f.site.API(), "https://elsewhere.test"} {
		if r := f.stranger(p.id(), "resource", res); r.Code != 400 || r.Q.Get("code") != "" {
			t.Error(res, r.Code, r.Body)
		}
	}
	if r := f.stranger(p.id(), "scope", "email admin account roles authz.check"); r.Q.Get("error") != "invalid_scope" {
		t.Error(r.Q, r.Body)
	}
	// One published client can serve two applications; without a name of one it is not clear which.
	f.open(other, []string{"*"}, "stock.read")
	if r := f.stranger(p.id(), "resource", "-"); r.Code != 400 {
		t.Error("ambiguous", r.Code, r.Body)
	}
	two := redeem(f.agree(f.stranger(p.id(), "resource", other.Audience, "scope", "openid stock.read")))
	if c := claimsOf(t, str(two.J, "access_token")); c["aud"] != other.Audience || c["scope"] != "stock.read" {
		t.Error(c)
	}
	// Whoever asks about tokens has to be meant by them.
	if f.post("/oauth/introspect", vals("client_id", p.id(), "token", at)).Code == 200 {
		t.Error("a public client asked about tokens")
	}
	// When the application takes no more of them, it is over at the next refresh.
	f.open(f.app, []string{"assistant.example"}, "openid", "tools.use")
	refresh(str(next.J, "refresh_token")).want(t, 400, "invalid_grant")
	if r := f.stranger(p.id()); r.Code != 400 {
		t.Error(r.Code, r.Body)
	}
}

// What a document may not say, and what makes its address unusable.
func TestPublishedClientRefusals(t *testing.T) {
	f, p := setup(t), publisher(t)
	f.app = f.open(f.app, []string{"*"}, "openid", "tools.use")
	for name, set := range map[string]map[string]any{
		"another client":   {"client_id": p.URL + "/other.json"},
		"slash added":      {"client_id": p.id() + "/"},
		"secret":           {"client_secret": "x"},
		"end of a secret":  {"client_secret_expires_at": 0},
		"secret method":    {"token_endpoint_auth_method": "client_secret_basic"},
		"secret among":     {"token_endpoint_auth_method": nil, "token_endpoint_auth_methods_supported": []string{"none", "client_secret_post"}},
		"contradiction":    {"token_endpoint_auth_methods_supported": []string{"private_key_jwt"}},
		"unknown method":   {"token_endpoint_auth_method": "magic"},
		"key without keys": {"token_endpoint_auth_method": "private_key_jwt"},
		"private address":  {"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://10.0.0.1/keys"},
		"two kinds of key": {"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://keys.test/", "jwks": map[string]any{"keys": []any{}}},
		"private key":      {"token_endpoint_auth_method": "private_key_jwt", "jwks": map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0", "d": "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}}}},
		"other host":       {"redirect_uris": []string{"https://victim.test/cb"}},
		"no redirect":      {"redirect_uris": nil},
		"other flow":       {"grant_types": []string{"client_credentials"}},
		"implicit":         {"response_types": []string{"token"}},
		"too long":         {"client_name": strings.Repeat("x", documentSize)},
	} {
		was := p.doc
		p.doc = map[string]any{}
		for k, v := range was {
			p.doc[k] = v
		}
		for k, v := range set {
			if p.doc[k] = v; v == nil {
				delete(p.doc, k)
			}
		}
		f.attempts.at = nil
		if r := f.stranger(p.id()); r.Code != 401 || r.Header().Get("Location") != "" || !strings.Contains(r.Body.String(), "cannot be used") {
			t.Error(name, r.Code, r.Body)
		}
		p.doc = was
	}
	for name, change := range map[string]func(){
		"redirect": func() { p.status, p.head["Location"] = 302, "https://a.test/" }, "missing": func() { p.status = 404 }, "page": func() { p.status, p.head["Content-Type"] = 200, "text/html" }} {
		change()
		f.attempts.at = nil
		if r := f.stranger(p.id()); r.Code != 401 {
			t.Error(name, r.Code, r.Body)
		}
	}
	p.head["Content-Type"] = "application/cimd+json"
	// The same for one that was known. What it said before does not count any more, also not for whoever comes again at once.
	p.status, f.attempts.at = 200, nil
	if r := f.stranger(p.id()); !strings.HasPrefix(r.Body.String(), "CONSENT") {
		t.Fatal(r.Code, r.Body)
	}
	old := func() {
		f.do(func(tx *db.Tx) error {
			_, err := tx.Exec(f.ctx, `UPDATE clients SET settings = settings || '{"document_until": "2026-01-01T00:00:00Z"}' WHERE tenant_id = $1 AND id = $2`, tx.Tenant, p.id())
			return err
		})
		f.attempts.at = nil
	}
	old()
	p.status = 404
	for range 2 {
		if r := f.stranger(p.id()); r.Code != 401 {
			t.Error("a document that is gone:", r.Code, r.Body)
		}
	}
	p.status, f.attempts.at = 200, nil
	if r := f.stranger(p.id()); !strings.HasPrefix(r.Body.String(), "CONSENT") {
		t.Error("it is back:", r.Code, r.Body)
	}
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `DELETE FROM clients WHERE tenant_id = $1 AND id = $2`, tx.Tenant, p.id())
		return err
	})
	f.attempts.at = nil
	p.status = 500
	f.attempts.at = nil
	if r := f.stranger(p.id()); r.Code != 503 {
		t.Error("a passing failure", r.Code)
	}
	p.status = 200
	before := p.asked.Load()
	if r := f.stranger(p.id()); r.Code != 503 || p.asked.Load() != before {
		t.Error("asked again at once", r.Code)
	}
	host := strings.TrimPrefix(p.URL, "http://")
	for _, id := range []string{p.URL, p.URL + "/", p.URL + "/a/../b", p.URL + "/a/%2e%2e/b", p.id() + "#x", "http://u:p@" + host + "/c", "https://10.0.0.1/c", "https://id.test/t/acme/c", "https://ID.test/c", "http://169.254.169.254/latest", "https://a.test/" + strings.Repeat("x", 600)} {
		if r := f.stranger(id); r.Code != 401 || r.Header().Get("Location") != "" {
			t.Error(id, r.Code, r.Body)
		}
	}
	if p.asked.Load() != before {
		t.Error("an address that is not valid was read")
	}
	f.attempts.at = nil
	if r := f.stranger(p.id()); !strings.HasPrefix(r.Body.String(), "CONSENT") {
		t.Error("the good one", r.Code, r.Body)
	}
	for _, to := range []string{"http://localhost:1/other", "http://localhost.evil.test:1/cb", "http://x@localhost:1/cb", "https://localhost:1/cb"} {
		if r := f.stranger(p.id(), "redirect_uri", to); r.Code != 400 || r.Header().Get("Location") != "" {
			t.Error(to, r.Code)
		}
	}
	// Nobody can change what the client says of itself; switching it off works at once and stays.
	f.do(func(tx *db.Tx) error {
		c, err := GetClient(f.ctx, tx, p.id())
		if err != nil {
			return err
		}
		more := c.Settings
		more.Trusted = true
		if _, _, err := f.SaveClient(f.ctx, tx, c.ID, c.AppID, more, true); err == nil {
			t.Error("a stranger became trusted")
		}
		_, _, err = f.SaveClient(f.ctx, tx, c.ID, c.AppID, c.Settings, false)
		return err
	})
	f.again(p.id())
	if r := f.stranger(p.id()); r.Code != 400 || !strings.Contains(r.Body.String(), "not known") {
		t.Error("switched off", r.Code, r.Body)
	}
}

// A document changes, disappears for a while, and is taken over by somebody else.
func TestPublishedClientChanges(t *testing.T) {
	f, p := setup(t), publisher(t)
	f.app = f.open(f.app, []string{"127.0.0.1"}, "openid", "tools.use", "offline_access")
	start := func() string {
		r := f.post("/oauth/token", vals("client_id", p.id(), "grant_type", grantCode, "code", f.agree(f.stranger(p.id())), "redirect_uri", anyPort, "code_verifier", verifier))
		r.want(t, 200, "")
		return str(r.J, "refresh_token")
	}
	refresh := func(token string) reply {
		return f.post("/oauth/token", vals("client_id", p.id(), "grant_type", grantRefresh, "refresh_token", token))
	}
	tok := start()
	f.again(p.id())
	p.status = 503
	r := refresh(tok)
	r.want(t, 200, "") // a failure of the host is not the end of the client
	tok = str(r.J, "refresh_token")

	f.again(p.id())
	p.status = 200
	p.doc["redirect_uris"] = []string{"http://127.0.0.1/new"}
	r = refresh(tok)
	r.want(t, 200, "")
	if r := f.stranger(p.id()); r.Code != 400 {
		t.Error("an address that is gone from the document still works", r.Code)
	}
	f.again(p.id())
	p.doc["client_id"] = "https://somebody.else.test/c"
	refresh(str(r.J, "refresh_token")).want(t, 401, "invalid_client")
	f.do(func(tx *db.Tx) error {
		var open int
		if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM grants WHERE tenant_id = $1 AND client_id = $2 AND revoked_at IS NULL`, tx.Tenant, p.id()).Scan(&open); err != nil {
			return err
		}
		if open != 0 {
			t.Error("grants outlive the client", open)
		}
		return nil
	})
}

func TestPublishedNames(t *testing.T) {
	for in, want := range map[string]string{"Helper": "Helper", " a\n\tb\u202e\u200bc ": "a b c", "\u3164a\u00adb\u2800\U000e0041": "a b", strings.Repeat("ä", 30): strings.Repeat("ä", 24) + "…", " ": ""} {
		if got := clean(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	u, _ := url.Parse("https://app.example.com/c.json")
	for s, want := range map[string]bool{"https://app.example.com/x": true, "https://example.com/x": false, "https://app.example.com:444/x": false, "com.example.app:/cb": true, "com.example.app.ios:/cb": true, "com.example:/cb": false, "com.evil.app:/cb": false, "http://127.0.0.1/": true, "http://localhost:3/": true} {
		if ownRedirect(s, u) != want {
			t.Error(s)
		}
	}
	for _, h := range []struct {
		rule, host string
		want       bool
	}{{"*", "a.test", true}, {"a.test", "a.test", true}, {"a.test", "b.a.test", false}, {"*.a.test", "b.a.test", true}, {"*.a.test", "a.test", false}, {"*.a.test", "xa.test", false}} {
		if lets(&authz.PublishedClients{Hosts: []string{h.rule}}, h.host) != h.want {
			t.Error(h)
		}
	}
}

// Whoever may no longer use an application gets no new tokens for it, by any way.
func TestAssignmentCountsLater(t *testing.T) {
	f := setup(t)
	tok := str(f.redeem(f.code(f.client, "scope", "openid offline_access")).J, "refresh_token")
	r := f.refresh(tok)
	r.want(t, 200, "")
	second := str(f.redeem(f.code(f.client, "scope", "openid offline_access")).J, "refresh_token")

	f.app.Settings.RequireAssignment = true
	f.do(func(tx *db.Tx) (err error) { f.app, err = authz.SaveApp(f.ctx, tx, f.app); return err })
	r = f.refresh(str(r.J, "refresh_token"))
	r.want(t, 400, "invalid_grant")

	// The same for another application's token that this client may ask for.
	var stock authz.App
	f.do(func(tx *db.Tx) (err error) {
		f.app.Settings.RequireAssignment = false
		if f.app, err = authz.SaveApp(f.ctx, tx, f.app); err != nil {
			return err
		}
		stock, err = authz.SaveApp(f.ctx, tx, authz.App{Slug: "stock", Name: "Stock", Audience: "https://stock.test", Settings: authz.AppSettings{RequireAssignment: true}})
		return err
	})
	f.change(&f.client, func(s *Settings) { s.Resources = []string{stock.Audience} })
	if r := f.authorize(f.client, "resource", stock.Audience); r.Q.Get("error") != "access_denied" {
		t.Error("a token for an application that the person may not use", r.Q)
	}
	f.do(func(tx *db.Tx) (err error) {
		stock.Settings = authz.AppSettings{MinAAL: 2}
		stock, err = authz.SaveApp(f.ctx, tx, stock)
		return err
	})
	if r := f.authorize(f.client, "resource", stock.Audience); r.Body.String() != "SIGNIN\n" || f.pages.flow.Load().MinAAL != 2 {
		t.Error("its level does not count", r.Body, r.Q)
	}
	// A level that is demanded later.
	f.refresh(second).want(t, 200, "")
	third := str(f.redeem(f.code(f.client, "scope", "openid offline_access")).J, "refresh_token")
	f.change(&f.client, func(s *Settings) { s.MinAAL = 2 })
	f.refresh(third).want(t, 400, "invalid_grant")
}

// Attributes of people appear under the names that an application wants, for the scope that covers them.
func TestClaims(t *testing.T) {
	f := setup(t)
	f.do(func(tx *db.Tx) (err error) {
		f.user.Attributes = map[string]any{"department": "sales", "sites": []any{"rome", "oslo"}, "salary": 9}
		f.user.Language = "ja"
		f.user, err = f.Authn.Dir.UpdateUser(f.ctx, tx, f.user)
		return err
	})
	f.change(&f.client, func(s *Settings) {
		s.Claims, s.ClaimsInIDToken = map[string]string{"https://shop.test/dept": "department", "sites": "sites", "none": "missing"}, true
	})
	tok := f.redeem(f.code(f.client, "scope", "openid profile"))
	id := claimsOf(t, str(tok.J, "id_token"))
	if id["locale"] != "ja" || id["https://shop.test/dept"] != "sales" || len(id["sites"].([]any)) != 2 || id["none"] != nil || id["salary"] != nil {
		t.Error(id)
	}
	if c := claimsOf(t, str(tok.J, "access_token")); c["sites"] != nil {
		t.Error("in the access token unasked", c)
	}
	if id := claimsOf(t, str(f.redeem(f.code(f.client, "scope", "openid")).J, "id_token")); id["sites"] != nil || id["locale"] != nil {
		t.Error("without the scope", id)
	}
	// Who renews for less learns less, as the access token does.
	tok = f.redeem(f.code(f.client, "scope", "openid profile offline_access"))
	less := f.post("/oauth/token", vals("grant_type", grantRefresh, "refresh_token", str(tok.J, "refresh_token"), "scope", "openid"), f.auth()...)
	if id := claimsOf(t, str(less.J, "id_token")); id["sub"] != f.user.ID.String() || id["sites"] != nil || id["locale"] != nil {
		t.Error("more than the scope that was asked for:", id)
	}
	for _, opaque := range []bool{false, true} {
		f.change(&f.client, func(s *Settings) { s.ClaimsInAccess, s.OpaqueTokens = true, opaque })
		at := str(f.redeem(f.code(f.client, "scope", "openid profile")).J, "access_token")
		if !opaque && claimsOf(t, at)["https://shop.test/dept"] != "sales" {
			t.Error(claimsOf(t, at))
		}
		if r := f.post("/oauth/introspect", vals("token", at), f.auth()...); r.J["https://shop.test/dept"] != "sales" || r.J["active"] != true || r.J["sub"] != f.user.ID.String() {
			t.Error(opaque, r.J)
		}
	}
	for claim, attribute := range map[string]string{"sub": "department", "roles": "department", "act": "department", "ACR": "department", "Sub": "department", "a b": "department", "ok": ""} {
		s := f.client.Settings
		s.Claims = map[string]string{claim: attribute}
		if s.check(f.Net) == nil {
			t.Error("accepted", claim, attribute)
		}
	}
	// A token cannot be given another meaning, whatever is stored.
	c := Claims{Subject: "a", Expires: time.Now().Unix(), More: map[string]any{"sub": "b", "ACR": "2", "x": 1}}
	raw, _ := json.Marshal(c)
	var back Claims
	if json.Unmarshal(raw, &back) != nil || back.Subject != "a" || back.More["x"] != 1.0 || back.More["sub"] != nil || back.ACR != "" || back.More["ACR"] != nil {
		t.Errorf("%+v", back)
	}
}

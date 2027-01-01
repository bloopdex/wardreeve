package oauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

func TestCodeFlow(t *testing.T) {
	f := setup(t)
	r := f.authorize(f.client, "scope", "openid email offline_access unknown")
	if r.Code != 303 || !strings.HasPrefix(r.Header().Get("Location"), "https://shop.test/cb?") || r.Q.Get("state") != "st" || r.Q.Get("iss") != f.site.Base {
		t.Fatal(r.Code, r.Header(), r.Body)
	}
	tok := f.redeem(r.Q.Get("code"))
	tok.want(t, 200, "")
	if tok.Header().Get("Cache-Control") != "no-store" || str(tok.J, "scope") != "openid email offline_access" || str(tok.J, "token_type") != "Bearer" {
		t.Error(tok.J, tok.Header())
	}
	id, at := claimsOf(t, str(tok.J, "id_token")), claimsOf(t, str(tok.J, "access_token"))
	if id["nonce"] != "n1" || id["aud"] != f.client.ID || id["sub"] != f.user.ID.String() || id["sid"] != f.sess.ID.String() || id["acr"] != "aal1" || id["email"] != nil {
		t.Error(id)
	}
	if at["aud"] != "https://shop.test" || at["client_id"] != f.client.ID || at["iss"] != f.site.Base || at["exp"].(float64)-at["iat"].(float64) != 300 {
		t.Error(at)
	}
	req := httptest.NewRequest("GET", f.site.Base+"/oauth/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+str(tok.J, "access_token"))
	if u := f.send(req); u.Code != 200 || u.J["email"] != "ann@example.com" || u.J["sub"] != f.user.ID.String() || u.J["name"] != nil {
		t.Error(u.J)
	}
	if f.userinfo(str(tok.J, "id_token")) != 401 {
		t.Error("an ID token was accepted as access token")
	}
	next := f.refresh(str(tok.J, "refresh_token"))
	next.want(t, 200, "")
	if str(next.J, "refresh_token") == str(tok.J, "refresh_token") || claimsOf(t, str(next.J, "id_token"))["nonce"] != nil {
		t.Error(next.J)
	}
	if r := f.authorize(f.client, "response_mode", "form_post"); r.Code != 200 || !strings.Contains(r.Body.String(), `name="code"`) || !strings.Contains(r.Header().Get("Content-Security-Policy"), "sha256-") {
		t.Error(r.Body)
	}
}

// Requests that must not get a code, and where their errors go.
func TestAuthorizeRefusals(t *testing.T) {
	f := setup(t)
	for _, c := range []struct {
		name string
		kv   []string
		err  string // sent to the client; "" means the person sees a page and nothing is redirected
	}{
		{"unknown client", []string{"client_id", "nope"}, ""},
		{"other host", []string{"redirect_uri", "https://evil.test/cb"}, ""},
		{"path suffix", []string{"redirect_uri", "https://shop.test/cb/x"}, ""},
		{"extra query", []string{"redirect_uri", "https://shop.test/cb?x=1"}, ""},
		{"userinfo trick", []string{"redirect_uri", "https://shop.test@evil.test/cb"}, ""},
		{"case", []string{"redirect_uri", "https://shop.test/CB"}, ""},
		{"port", []string{"redirect_uri", "https://shop.test:444/cb"}, ""},
		{"missing redirect", []string{"redirect_uri", "-"}, ""},
		{"token flow", []string{"response_type", "token"}, "unsupported_response_type"},
		{"hybrid flow", []string{"response_type", "code id_token"}, "unsupported_response_type"},
		{"no type", []string{"response_type", "-"}, "invalid_request"},
		{"no pkce", []string{"code_challenge", "-"}, "invalid_request"},
		{"plain pkce", []string{"code_challenge_method", "plain"}, "invalid_request"},
		{"no pkce method", []string{"code_challenge_method", "-"}, "invalid_request"},
		{"bad pkce", []string{"code_challenge", "short"}, "invalid_request"},
		{"scope", []string{"scope", "admin"}, "invalid_scope"},
		{"resource", []string{"resource", "https://other.test"}, "invalid_target"},
		{"management api", []string{"resource", f.site.API()}, "invalid_target"},
		{"request object", []string{"request", "x"}, "request_not_supported"},
		{"request uri", []string{"request_uri", "https://evil.test/r"}, "request_uri_not_supported"},
		{"prompt mix", []string{"prompt", "none login"}, "invalid_request"},
		{"silent second factor", []string{"prompt", "none", "acr_values", "aal2"}, "login_required"},
		{"foreign hint", []string{"id_token_hint", "a.b.c"}, "invalid_request"},
	} {
		r := f.authorize(f.client, c.kv...)
		if c.err == "" && (r.Code != 400 || r.Header().Get("Location") != "" || !strings.HasPrefix(r.Body.String(), "PROBLEM")) {
			t.Errorf("%s: %d %s %s", c.name, r.Code, r.Header().Get("Location"), r.Body)
		}
		if c.err != "" && (r.Q.Get("error") != c.err || r.Q.Get("code") != "" || r.Q.Get("iss") == "" || r.Q.Get("state") != "st") {
			t.Errorf("%s: %d %s %s", c.name, r.Code, r.Header().Get("Location"), r.Body)
		}
	}
	if r := f.visit(f.site.Base + "/oauth/authorize?client_id=" + f.client.ID + "&redirect_uri=https://shop.test/cb&response_type=code&scope=openid&scope=email&code_challenge=" + challenge + "&code_challenge_method=S256"); r.Q.Get("error") != "invalid_request" {
		t.Error("duplicate parameter accepted", r.Header())
	}
	// Text that the database refuses is a mistake of the caller, not an outage.
	for _, name := range []string{"client_id", "redirect_uri", "state", "nonce", "scope", "resource", "code_challenge", "login_hint", "ui_locales", "request_uri"} {
		for _, bad := range []string{"a\x00b", "a\xffb"} {
			if r := f.authorize(f.client, name, bad); r.Code >= 500 {
				t.Errorf("%s=%q: %d %s", name, bad, r.Code, r.Body)
			}
		}
	}
	for _, name := range []string{"client_id", "code", "refresh_token", "code_verifier", "scope", "device_code"} {
		for _, grant := range []string{"authorization_code", "refresh_token", grantDevice} {
			if r := f.post("/oauth/token", url.Values{"grant_type": {grant}, "client_id": {f.client.ID}, "client_secret": {f.secret}, "code": {"x"}, "refresh_token": {"x"}, "device_code": {"x"}, name: {"a\x00b"}}); r.Code >= 500 || r.Code < 400 {
				t.Errorf("token %s %s: %d %s", grant, name, r.Code, r.Body)
			}
		}
	}
	f.cookie = "none"
	if r := f.authorize(f.client, "prompt", "none"); r.Q.Get("error") != "login_required" {
		t.Error(r.Header())
	}
}

func TestLoginAndConsent(t *testing.T) {
	f := setup(t)
	back := func(r reply) string { // the address after signing in
		t.Helper()
		fl := f.pages.flow.Swap(nil)
		if fl == nil {
			t.Fatalf("no login asked: %d %s %s", r.Code, r.Header().Get("Location"), r.Body)
		}
		return fl.ReturnTo
	}
	for _, kv := range [][]string{{"prompt", "login"}, {"max_age", "0"}, {"prompt", "select_account"}} {
		f.login(1)
		time.Sleep(2 * time.Millisecond)
		to := back(f.authorize(f.client, kv...))
		if f.visit(to); f.pages.flow.Swap(nil) == nil { // the old session does not do
			t.Error(kv, "satisfied without a new login")
		}
		f.login(1)
		if r := f.visit(to); r.Q.Get("code") == "" {
			t.Error(kv, r.Code, r.Header(), r.Body)
		} else if r = f.visit(to); r.Q.Get("code") != "" {
			t.Error("one request gave two codes")
		}
	}
	// Step-up names the person and the level.
	f.authorize(f.client, "acr_values", "aal2")
	if fl := f.pages.flow.Swap(nil); fl == nil || !fl.Fixed || fl.User != f.user.ID || fl.MinAAL != 2 || fl.Session != f.sess.ID {
		t.Errorf("%+v", fl)
	}
	// Consent: asked once for a client with a web address, always for one on the device.
	answer := func(r reply, a, user string, head ...string) reply {
		t.Helper()
		p := strings.Fields(r.Body.String())
		if len(p) == 0 || p[0] != "CONSENT" {
			t.Fatal(r.Code, r.Header(), r.Body)
		}
		return f.post("/oauth/authorize", vals("rid", p[1], "answer", a, "user", user), append(head, "Cookie", "sid="+f.cookie)...)
	}
	own := []string{"X-Own", "1"}
	me := f.user.ID.String()
	spa := []string{"redirect_uri", "https://spa.test/cb", "scope", "openid"}
	if r := f.authorize(f.public, append(spa, "prompt", "none")...); r.Q.Get("error") != "consent_required" {
		t.Error(r.Header())
	}
	if r := answer(f.authorize(f.public, spa...), "allow", me); r.Q.Get("code") != "" {
		t.Error("another site's form gave consent")
	}
	if r := answer(f.authorize(f.public, spa...), "allow", uuid.NewString(), own...); r.Q.Get("code") != "" {
		t.Error("consent of another person counted")
	}
	if r := answer(f.authorize(f.public, spa...), "deny", me, own...); r.Q.Get("error") != "access_denied" {
		t.Error(r.Header())
	}
	if r := answer(f.authorize(f.public, spa...), "allow", me, own...); r.Q.Get("code") == "" {
		t.Error(r.Header(), r.Body)
	}
	if r := f.authorize(f.public, spa...); r.Q.Get("code") == "" {
		t.Error("asked again")
	}
	if r := f.authorize(f.public, "redirect_uri", "https://spa.test/cb", "scope", "openid offline_access"); !strings.HasPrefix(r.Body.String(), "CONSENT") {
		t.Error("larger scope without consent")
	}
	// The same words at another application are another question, which says where.
	f.do(func(tx *db.Tx) error {
		_, err := authz.SaveApp(f.ctx, tx, authz.App{Slug: "stock", Name: "Stock", Audience: "https://stock.test"})
		return err
	})
	f.change(&f.public, func(s *Settings) { s.Resources = []string{"https://stock.test"} })
	there := append(spa, "resource", "https://stock.test")
	r := f.authorize(f.public, there...)
	if p := strings.Fields(r.Body.String()); len(p) != 4 || p[3] != "Stock" {
		t.Error("the page for another application:", r.Body)
	}
	if r := answer(r, "allow", me, own...); r.Q.Get("code") == "" {
		t.Error(r.Header(), r.Body)
	}
	if r := f.authorize(f.public, there...); r.Q.Get("code") == "" {
		t.Error("asked again for the other application")
	}
	if r := f.authorize(f.public, "redirect_uri", "http://127.0.0.1:4321/cb", "scope", "openid"); !strings.HasPrefix(r.Body.String(), "CONSENT") {
		t.Error("a local program got a code without a question", r.Header())
	}
	// Withdrawing ends what the client holds.
	tok := f.post("/oauth/token", vals("grant_type", grantCode, "client_id", f.public.ID, "code", f.code(f.public, spa...), "code_verifier", verifier))
	tok.want(t, 200, "")
	f.do(func(tx *db.Tx) error { return WithdrawConsent(f.ctx, tx, f.user.ID, f.public.ID) })
	if f.userinfo(str(tok.J, "access_token")) != 401 {
		t.Error("token works after withdrawal")
	}
	// Assignment
	f.do(func(tx *db.Tx) (err error) {
		f.app.Settings.RequireAssignment = true
		f.app, err = authz.SaveApp(f.ctx, tx, f.app)
		return err
	})
	if r := f.authorize(f.client); r.Q.Get("error") != "access_denied" {
		t.Error("not assigned, but let in", r.Header())
	}
	f.do(func(tx *db.Tx) error {
		return f.Authz.Assign(f.ctx, tx, authz.Assignment{Role: "app_user", Scope: authz.Ref{Type: "application", ID: f.app.ID.String()}, Subject: authz.Node{Ref: authz.Ref{Type: "user", ID: me}}})
	})
	f.code(f.client)
}

// Every mismatch burns the code and its grant.
func TestCodeMisuse(t *testing.T) {
	f := setup(t)
	other, otherSecret := f.add(Settings{Name: "Other", RedirectURIs: []string{"https://shop.test/cb"}})
	for name, kv := range map[string][2]string{"verifier": {"code_verifier", strings.Repeat("a", 43)}, "no verifier": {"code_verifier", ""}, "redirect": {"redirect_uri", "https://spa.test/cb"}} {
		code := f.code(f.client)
		v := vals("grant_type", grantCode, "code", code, "redirect_uri", "https://shop.test/cb", "code_verifier", verifier)
		v.Set(kv[0], kv[1])
		if r := f.post("/oauth/token", v, f.auth()...); str(r.J, "error") != "invalid_grant" {
			t.Error(name, r.Body)
		}
		f.redeem(code).want(t, 400, "invalid_grant") // the right request comes too late
	}
	f.post("/oauth/token", vals("grant_type", grantCode, "code", f.code(f.client), "redirect_uri", "https://shop.test/cb", "code_verifier", verifier), basic(other.ID, otherSecret)...).want(t, 400, "invalid_grant")

	// Replay takes away what the first use bought.
	code := f.code(f.client, "scope", "openid offline_access")
	tok := f.redeem(code)
	tok.want(t, 200, "")
	f.redeem(code).want(t, 400, "invalid_grant")
	if f.userinfo(str(tok.J, "access_token")) != 401 {
		t.Error("access token survives code replay")
	}
	f.refresh(str(tok.J, "refresh_token")).want(t, 400, "invalid_grant")

	code = f.code(f.client)
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE auth_codes SET expires_at = now() - interval '1 second' WHERE tenant_id = $1 AND consumed_at IS NULL`, tx.Tenant)
		return err
	})
	f.redeem(code).want(t, 400, "invalid_grant")

	// PKCE may only be left out by a client registered so, and then not be smuggled in either.
	f.change(&f.client, func(s *Settings) { s.PKCEOptional = true })
	code = f.code(f.client, "code_challenge", "-", "code_challenge_method", "-")
	f.redeem(code).want(t, 400, "invalid_grant")
	code = f.code(f.client, "code_challenge", "-", "code_challenge_method", "-")
	f.post("/oauth/token", vals("grant_type", grantCode, "code", code, "redirect_uri", "https://shop.test/cb"), f.auth()...).want(t, 200, "")
}

// 32 clients redeem the same credential at once: exactly one wins (OA-04). They share nothing but
// the database, as separate servers would.
func TestParallelRedemption(t *testing.T) {
	f := setup(t)
	race := func(use func() reply) (won []reply) {
		var mu sync.Mutex
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 32 {
			wg.Go(func() {
				<-start
				if r := use(); r.Code == 200 || r.Q.Get("code") != "" {
					mu.Lock()
					won = append(won, r)
					mu.Unlock()
				}
			})
		}
		close(start)
		wg.Wait()
		return won
	}
	rounds := 25
	if testing.Short() {
		rounds = 3
	}
	for range rounds {
		code := f.code(f.client, "scope", "openid offline_access")
		won := race(func() reply { return f.redeem(code) })
		if len(won) != 1 {
			t.Fatalf("code: %d winners", len(won))
		}
		if f.userinfo(str(won[0].J, "access_token")) != 401 {
			t.Fatal("the grant survives a parallel replay")
		}
		tok := f.redeem(f.code(f.client, "scope", "openid offline_access"))
		won = race(func() reply { return f.refresh(str(tok.J, "refresh_token")) })
		if len(won) != 1 {
			t.Fatalf("refresh: %d winners", len(won))
		}
		f.refresh(str(won[0].J, "refresh_token")).want(t, 400, "invalid_grant")
		par := f.post("/oauth/par", vals("redirect_uri", "https://shop.test/cb", "response_type", "code", "scope", "openid", "code_challenge", challenge, "code_challenge_method", "S256"), f.auth()...)
		par.want(t, 201, "")
		if won = race(func() reply { return f.authorize(f.client, "request_uri", str(par.J, "request_uri")) }); len(won) != 1 {
			t.Fatalf("pushed request: %d winners", len(won))
		}
	}
}

func TestRefresh(t *testing.T) {
	f := setup(t)
	first := f.redeem(f.code(f.client, "scope", "openid email offline_access"))
	a := f.refresh(str(first.J, "refresh_token"))
	b := f.refresh(str(a.J, "refresh_token"))
	b.want(t, 200, "")
	f.refresh(str(a.J, "refresh_token")).want(t, 400, "invalid_grant") // stolen and used late
	f.refresh(str(b.J, "refresh_token")).want(t, 400, "invalid_grant") // the thief's or the victim's: both end

	tok := f.redeem(f.code(f.client, "scope", "openid email offline_access"))
	v := vals("grant_type", grantRefresh, "refresh_token", str(tok.J, "refresh_token"), "scope", "openid orders.read")
	f.post("/oauth/token", v, f.auth()...).want(t, 400, "invalid_scope")
	v.Set("scope", "email")
	n := f.post("/oauth/token", v, f.auth()...)
	if n.want(t, 200, ""); str(n.J, "scope") != "email" || n.J["id_token"] != nil {
		t.Error(n.J)
	}
	// Offline access survives signing out, other grants do not.
	online := f.redeem(f.code(f.client))
	f.do(func(tx *db.Tx) error { return session.End(f.ctx, tx, "test", f.sess.ID) })
	f.refresh(str(online.J, "refresh_token")).want(t, 400, "invalid_grant")
	if f.userinfo(str(online.J, "access_token")) != 401 {
		t.Error("access token works after sign-out")
	}
	n = f.refresh(str(n.J, "refresh_token"))
	n.want(t, 200, "")
	// A session that ran out ends its tokens as well.
	f.login(1)
	online = f.redeem(f.code(f.client))
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE sessions SET expires_at = now() WHERE tenant_id = $1 AND id = $2`, tx.Tenant, f.sess.ID)
		return err
	})
	f.refresh(str(online.J, "refresh_token")).want(t, 400, "invalid_grant")
	f.suspend(f.user.ID)
	f.refresh(str(n.J, "refresh_token")).want(t, 400, "invalid_grant")
}

// Somebody takes their access away in the very moment in which an application is given some that outlasts the session.
func TestNothingIsGivenWhileItEnds(t *testing.T) {
	f := setup(t)
	scopes := []string{"openid", "offline_access"}
	give := func(tx *db.Tx) (grant, error) {
		return f.grantFor(f.ctx, tx, f.client, f.sess, scopes, f.app.Audience, f.site.Issuer())
	}
	left := func() (n int) {
		f.do(func(tx *db.Tx) error {
			return tx.QueryRow(f.ctx, `SELECT count(*) FROM grants WHERE tenant_id = $1 AND revoked_at IS NULL`, tx.Tenant).Scan(&n)
		})
		return n
	}
	for name, end := range map[string]func(tx *db.Tx) error{
		"everything of a person": func(tx *db.Tx) error { return session.EndUser(f.ctx, tx, f.user.ID, "test", uuid.Nil) },
		"this session":           func(tx *db.Tx) error { return session.Expel(f.ctx, tx, "test", f.sess.ID) },
		"everybody":              func(tx *db.Tx) error { _, err := session.EndEverybody(f.ctx, tx, uuid.Nil, true); return err },
	} {
		// The application was first.
		f.login(1)
		ended := make(chan error, 1)
		f.do(func(tx *db.Tx) error {
			if _, err := give(tx); err != nil {
				return err
			}
			go func() { ended <- f.DB.InTenant(f.ctx, f.site.Tenant.ID, end) }()
			select {
			case err := <-ended:
				t.Errorf("%s: the end does not wait: %v", name, err)
				ended <- err
			case <-time.After(300 * time.Millisecond):
			}
			return nil
		})
		if err := <-ended; err != nil || left() != 0 {
			t.Errorf("%s: %d left, %v", name, left(), err)
		}
		// The end was first.
		f.login(1)
		given := make(chan error, 1)
		f.do(func(tx *db.Tx) error {
			if err := end(tx); err != nil {
				return err
			}
			go func() {
				given <- f.DB.InTenant(f.ctx, f.site.Tenant.ID, func(tx *db.Tx) error { _, err := give(tx); return err })
			}()
			testkit.Waiting(f.T, f.DB, 1)
			return nil
		})
		if err := <-given; err == nil || left() != 0 {
			t.Errorf("%s, and then something is given: %d left, %v", name, left(), err)
		}
	}
	// Using a dead token again and again is not a change that others have to wait for.
	f.login(1)
	old := f.redeem(f.code(f.client, "scope", "openid offline_access"))
	f.refresh(str(old.J, "refresh_token")).want(t, 200, "")
	at := func() (n int) {
		f.do(func(tx *db.Tx) error {
			return tx.QueryRow(f.ctx, `SELECT revision FROM tenants WHERE id = $1`, tx.Tenant).Scan(&n)
		})
		return n
	}
	f.refresh(str(old.J, "refresh_token")).want(t, 400, "invalid_grant")
	before := at()
	f.refresh(str(old.J, "refresh_token")).want(t, 400, "invalid_grant")
	if at() != before {
		t.Error("a replay counts as a change")
	}
}

func TestClientAuthentication(t *testing.T) {
	f := setup(t)
	try := func(v url.Values, head ...string) reply {
		v.Set("token", "x")
		return f.post("/oauth/introspect", v, head...)
	}
	try(url.Values{}, f.auth()...).want(t, 200, "")
	try(vals("client_id", f.client.ID)).want(t, 401, "invalid_client")
	try(vals("client_id", f.client.ID, "client_secret", f.secret)).want(t, 401, "invalid_client") // another method than registered
	try(vals("client_secret", f.secret), f.auth()...).want(t, 400, "invalid_request")
	try(vals("client_id", f.public.ID), f.auth()...).want(t, 401, "invalid_client")
	try(vals("client_id", f.public.ID)).want(t, 401, "invalid_client")
	rotate := func(overlap time.Duration) (s string) {
		f.do(func(tx *db.Tx) (err error) { s, err = f.RotateSecret(f.ctx, tx, f.client.ID, overlap); return err })
		return s
	}
	rotate(time.Hour)
	try(url.Values{}, f.auth()...).want(t, 200, "") // overlap
	fresh := rotate(0)
	try(url.Values{}, f.auth()...).want(t, 401, "invalid_client")
	f.secret = fresh
	try(url.Values{}, f.auth()...).want(t, 200, "")

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}}
	jwt, _ := f.add(Settings{Name: "Service", Auth: "private_key_jwt", JWKS: &set, Grants: []string{grantClient}, Scopes: []string{"orders.read"}})
	sign := func(k *ecdsa.PrivateKey, change map[string]any) string {
		c := map[string]any{"iss": jwt.ID, "sub": jwt.ID, "aud": f.site.Base, "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "jti": uuid.NewString()}
		for a, b := range change {
			c[a] = b
		}
		return signed(t, k, "JWT", c)
	}
	use := func(a string) reply {
		return f.post("/oauth/token", vals("grant_type", grantClient, "client_assertion_type", assertionType, "client_assertion", a))
	}
	one := sign(key, nil)
	r := use(one)
	r.want(t, 200, "")
	if c := claimsOf(t, str(r.J, "access_token")); c["sub"] != jwt.UserID.String() || c["scope"] != "orders.read" || r.J["refresh_token"] != nil {
		t.Error(c)
	}
	use(one).want(t, 401, "invalid_client") // replay
	for name, ch := range map[string]map[string]any{
		"token endpoint as audience": {"aud": f.site.Base + "/oauth/token"}, "two audiences": {"aud": []string{f.site.Base, "https://evil.test"}},
		"expired": {"exp": time.Now().Add(-time.Minute).Unix()}, "eternal": {"exp": time.Now().Add(time.Hour).Unix()}, "issuer": {"iss": f.client.ID}, "no jti": {"jti": ""}} {
		if r := use(sign(key, ch)); r.Code != 401 {
			t.Error(name, r.Body)
		}
	}
	wrong, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	use(sign(wrong, nil)).want(t, 401, "invalid_client")
	// Whoever fails all the time does not fill the log.
	failures := func() (n int) {
		f.do(func(tx *db.Tx) error {
			return tx.QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND type = 'client.authentication_failed'`, tx.Tenant).Scan(&n)
		})
		return n
	}
	before := failures()
	f.Record = func(string) bool { return false }
	use(sign(wrong, nil)).want(t, 401, "invalid_client")
	f.Record = func(string) bool { return true }
	use(sign(wrong, nil)).want(t, 401, "invalid_client")
	if n := failures() - before; n != 1 {
		t.Errorf("%d recorded, want 1", n)
	}

	// A workload of another platform
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n := f.DB.Pool.Stat().AcquiredConns(); n > 0 { // somebody else's server could be slow
			t.Errorf("%d connections to the database wait for somebody else's server", n)
		}
		json.NewEncoder(w).Encode(set)
	}))
	defer idp.Close()
	asked := false
	down := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer down.Close()
	job, _ := f.add(Settings{Name: "Job", Auth: "private_key_jwt", Grants: []string{grantClient}, Scopes: []string{"orders.read"},
		Workloads: []Workload{{Issuer: "https://down.test", JWKSURI: down.URL, Audience: f.site.Base, Subject: "x"}, {Issuer: "https://ci.test", JWKSURI: idp.URL, Audience: f.site.Base, Subject: "repo:acme/shop:ref:main", Claims: map[string]string{"repository": "acme/shop"}}}})
	ci := func(sub, repo, aud string) reply {
		return f.post("/oauth/token", vals("client_id", job.ID, "grant_type", grantClient, "client_assertion_type", assertionType, "client_assertion",
			signed(t, key, "JWT", map[string]any{"iss": "https://ci.test", "sub": sub, "repository": repo, "aud": aud, "exp": time.Now().Add(time.Minute).Unix()})))
	}
	ci("repo:acme/shop:ref:main", "acme/shop", f.site.Base).want(t, 200, "")
	if asked {
		t.Error("a platform that did not issue the token was asked for its keys")
	}
	ci("repo:acme/shop:ref:evil", "acme/shop", f.site.Base).want(t, 401, "invalid_client")
	ci("repo:acme/shop:ref:main", "evil/shop", f.site.Base).want(t, 401, "invalid_client")
	ci("repo:acme/shop:ref:main", "acme/shop", "https://other.test").want(t, 401, "invalid_client")
	for i, says := range []string{`for "https://other.test"`, `not with repository "evil/shop"`, `subject "repo:acme/shop:ref:evil"`} {
		if err := f.DB.InTenant(t.Context(), f.site.Tenant.ID, func(tx *db.Tx) error {
			var why string
			err := tx.QueryRow(t.Context(), `SELECT data->>'why' FROM audit_events WHERE tenant_id = $1 AND type = 'client.authentication_failed' ORDER BY id DESC OFFSET $2 LIMIT 1`, tx.Tenant, i).Scan(&why)
			if !strings.Contains(why, says) {
				t.Errorf("the log says %q, not %q", why, says)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Suspend its service account and its tokens end.
	ok := use(sign(key, nil))
	if r := f.post("/oauth/introspect", vals("token", str(ok.J, "access_token")), f.auth()...); r.J["active"] != true {
		t.Error(r.J)
	}
	f.suspend(*jwt.UserID)
	if r := f.post("/oauth/introspect", vals("token", str(ok.J, "access_token")), f.auth()...); r.J["active"] != false {
		t.Error(r.J)
	}
	use(sign(key, nil)).want(t, 400, "invalid_grant")
}

func TestMutualTLS(t *testing.T) {
	f := setup(t)
	issue := func(uri string, parent *x509.Certificate, pk *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if uri == "" {
			tpl.IsCA, tpl.BasicConstraintsValid, tpl.KeyUsage = true, true, x509.KeyUsageCertSign
		} else {
			u, _ := url.Parse(uri)
			tpl.URIs = []*url.URL{u}
		}
		if parent == nil {
			parent, pk = tpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, pk)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c, key
	}
	ca, caKey := issue("", nil, nil)
	f.ClientCAs = x509.NewCertPool()
	f.ClientCAs.AddCert(ca)
	good, _ := issue("spiffe://acme/orders", ca, caKey)
	peer, _ := issue("spiffe://acme/other", ca, caKey)
	rogueCA, rogueKey := issue("", nil, nil)
	rogue, _ := issue("spiffe://acme/orders", rogueCA, rogueKey)
	c, _ := f.add(Settings{Name: "Orders", Auth: "tls_client_auth", TLSSAN: "spiffe://acme/orders", Grants: []string{grantClient}, Scopes: []string{"orders.read"}})
	try := func(cert *x509.Certificate) reply {
		r := httptest.NewRequest("POST", f.site.Base+"/oauth/token", strings.NewReader(vals("client_id", c.ID, "grant_type", grantClient).Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if r.TLS = (&tls.ConnectionState{}); cert != nil {
			r = r.WithContext(WithClientCert(r.Context(), cert))
		}
		return f.send(r)
	}
	for _, bad := range []*x509.Certificate{nil, peer, rogue} {
		try(bad).want(t, 401, "invalid_client")
	}
	r := try(good)
	r.want(t, 200, "")
	if claimsOf(t, str(r.J, "access_token"))["cnf"].(map[string]any)["x5t#S256"] != certThumb(good) {
		t.Error("token is not bound to the certificate")
	}
	use := func(cert *x509.Certificate) error {
		q := httptest.NewRequest("GET", "/", nil)
		q.Header.Set("Authorization", "Bearer "+str(r.J, "access_token"))
		ctx := f.ctx
		if cert != nil {
			ctx = WithClientCert(ctx, cert)
		}
		return f.DB.InTenant(ctx, f.site.Tenant.ID, func(tx *db.Tx) error { _, err := f.Bearer(ctx, tx, q, f.site, "x"); return err })
	}
	if use(good) != nil || use(nil) == nil || use(peer) == nil {
		t.Error("certificate binding is not enforced", use(good), use(nil), use(peer))
	}
}

func TestDPoP(t *testing.T) {
	f := setup(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	thief, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	te, ui := f.site.Base+"/oauth/token", f.site.Base+"/oauth/userinfo"
	f.do(func(tx *db.Tx) error {
		return saveConsent(f.ctx, tx, f.public, f.sess, []string{"openid", "offline_access"})
	})
	get := func(extra ...string) reply {
		code := f.code(f.public, append([]string{"redirect_uri", "https://spa.test/cb", "scope", "openid offline_access"}, extra...)...)
		return f.post("/oauth/token", vals("grant_type", grantCode, "client_id", f.public.ID, "code", code, "code_verifier", verifier), "DPoP", proof(t, key, "POST", te, "", nil))
	}
	tok := get()
	tok.want(t, 200, "")
	at := str(tok.J, "access_token")
	thumb, _ := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256)
	jkt := base64.RawURLEncoding.EncodeToString(thumb)
	if str(tok.J, "token_type") != "DPoP" || claimsOf(t, at)["cnf"].(map[string]any)["jkt"] != jkt {
		t.Fatal(tok.J)
	}
	call := func(scheme, p string) bool {
		r := httptest.NewRequest("GET", ui, nil)
		r.Header.Set("Authorization", scheme+" "+at)
		if p != "" {
			r.Header.Set("DPoP", p)
		}
		return f.send(r).Code == 200
	}
	good := proof(t, key, "GET", ui, at, nil)
	for name, c := range map[string][2]string{
		"as bearer": {"Bearer", ""}, "no proof": {"DPoP", ""}, "thief's key": {"DPoP", proof(t, thief, "GET", ui, at, nil)},
		"other address": {"DPoP", proof(t, key, "GET", te, at, nil)}, "other method": {"DPoP", proof(t, key, "POST", ui, at, nil)},
		"other token": {"DPoP", proof(t, key, "GET", ui, "x", nil)}, "no token hash": {"DPoP", proof(t, key, "GET", ui, "", nil)},
		"old": {"DPoP", proof(t, key, "GET", ui, at, map[string]any{"iat": time.Now().Add(-5 * time.Minute).Unix()})}} {
		if call(c[0], c[1]) {
			t.Error(name, "accepted")
		}
	}
	if !call("DPoP", good) || call("DPoP", good) {
		t.Error("a proof must work exactly once")
	}
	// The refresh token of a public client is worthless without the key.
	v := vals("grant_type", grantRefresh, "client_id", f.public.ID, "refresh_token", str(tok.J, "refresh_token"))
	f.post("/oauth/token", v).want(t, 400, "invalid_grant")
	f.post("/oauth/token", v, "DPoP", proof(t, thief, "POST", te, "", nil)).want(t, 400, "invalid_grant")
	f.post("/oauth/token", v, "DPoP", proof(t, key, "POST", te, "", nil)).want(t, 200, "")
	// Tying the grant to the key leaves the rest of it alone: applications hear of the sign-out.
	f.change(&f.public, func(s *Settings) { s.BackchannelURI = "https://127.0.0.1/spa" })
	get().want(t, 200, "")
	f.do(func(tx *db.Tx) error {
		iss, err := db.Column[string](f.ctx, tx, `SELECT DISTINCT coalesce(data->>'iss', '') FROM grants WHERE tenant_id = $1 AND client_id = $2`, tx.Tenant, f.public.ID)
		if err != nil || len(iss) != 1 || iss[0] != f.site.Issuer() {
			t.Error("issuers of the grants:", iss, err)
		}
		return nil
	})
	// A code asked for with a key needs that key.
	get("dpop_jkt", jkt).want(t, 200, "")
	get("dpop_jkt", strings.Repeat("A", 43)).want(t, 400, "invalid_grant")
	// Clients can be made to use it.
	f.change(&f.public, func(s *Settings) { s.BoundTokens = "dpop" })
	code := f.code(f.public, "redirect_uri", "https://spa.test/cb", "scope", "openid")
	f.post("/oauth/token", vals("grant_type", grantCode, "client_id", f.public.ID, "code", code, "code_verifier", verifier)).want(t, 400, "invalid_dpop_proof")
}

func TestDeviceFlow(t *testing.T) {
	f := setup(t)
	start := func() reply {
		r := f.post("/oauth/device", vals("scope", "openid orders.read"), f.auth()...)
		r.want(t, 200, "")
		return r
	}
	poll := func(d reply) reply {
		return f.post("/oauth/token", vals("grant_type", grantDevice, "device_code", str(d.J, "device_code")), f.auth()...)
	}
	set := func(what string) {
		f.do(func(tx *db.Tx) error {
			_, err := tx.Exec(f.ctx, `UPDATE device_codes SET `+what+` WHERE tenant_id = $1`, tx.Tenant)
			return err
		})
	}
	answer := func(d reply, allow bool) error {
		return f.DB.InTenant(f.ctx, f.site.Tenant.ID, func(tx *db.Tx) error {
			return f.AnswerDevice(f.ctx, tx, f.site, f.sess, strings.ToLower(str(d.J, "user_code")), allow)
		})
	}
	d := start()
	poll(d).want(t, 400, "authorization_pending")
	poll(d).want(t, 400, "slow_down")
	f.do(func(tx *db.Tx) error {
		r, err := FindDevice(f.ctx, tx, str(d.J, "user_code"))
		if err == nil && (r.Client.ID != f.client.ID || len(r.Scopes) != 2 || r.In != f.app.Name) {
			t.Errorf("%+v", r)
		}
		return err
	})
	if err := answer(d, true); err != nil {
		t.Fatal(err)
	}
	if err := answer(d, true); err != db.ErrNotFound {
		t.Error("answered twice:", err)
	}
	f.do(func(tx *db.Tx) error {
		l, err := Consents(f.ctx, tx, f.user.ID)
		if err == nil && (len(l) != 1 || l[0].ClientID != f.client.ID || len(l[0].Scopes) != 2) {
			t.Errorf("the device is not among what has access: %+v", l)
		}
		return err
	})
	set("last_poll_at = NULL")
	tok := poll(d)
	tok.want(t, 200, "")
	poll(d).want(t, 400, "invalid_grant")
	if f.userinfo(str(tok.J, "access_token")) != 401 {
		t.Error("tokens survive a replayed device code")
	}
	d = start()
	answer(d, false)
	poll(d).want(t, 400, "access_denied")
	d = start()
	set("expires_at = now() - interval '1 second'")
	poll(d).want(t, 400, "expired_token")
	if answer(d, true) != db.ErrNotFound {
		t.Error("expired code answered")
	}
}

func TestIntrospectionRevocationExchange(t *testing.T) {
	f := setup(t)
	look := func(token string, head []string) any {
		return f.post("/oauth/introspect", vals("token", token), head...).J["active"]
	}
	var second authz.App
	f.do(func(tx *db.Tx) (err error) {
		second, err = authz.SaveApp(f.ctx, tx, authz.App{Slug: "stock", Name: "Stock", Audience: "https://stock.test"})
		return err
	})
	back, backSecret := f.add(Settings{Name: "Shop API", Grants: []string{grantExchange, grantClient}, Scopes: []string{"stock.read", "orders.read", "orders.write", "admin"}, Resources: []string{"https://stock.test"}})
	f.app = second
	stock, stockSecret := f.add(Settings{Name: "Stock API", Grants: []string{grantExchange}, Scopes: []string{"stock.read"}, Resources: []string{"https://shop.test"}})
	backAuth, stockAuth := basic(back.ID, backSecret), basic(stock.ID, stockSecret)

	tok := f.redeem(f.code(f.client, "scope", "openid orders.read"))
	at := str(tok.J, "access_token")
	if look(at, backAuth) != true || look(at, stockAuth) != false || look(str(tok.J, "refresh_token"), f.auth()) != true || look(str(tok.J, "refresh_token"), backAuth) != false || look("rubbish", backAuth) != false {
		t.Error("introspection")
	}
	ex := func(auth []string, kv ...string) reply {
		return f.post("/oauth/token", vals(append([]string{"grant_type", grantExchange, "subject_token", at, "subject_token_type", tokenTypeAccess}, kv...)...), auth...)
	}
	r := ex(backAuth, "resource", "https://stock.test", "scope", "stock.read")
	r.want(t, 200, "")
	c := claimsOf(t, str(r.J, "access_token"))
	if c["sub"] != f.user.ID.String() || c["aud"] != "https://stock.test" || c["act"].(map[string]any)["sub"] != back.ID || c["scope"] != "stock.read" || str(r.J, "issued_token_type") != tokenTypeAccess || r.J["refresh_token"] != nil {
		t.Error(c)
	}
	exchanged := str(r.J, "access_token")
	if look(exchanged, stockAuth) != true {
		t.Error("exchanged token is not active")
	}
	ex(stockAuth, "scope", "stock.read").want(t, 400, "invalid_grant")                // not its token
	ex(backAuth, "resource", "https://elsewhere.test").want(t, 400, "invalid_target") // not registered
	ex(backAuth, "scope", "admin").want(t, 400, "invalid_scope")                      // the person never gave that
	ex(backAuth, "scope", "orders.write").want(t, 400, "invalid_scope")               // nor that
	ex(backAuth, "scope", "orders.read").want(t, 200, "")
	ex(f.auth(), "scope", "openid").want(t, 400, "unauthorized_client")      // grant type not allowed
	f.post("/oauth/revoke", vals("token", at), backAuth...).want(t, 200, "") // someone else's token
	if look(at, backAuth) != true {
		t.Error("another client revoked the token")
	}
	f.post("/oauth/revoke", vals("token", at), f.auth()...).want(t, 200, "")
	if look(at, backAuth) != false || f.userinfo(at) != 401 {
		t.Error("revoked token works")
	}
	f.post("/oauth/revoke", vals("token", str(tok.J, "refresh_token")), f.auth()...).want(t, 200, "")
	if look(exchanged, stockAuth) != false {
		t.Error("exchanged token outlives its grant")
	}
	// Opaque tokens behave the same.
	f.do(func(tx *db.Tx) (err error) {
		f.client.Settings.OpaqueTokens = true
		f.client, _, err = f.SaveClient(f.ctx, tx, f.client.ID, f.client.AppID, f.client.Settings, true)
		return err
	})
	at = str(f.redeem(f.code(f.client)).J, "access_token")
	if !strings.HasPrefix(at, "aga_") || f.userinfo(at) != 200 {
		t.Error("opaque token", at)
	}
	f.post("/oauth/revoke", vals("token", at), f.auth()...).want(t, 200, "")
	if f.userinfo(at) != 401 {
		t.Error("revoked opaque token works")
	}
}

func TestTenantsDoNotMix(t *testing.T) {
	f := setup(t)
	tok := f.redeem(f.code(f.client, "scope", "openid offline_access"))
	code := f.code(f.client)
	acme := f.site
	f.site = f.tenant("other")
	f.routes("other")
	if f.userinfo(str(tok.J, "access_token")) != 401 {
		t.Error("token of another tenant accepted")
	}
	f.redeem(code).want(t, 401, "invalid_client")
	f.refresh(str(tok.J, "refresh_token")).want(t, 401, "invalid_client")
	if r := f.authorize(f.client); r.Code != 400 {
		t.Error(r.Code, r.Header())
	}
	// Even a client with the same ID and secret there gets nothing.
	f.do(func(tx *db.Tx) error {
		a, err := authz.SaveApp(f.ctx, tx, authz.App{Slug: "shop", Name: "Shop", Audience: "https://shop.test"})
		if err != nil {
			return err
		}
		_, err = tx.Exec(f.ctx, `INSERT INTO clients (tenant_id, id, app_id, settings, secrets) VALUES ($1,$2,$3,$4,$5)`, tx.Tenant, f.client.ID, a.ID, f.client.Settings, f.client.Secrets)
		return err
	})
	f.redeem(code).want(t, 400, "invalid_grant")
	f.refresh(str(tok.J, "refresh_token")).want(t, 400, "invalid_grant")
	if r := f.authorize(f.client); r.Body.String() != "SIGNIN\n" {
		t.Error("session of another tenant accepted", r.Header())
	}
	f.site = acme
	f.redeem(code).want(t, 200, "") // and the attempts elsewhere did no harm
}

func TestLogout(t *testing.T) {
	f := setup(t)
	out := func(kv ...string) reply { return f.visit(f.site.Base + "/oauth/logout?" + vals(kv...).Encode()) }
	tok := f.redeem(f.code(f.client))
	hint := str(tok.J, "id_token")
	if r := out("id_token_hint", hint, "post_logout_redirect_uri", "https://evil.test/"); r.Code != 400 {
		t.Error("open redirect", r.Header())
	}
	if r := out("client_id", f.client.ID); !strings.HasPrefix(r.Body.String(), "SIGNOUT ask=client_id") || r.Header().Get("X-Forget") != "" {
		t.Error("signed out by a link", r.Body)
	}
	if r := out("id_token_hint", hint, "client_id", f.public.ID); r.Code != 400 {
		t.Error("hint of another client", r.Body)
	}
	r := out("id_token_hint", hint, "post_logout_redirect_uri", "https://shop.test/bye", "state", "s1")
	if b := r.Body.String(); r.Header().Get("X-Forget") == "" || !strings.Contains(b, `next=https://shop.test/bye?state=s1`) || !strings.Contains(b, "https://shop.test/front?iss=") {
		t.Error(r.Code, b)
	}
	if f.userinfo(str(tok.J, "access_token")) != 401 {
		t.Error("token works after sign-out")
	}
	// The application hears of it, once, with a token it can check.
	f.do(func(tx *db.Tx) error {
		rows, err := db.All[struct {
			Target  string
			Payload struct{ Sub, Sid string }
		}](f.ctx, tx, `SELECT target, payload FROM outbox WHERE tenant_id = $1 AND kind = 'logout'`, tx.Tenant)
		if err != nil || len(rows) != 1 || rows[0].Target != f.client.ID || rows[0].Payload.Sid != f.sess.ID.String() {
			t.Fatal(rows, err)
		}
		to, lt, err := f.LogoutToken(f.ctx, tx, f.site.Issuer(), rows[0].Target, rows[0].Payload.Sub, rows[0].Payload.Sid)
		var c map[string]any
		if err != nil || to != "https://127.0.0.1/back" || f.Keys.Verify(f.ctx, tx, lt, typLogout, &c) != nil || c["events"] == nil || c["nonce"] != nil || c["aud"] != f.client.ID {
			t.Error(to, lt, err)
		}
		return nil
	})
	f.login(1)
	if r := out("id_token_hint", hint); !strings.HasPrefix(r.Body.String(), "SIGNOUT ask=id_token_hint") {
		t.Error("the hint of an earlier session ended this one", r.Body)
	}
	// A hint that somebody changed is none. One whose key is gone proves nothing, but is no reason to keep the person here.
	part := strings.Split(hint, ".")
	if r := out("id_token_hint", part[0]+"."+part[1]+"."+strings.Repeat("A", len(part[2]))); r.Code != 400 {
		t.Error("a changed hint:", r.Code, r.Body)
	}
	if r := out("id_token_hint", "garbage"); r.Code != 400 {
		t.Error("garbage:", r.Code, r.Body)
	}
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE signing_keys SET state = 'revoked', retired_at = now() WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	if r := out("id_token_hint", hint); !strings.HasPrefix(r.Body.String(), "SIGNOUT ask=id_token_hint") {
		t.Error("a hint whose key is gone:", r.Code, r.Body)
	}
	if r := f.post("/oauth/logout", vals("answer", "yes"), "Cookie", "sid="+f.cookie); r.Code != 303 || r.Header().Get("X-Forget") != "" {
		t.Error("another site's form signed the person out", r.Header())
	}
	if r := f.post("/oauth/logout", vals("answer", "yes"), "X-Own", "1", "Cookie", "sid="+f.cookie); r.Header().Get("X-Forget") == "" {
		t.Error("confirmed sign-out did nothing", r.Body)
	}
	if r := out("post_logout_redirect_uri", "https://shop.test/bye", "client_id", f.client.ID); r.Code != 303 { // nobody is signed in any more
		t.Error(r.Code, r.Body)
	}
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE clients SET enabled = false WHERE tenant_id = $1 AND id = $2`, tx.Tenant, f.client.ID)
		return err
	})
	if r := out("post_logout_redirect_uri", "https://shop.test/bye", "client_id", f.client.ID); r.Code != 200 || strings.Contains(r.Body.String(), "shop.test") {
		t.Error("an application that was switched off still gets people", r.Code, r.Body)
	}
}

func TestPushedRequests(t *testing.T) {
	f := setup(t)
	f.change(&f.client, func(s *Settings) { s.RequirePAR = true })
	if r := f.authorize(f.client); r.Q.Get("error") != "invalid_request" {
		t.Error("unpushed request accepted", r.Header())
	}
	push := func(to string) reply {
		return f.post("/oauth/par", vals("response_type", "code", "scope", "openid", "code_challenge", challenge, "code_challenge_method", "S256", "redirect_uri", to), f.auth()...)
	}
	push("https://evil.test/cb").want(t, 400, "invalid_request")
	r := push("https://shop.test/cb")
	r.want(t, 201, "")
	uri := str(r.J, "request_uri")
	if r := f.authorize(f.public, "request_uri", uri); r.Code != 400 {
		t.Error("request of another client", r.Header())
	}
	// What the browser adds is ignored.
	r = f.authorize(f.client, "request_uri", uri, "redirect_uri", "https://evil.test/cb", "scope", "openid offline_access")
	if !strings.HasPrefix(r.Header().Get("Location"), "https://shop.test/cb?") {
		t.Fatal(r.Header(), r.Body)
	}
	if tok := f.redeem(r.Q.Get("code")); str(tok.J, "scope") != "openid" {
		t.Error(tok.J)
	}
	if r := f.authorize(f.client, "request_uri", uri); r.Code != 400 {
		t.Error("request used twice", r.Header())
	}
}

func TestClientRules(t *testing.T) {
	f := setup(t)
	for name, s := range map[string]Settings{
		"fragment": {Name: "x", RedirectURIs: []string{"https://a.test/#x"}}, "http": {Name: "x", RedirectURIs: []string{"http://a.test/"}}, "wildcard": {Name: "x", RedirectURIs: []string{"https://*.a.test/"}},
		"javascript": {Name: "x", RedirectURIs: []string{"javascript:alert(1)"}}, "userinfo": {Name: "x", RedirectURIs: []string{"https://a@b.test/"}}, "dots": {Name: "x", RedirectURIs: []string{"https://a.test/x/../y"}},
		"implicit": {Name: "x", Grants: []string{"implicit"}}, "password": {Name: "x", Grants: []string{"password"}}, "public machine": {Name: "x", Auth: "none", Grants: []string{grantClient}},
		"public without pkce": {Name: "x", Auth: "none", PKCEOptional: true, RedirectURIs: []string{"https://a.test/"}}, "no redirect": {Name: "x"}, "no name": {RedirectURIs: []string{"https://a.test/"}},
		"wildcard workload": {Name: "x", Auth: "private_key_jwt", Grants: []string{grantClient}, Workloads: []Workload{{JWKSURI: "https://a.test/", Audience: "a", Subject: "repo:*"}}}} {
		if err := s.check(f.Net); err == nil {
			t.Error(name, "accepted")
		}
	}
	list := []string{"http://127.0.0.1/cb", "http://[::1]:80/cb", "http://localhost/cb", "https://a.test/cb"}
	for u, ok := range map[string]bool{"http://127.0.0.1:5000/cb": true, "http://[::1]:5000/cb": true, "http://localhost:5000/cb": false, "https://a.test:5000/cb": false, "http://127.0.0.2:5000/cb": false,
		"http://127.0.0.1:5000/cb/x": false, "http://127.0.0.1:5000/cb?a=b": false, "http://127.0.0.1.evil.test/cb": false, "http://127.0.0.1:5000@evil.test/cb": false} {
		if redirectAllowed(list, u) != ok {
			t.Error(u, !ok)
		}
	}
	if m := f.visit(f.site.Base + "/.well-known/openid-configuration"); m.J["issuer"] != f.site.Base || m.J["authorization_response_iss_parameter_supported"] != true {
		t.Error(m.J)
	}
	// Deleting the application takes its clients and service accounts along.
	c, _ := f.add(Settings{Name: "Job", Grants: []string{grantClient}, Scopes: []string{"x"}})
	tok := f.redeem(f.code(f.client, "scope", "openid offline_access")) // somebody is using it
	if f.userinfo(str(tok.J, "access_token")) != 200 {
		t.Fatal("no access before")
	}
	f.do(func(tx *db.Tx) error { return f.DeleteApp(f.ctx, tx, f.app.ID) })
	if f.userinfo(str(tok.J, "access_token")) != 401 {
		t.Error("tokens of a deleted application go on working")
	}
	f.refresh(str(tok.J, "refresh_token")).want(t, 401, "invalid_client")
	f.do(func(tx *db.Tx) error {
		var n int
		err := tx.QueryRow(f.ctx, `SELECT count(*) FROM users WHERE tenant_id = $1 AND id = $2`, tx.Tenant, c.UserID).Scan(&n)
		if n != 0 {
			t.Error("service account left behind")
		}
		return err
	})
}

// Using an application keeps the session; not using anything ends it, everywhere.
func TestIdleSession(t *testing.T) {
	f := setup(t)
	idle := func(d string) {
		f.do(func(tx *db.Tx) error {
			_, err := tx.Exec(f.ctx, `UPDATE sessions SET last_seen_at = now() - $2::interval WHERE tenant_id = $1`, tx.Tenant, d)
			return err
		})
	}
	over := func() (n int) {
		f.do(func(tx *db.Tx) (err error) { n, err = session.EndOver(f.ctx, tx); return err })
		return n
	}
	first := f.redeem(f.code(f.client))
	limit := 0
	f.do(func(tx *db.Tx) error {
		return tx.QueryRow(f.ctx, `SELECT idle_seconds FROM sessions WHERE tenant_id = $1`, tx.Tenant).Scan(&limit)
	})
	idle(fmt.Sprintf("%d seconds", limit-60))
	next := f.refresh(str(first.J, "refresh_token"))
	if next.Code != 200 {
		t.Fatal(next.Code, next.J)
	}
	f.do(func(tx *db.Tx) error {
		var ago float64
		err := tx.QueryRow(f.ctx, `SELECT extract(epoch FROM now() - last_seen_at)::float8 FROM sessions WHERE tenant_id = $1`, tx.Tenant).Scan(&ago)
		if ago > 5 {
			t.Error("a refresh does not count as use:", ago)
		}
		return err
	})
	if n := over(); n != 0 {
		t.Error("ended although in use:", n)
	}
	idle(fmt.Sprintf("%d seconds", limit+60))
	if r := f.refresh(str(next.J, "refresh_token")); r.Code != 400 || str(r.J, "error") != "invalid_grant" {
		t.Error("the refresh token outlives the session:", r.Code, r.J)
	}
	if n := over(); n != 1 {
		t.Fatal("ended:", n)
	}
	f.do(func(tx *db.Tx) error {
		n, err := db.Column[int](f.ctx, tx, `SELECT count(*)::int FROM outbox WHERE tenant_id = $1 AND kind = 'logout'`, tx.Tenant)
		if len(n) != 1 || n[0] != 1 {
			t.Error("the application was not told:", n)
		}
		return err
	})
	if n := over(); n != 0 {
		t.Error("ended twice")
	}
}

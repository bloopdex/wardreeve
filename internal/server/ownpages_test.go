package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/mail"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/ops"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

type m = map[string]any

const (
	base     = "http://localhost:8080/t/shop"
	appPages = "http://localhost:3000"
	good     = "correct horse battery staple"
	verifier = "0123456789012345678901234567890123456789012345678"
)

// shop is a tenant with an application that signs people in on its own pages.
type shop struct {
	*testing.T
	*App
	ctx, owner     context.Context // of the system, and of the owner, who may give every scope
	site           oauth.Site
	app            authz.App
	client, secret string
	token          string // of the application itself
	browser        m
}

func newShop(t *testing.T, change func(*tenant.Settings)) *shop {
	a := setup(t)
	s := &shop{T: t, App: a, ctx: authz.AsSystem(audit.WithOrigin(t.Context(), "", "192.0.2.7", "Test")), browser: m{"ip": "198.51.100.7", "user_agent": "Test Browser", "device": strings.Repeat("d", 30)}}
	in := ops.NewTenant{Slug: "shop", Name: "Shop"}
	in.Owner.Username, in.Owner.Email = "olga", "olga@shop.test"
	ten, err := ops.CreateTenant(s.ctx, a.OAuth, a.Site, in)
	if err != nil {
		t.Fatal(err)
	}
	s.site = a.Site(ten.Tenant)
	s.in(func(tx *db.Tx) error {
		set := ten.Settings
		set.Login.SignUp = true
		set.Password.MinLength = 8
		if change != nil {
			change(&set)
		}
		if err := tenant.Update(s.ctx, tx, "Shop", set); err != nil {
			return err
		}
		u, err := directory.FindLogin(s.ctx, tx, "olga")
		if err != nil {
			return err
		}
		u.Status = "active"
		if u, err = s.OAuth.Authn.Dir.UpdateUser(s.ctx, tx, u); err != nil {
			return err
		}
		s.owner = audit.WithOrigin(t.Context(), "user:"+u.ID.String(), "192.0.2.7", "Test")
		s.app, err = authz.SaveApp(s.ctx, tx, authz.App{Slug: "store", Name: "Store"})
		return err
	})
	s.client, s.secret = s.newClient(oauth.Settings{Name: "Store", Trusted: true, Grants: []string{"authorization_code", "refresh_token", "client_credentials"}, LinkURI: appPages + "/link", LoginOrigins: []string{appPages},
		URI: appPages, RedirectURIs: []string{appPages + "/provider"}, Scopes: []string{"openid", "profile", "offline_access", "account", "account.manage", "login"}})
	s.token = s.own(s.client, s.secret, "login")
	return s
}

func (s *shop) in(fn func(*db.Tx) error) {
	s.Helper()
	if err := s.DB.InTenant(s.ctx, s.site.Tenant.ID, fn); err != nil {
		s.Fatal(err)
	}
}

func (s *shop) newClient(set oauth.Settings) (id, secret string) {
	s.Helper()
	s.in(func(tx *db.Tx) error {
		c, x, err := s.OAuth.SaveClient(s.owner, tx, "", s.app.ID, set, true)
		id, secret = c.ID, x
		return err
	})
	return id, secret
}

func (s *shop) person(name string) (u directory.User) {
	s.Helper()
	s.in(func(tx *db.Tx) (err error) {
		email := name + "@shop.test"
		if u, err = s.OAuth.Authn.Dir.CreateUser(s.ctx, tx, directory.User{Username: name, Email: &email, EmailVerified: true}); err != nil {
			return err
		}
		return s.OAuth.Authn.SetPassword(s.ctx, tx, u, good, false)
	})
	return u
}

type reply struct {
	status int
	body   m
	raw    string
	header http.Header
}

func (r reply) str(k string) string { v, _ := r.body[k].(string); return v }
func (r reply) list(k string) (out []string) {
	v, _ := r.body[k].([]any)
	for _, x := range v {
		if t, ok := x.(string); ok {
			out = append(out, t)
		}
	}
	return out
}

func (s *shop) do(r *http.Request) reply {
	r.RemoteAddr = "192.0.2.1:1234"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	out := reply{status: w.Code, raw: w.Body.String(), header: w.Header()}
	json.Unmarshal(w.Body.Bytes(), &out.body)
	return out
}

func (s *shop) form(client, secret string, v url.Values) reply {
	r := httptest.NewRequest("POST", base+"/oauth/token", strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(client, secret)
	return s.do(r)
}

func (s *shop) own(client, secret, scope string) string {
	s.Helper()
	out := s.form(client, secret, url.Values{"grant_type": {"client_credentials"}, "scope": {scope}})
	if out.status != 200 {
		s.Fatal(out.raw)
	}
	return out.str("access_token")
}

func (s *shop) api(token, method, path string, body any) reply {
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(method, base+"/api/v1"+path, bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+token)
	return s.do(r)
}

func (s *shop) with(body m) m {
	out := m{"browser": s.browser}
	for k, v := range body {
		out[k] = v
	}
	return out
}

// send posts for the browser and expects success.
func (s *shop) send(path string, body m) reply {
	s.Helper()
	out := s.api(s.token, "POST", path, s.with(body))
	if out.status >= 300 {
		s.Fatalf("%s: %d %s", path, out.status, out.raw)
	}
	return out
}

func (s *shop) refused(path string, body m, status int, code string) {
	s.Helper()
	if out := s.api(s.token, "POST", path, s.with(body)); out.status != status || out.str("code") != code {
		s.Errorf("%s: %d %s, not %d %s", path, out.status, out.raw, status, code)
	}
}

// wanted is what every sign-in asks for, and more.
func wanted(more m) m {
	h := sha256.Sum256([]byte(verifier))
	out := m{"scope": "openid profile offline_access account account.manage", "code_challenge": base64.RawURLEncoding.EncodeToString(h[:]), "nonce": "n1"}
	for k, v := range more {
		out[k] = v
	}
	return out
}

func (s *shop) step(r reply, step string, methods ...string) reply {
	s.Helper()
	if r.str("step") != step || !slices.Equal(r.list("methods"), methods) {
		s.Fatalf("%s, not %s %v", r.raw, step, methods)
	}
	return r
}

// tokens redeems the code of a finished sign-in.
func (s *shop) tokens(r reply) reply {
	s.Helper()
	if r.str("step") != "done" || r.str("code") == "" {
		s.Fatal("not finished: ", r.raw)
	}
	out := s.form(s.client, s.secret, url.Values{"grant_type": {"authorization_code"}, "code": {r.str("code")}, "code_verifier": {verifier}})
	if out.status != 200 {
		s.Fatal(out.raw)
	}
	return out
}

func (s *shop) redeem(r reply) (access string, claims m) {
	s.Helper()
	out := s.tokens(r)
	raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(out.str("id_token"), ".")[1])
	json.Unmarshal(raw, &claims)
	if claims["nonce"] != "n1" {
		s.Error("the ID token lacks the nonce:", claims)
	}
	return out.str("access_token"), claims
}

func (s *shop) password(name string, more m) reply {
	s.Helper()
	return s.send("/login/answer", m{"flow": s.send("/login", wanted(more)).str("flow"), "method": "password", "login": name, "password": good})
}

// mail returns the messages that wait, oldest first.
func (s *shop) mail() (out []mail.Message) {
	s.Helper()
	s.in(func(tx *db.Tx) error {
		rows, err := db.All[struct {
			ID      uuid.UUID
			Payload []byte
		}](s.ctx, tx, `SELECT id, payload FROM outbox WHERE tenant_id = $1 AND kind = 'email' ORDER BY created_at`, tx.Tenant)
		for _, r := range rows {
			x, err := mail.Unseal(s.ctx, s.Box, tx.Tenant, r.ID, r.Payload)
			if err != nil {
				return err
			}
			out = append(out, x)
		}
		return err
	})
	return out
}

// link is the token of the last link in a mail, which must lead to the application.
func (s *shop) link() string {
	s.Helper()
	all := s.mail()
	x := regexp.MustCompile(`(\S+)\?token=(\S+)`).FindStringSubmatch(all[len(all)-1].Body)
	if x == nil || x[1] != appPages+"/link" {
		s.Fatal("no link to the application in ", all[len(all)-1])
	}
	return x[2]
}

func TestOwnPagesPassword(t *testing.T) {
	s := newShop(t, nil)
	s.person("ann")
	at := s.step(s.send("/login", wanted(nil)), "identify", "password", "passkey")
	flow := at.str("flow")
	if at.body["sign_up"] != true || at.body["user"] != nil {
		t.Error("the first step:", at.raw)
	}
	s.refused("/login/answer", m{"flow": flow, "method": "password", "login": "ann", "password": "wrong"}, 400, "wrong")
	s.refused("/login/answer", m{"flow": flow, "method": "password", "login": "nobody", "password": "wrong"}, 400, "wrong")
	s.refused("/login/answer", m{"flow": flow, "method": "magic"}, 400, "invalid")
	done := s.send("/login/answer", m{"flow": flow, "method": "password", "login": "ann", "password": good})
	access, _ := s.redeem(done)
	s.refused("/login/step", m{"flow": flow}, 400, "login_expired") // it counts once

	// A code that is used twice may be stolen: nobody keeps what it bought.
	if out := s.form(s.client, s.secret, url.Values{"grant_type": {"authorization_code"}, "code": {done.str("code")}, "code_verifier": {verifier}}); out.str("error") != "invalid_grant" {
		t.Error("the code works again:", out.raw)
	}
	if out := s.api(access, "GET", "/me", nil); out.status != 401 {
		t.Error("tokens from a code that was used twice still work")
	}

	access, id := s.redeem(s.password("ann", nil))
	list := s.api(access, "GET", "/me/sessions", nil)
	if !strings.Contains(list.raw, `"ip":"198.51.100.7"`) || !strings.Contains(list.raw, "Test Browser") {
		t.Error("the session does not name the browser:", list.raw)
	}

	// Signing out ends the session, for a client that took part in it.
	other, x := s.newClient(oauth.Settings{Name: "Other", Trusted: true, Grants: []string{"authorization_code", "client_credentials"}, RedirectURIs: []string{appPages}, Scopes: []string{"openid", "login"}})
	theirs := s.own(other, x, "login")
	s.api(theirs, "POST", "/login/end", m{"session": id["sid"]})
	if out := s.api(access, "GET", "/me", nil); out.status != 200 {
		t.Fatal("another client ended the session")
	}
	s.send("/login/end", m{"session": id["sid"]})
	if out := s.api(access, "GET", "/me", nil); out.status != 401 {
		t.Error("the session goes on:", out.raw)
	}

	// Neither another client nor the hosted pages can go on with a sign-in.
	flow = s.send("/login", wanted(nil)).str("flow")
	if out := s.api(theirs, "POST", "/login/answer", m{"flow": flow, "method": "password", "login": "ann", "password": good}); out.str("code") != "login_expired" {
		t.Error("another client goes on:", out.raw)
	}
	name := "flow_" + s.site.Tenant.ID.String()[24:]
	for _, v := range []string{flow, s.client + ":" + flow} {
		if w := get(s.App, base+"/login", func(r *http.Request) { r.Header.Set("Cookie", name+"="+v) }); w.Code != 400 {
			t.Errorf("the hosted pages go on with %q: %d", v, w.Code)
		}
	}
	// The key itself is no cookie: it counts as none at all.
	if r := (&http.Request{Header: http.Header{"Cookie": {name + "=" + authn.OwnKey(s.client, flow)}}}); len(r.Cookies()) != 0 {
		t.Error("a cookie can carry the key", r.Cookies())
	}

	// The record names the application, the browser, and where the request really came from.
	s.in(func(tx *db.Tx) error {
		rows, err := audit.List(s.ctx, tx, audit.Filter{Type: "login.failed", Limit: 10, Personal: true})
		if err != nil || len(rows) != 2 {
			t.Fatal(rows, err)
		}
		raw, _ := json.Marshal(rows[0].Personal)
		if rows[0].Actor != "client:"+s.client || !strings.Contains(string(raw), "198.51.100.7") || !strings.Contains(strings.ReplaceAll(string(raw), " ", ""), `"via":"192.0.2.1"`) {
			t.Errorf("%+v %s", rows[0], raw)
		}
		return nil
	})
}

// An application that names another browser with every guess gets no more of them.
func TestOwnPagesLimits(t *testing.T) {
	s := newShop(t, nil)
	s.person("ann")
	for n := range 100 {
		s.browser = m{"ip": fmt.Sprintf("198.51.%d.7", n), "user_agent": fmt.Sprint("Browser ", n), "device": fmt.Sprintf("%030d", n)}
		out := s.api(s.token, "POST", "/login/answer", s.with(m{"flow": s.send("/login", wanted(nil)).str("flow"), "method": "password", "login": "ann", "password": "not her password"}))
		if out.status == 429 {
			if out.str("code") != "too_many_attempts" || out.header.Get("Retry-After") == "" {
				t.Error("does not say how long to wait:", out.raw)
			}
			return
		}
		if out.str("code") != "wrong" {
			t.Fatal(out.raw)
		}
	}
	t.Error("a hundred guesses at one account")
}

func TestOwnPagesAreForTheOrganizationsOwn(t *testing.T) {
	s := newShop(t, nil)
	s.person("ann")
	for name, set := range map[string]oauth.Settings{
		"public":      {Name: "x", Auth: "none", Trusted: true, Scopes: []string{"openid", "login"}},
		"not trusted": {Name: "x", Scopes: []string{"openid", "login"}, Grants: []string{"authorization_code", "client_credentials"}},
		"no service":  {Name: "x", Trusted: true, Scopes: []string{"openid", "login"}, Grants: []string{"authorization_code"}},
		"manage":      {Name: "x", Scopes: []string{"openid", "account.manage"}},
		"link":        {Name: "x", Trusted: true, Scopes: []string{"openid"}, LinkURI: "https://x.test/link"},
		"origins":     {Name: "x", Trusted: true, Scopes: []string{"openid"}, LoginOrigins: []string{"https://x.test"}},
		"path":        {Name: "x", Trusted: true, Scopes: []string{"openid", "account.manage"}, LoginOrigins: []string{"https://x.test/"}},
	} {
		set.RedirectURIs = []string{appPages}
		s.in(func(tx *db.Tx) error {
			if _, _, err := s.OAuth.SaveClient(s.ctx, tx, "", s.app.ID, set, true); err == nil {
				t.Errorf("wrong settings were accepted: %s", name)
			}
			return nil
		})
	}

	// Someone who runs the application, but does not own the tenant, cannot give the scopes, nor touch such a client.
	boss := s.person("boss")
	s.in(func(tx *db.Tx) error {
		return s.OAuth.Authz.Assign(s.ctx, tx, authz.Assignment{Role: "app_admin", Scope: authz.Ref{Type: "application", ID: s.app.ID.String()}, Subject: authz.Node{Ref: authz.Ref{Type: "user", ID: boss.ID.String()}}})
	})
	as := audit.WithOrigin(t.Context(), "user:"+boss.ID.String(), "", "")
	for _, x := range []string{"openid", "login", "account.manage"} {
		s.DB.InTenant(s.ctx, s.site.Tenant.ID, func(tx *db.Tx) error {
			set := oauth.Settings{Name: "x", Trusted: true, RedirectURIs: []string{appPages}, Scopes: []string{"openid", x}}
			if x == "login" {
				set.Grants = []string{"authorization_code", "client_credentials"}
			}
			if _, _, err := s.OAuth.SaveClient(as, tx, "", s.app.ID, set, true); (err == nil) != (x == "openid") {
				t.Errorf("%s: %v", x, err)
			}
			if _, err := s.OAuth.RotateSecret(as, tx, s.client, 0); err == nil {
				t.Error("they made a new secret")
			}
			return db.ErrNotFound // nothing of this stays
		})
	}

	// A person's token is not the application's, whatever it asked for.
	access, _ := s.redeem(s.password("ann", m{"scope": "openid account login"}))
	if out := s.api(access, "POST", "/login", s.with(wanted(nil))); out.status != 403 {
		t.Error("a person's token begins sign-ins:", out.raw)
	}
	if out := s.api("nothing", "POST", "/login", s.with(wanted(nil))); out.status != 401 {
		t.Error("anybody begins sign-ins:", out.raw)
	}
	s.refused("/login", m{"scope": "openid"}, 400, "invalid_request") // without PKCE
	raw, _ := json.Marshal(s.with(wanted(nil)))
	page := httptest.NewRequest("POST", base+"/api/v1/login", bytes.NewReader(raw))
	page.Header.Set("Authorization", "Bearer "+s.token)
	page.Header.Set("Origin", appPages)
	if out := s.do(page); out.str("code") != "not_for_browsers" {
		t.Error("a page holds the token of the application:", out.raw)
	}

	// Someone who may not use the application gets no code, and no session stays behind.
	s.in(func(tx *db.Tx) error {
		s.app.Settings.RequireAssignment = true
		_, err := authz.SaveApp(s.ctx, tx, s.app)
		return err
	})
	s.refused("/login/answer", m{"flow": s.send("/login", wanted(nil)).str("flow"), "method": "password", "login": "ann", "password": good}, 400, "access_denied")
	s.in(func(tx *db.Tx) (err error) {
		n, err := db.Column[int](s.ctx, tx, `SELECT count(*)::int FROM sessions WHERE tenant_id = $1 AND revoked_at IS NULL`, tx.Tenant)
		if err == nil && n[0] != 1 { // the first one
			t.Error("sessions left:", n)
		}
		return err
	})
}

func TestOwnPagesAccount(t *testing.T) {
	s := newShop(t, nil)
	s.person("ann")
	access, _ := s.redeem(s.password("ann", nil))
	ok := func(method, path string, body any) reply {
		t.Helper()
		out := s.api(access, method, path, body)
		if out.status >= 300 {
			t.Fatalf("%s %s: %d %s", method, path, out.status, out.raw)
		}
		return out
	}

	// A passkey made on the application's page counts; on any other page it does not.
	key := &testkit.Authenticator{Origin: "http://localhost:9999", RPID: "localhost", UV: true}
	start := ok("POST", "/me/passkeys/options", m{})
	if out := s.api(access, "POST", "/me/passkeys", m{"ceremony": start.str("ceremony"), "response": json.RawMessage(key.Register(start.body["options"]))}); out.str("code") != "wrong" {
		t.Error("a passkey from elsewhere was accepted:", out.raw)
	}
	key.Origin = appPages
	start = ok("POST", "/me/passkeys/options", m{})
	if codes := ok("POST", "/me/passkeys", m{"ceremony": start.str("ceremony"), "name": "Laptop", "response": json.RawMessage(key.Register(start.body["options"]))}); len(codes.list("recovery_codes")) != 10 {
		t.Error("no recovery codes:", codes.raw)
	}

	// From now on the password alone is not enough, neither to sign in nor to change anything.
	if out := s.api(access, "PUT", "/me/password", m{"password": "another good password"}); out.str("code") != "step_up_required" {
		t.Error("changed without the second factor:", out.raw)
	}
	at := s.step(s.password("ann", nil), "second", "passkey", "recovery")
	flow := at.str("flow")
	if user, _ := at.body["user"].(m); user["username"] != "ann" {
		t.Error("the step does not say who it is about:", at.raw)
	}
	sign := func(flow, origin string) m {
		key.Origin = origin
		opts := s.send("/login/prepare", m{"flow": flow, "method": "passkey"}).body["options"]
		return m{"flow": flow, "method": "passkey", "response": json.RawMessage(key.Sign(opts))}
	}
	s.refused("/login/answer", sign(flow, "https://store.evil.test"), 400, "wrong") // a copy of the page
	s.refused("/login/answer", sign(flow, "http://localhost:8080"), 400, "wrong")   // not even our own
	tokens := s.tokens(s.send("/login/answer", sign(flow, appPages)))
	access = tokens.str("access_token")

	// The security mail names the browser that the application serves.
	r := httptest.NewRequest("PUT", base+"/api/v1/me/password", strings.NewReader(`{"password":"another good password"}`))
	r.Header.Set("Authorization", "Bearer "+access)
	r.Header.Set("X-Browser-IP", "198.51.100.9")
	if out := s.do(r); out.status != 204 {
		t.Fatal(out.raw)
	}
	if all := s.mail(); !strings.Contains(all[len(all)-1].Body, "198.51.100.9") {
		t.Error(all[len(all)-1].Body)
	}

	// They can let somebody act for them from the application's page too.
	s.person("bob")
	lend := m{"delegatee": "bob", "actions": []string{"read"}, "object_type": "docs.document", "object_id": "1", "expires_at": time.Now().Add(time.Hour)}
	ok("POST", "/me/delegations", lend)

	// An hour after the sign-in the person has to confirm that it is them. That keeps the session.
	s.in(func(tx *db.Tx) error {
		_, err := tx.Exec(s.ctx, `UPDATE grants SET auth_time = now() - interval '2 hours' WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	tokens = s.form(s.client, s.secret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.str("refresh_token")}})
	if out := s.api(tokens.str("access_token"), "POST", "/me/delegations", lend); out.str("code") != "step_up_required" {
		t.Error("lent long after the sign-in:", out.raw)
	}
	access = tokens.str("access_token")
	if out := s.api(access, "PUT", "/me/password", m{"password": good}); out.str("code") != "step_up_required" || !strings.Contains(out.raw, "reauthenticate") {
		t.Error("changed long after the sign-in:", out.raw)
	}
	old := s.step(s.send("/login", wanted(m{"access_token": access})), "identify", "password", "passkey")
	if user, _ := old.body["user"].(m); user["username"] != "ann" {
		t.Error("the step-up does not know who it is about:", old.raw)
	}
	before := ok("GET", "/me/sessions", nil)
	access, _ = s.redeem(s.send("/login/answer", sign(old.str("flow"), appPages)))
	if after := ok("GET", "/me/sessions", nil); len(after.body["items"].([]any)) != len(before.body["items"].([]any)) {
		t.Error("confirming made another session:", after.raw)
	}
	ok("PUT", "/me/password", m{"password": good})
	s.refused("/login", wanted(m{"access_token": s.token}), 400, "invalid") // not of a person

	// The scope admin is not enough, making API tokens stays with the account page, and trust can be taken back.
	admin, x := s.newClient(oauth.Settings{Name: "Admin", Trusted: true, Grants: []string{"client_credentials"}, Scopes: []string{"admin"}})
	if out := s.api(s.own(admin, x, "admin"), "PUT", "/me/password", m{"password": good}); out.str("code") != "browser_only" {
		t.Error("the scope admin changes how to sign in:", out.raw)
	}
	if out := s.api(access, "POST", "/me/tokens", m{"name": "x", "scopes": []string{"admin"}, "days": 1}); out.status != 403 {
		t.Error("the application makes API tokens:", out.raw)
	}
	s.in(func(tx *db.Tx) error {
		_, err := tx.Exec(s.ctx, `UPDATE clients SET settings = settings - 'trusted' WHERE tenant_id = $1 AND id = $2`, tx.Tenant, s.client)
		return err
	})
	if out := s.api(access, "PUT", "/me/password", m{"password": good}); out.str("code") != "browser_only" {
		t.Error("a client that is not trusted any more:", out.raw)
	}
	if out := s.api(access, "POST", "/me/delegations", lend); out.str("code") != "browser_only" {
		t.Error("a client that is not trusted any more lends:", out.raw)
	}
	s.refused("/login", wanted(nil), 403, "insufficient_scope")
}

func TestOwnPagesRegisterAndRecover(t *testing.T) {
	s := newShop(t, nil)
	s.send("/login/register", m{"username": "ben", "email": "ben@shop.test", "name": "Ben", "password": good})
	token := s.link()
	if out := s.send("/login/link", m{"token": token}); out.str("purpose") != "signup" || out.body["login"] != nil {
		t.Error("looking at the link:", out.raw)
	}
	out := s.send("/login/link", wanted(m{"token": token, "open": true}))
	login, _ := out.body["login"].(m)
	if out.str("done") == "" || login["step"] != "identify" {
		t.Fatal(out.raw)
	}
	s.refused("/login/answer", m{"flow": login["flow"], "method": "password", "login": "ben", "password": "not the password"}, 400, "wrong")
	s.redeem(s.send("/login/answer", m{"flow": login["flow"], "method": "password", "login": "ben", "password": good}))
	s.refused("/login/link", wanted(m{"token": token, "open": true}), 400, "invalid")

	// The answer does not tell who has an account.
	n := len(s.mail())
	s.send("/login/recover", m{"login": "nobody@shop.test"})
	if len(s.mail()) != n {
		t.Error("a mail to nobody")
	}
	s.send("/login/recover", m{"login": "ben"})
	out = s.send("/login/link", wanted(m{"token": s.link(), "open": true}))
	login, _ = out.body["login"].(m)
	if login["step"] != "password" || login["kind"] != "recover" || login["min_password"] != 8.0 {
		t.Fatal(out.raw)
	}
	flow := login["flow"]
	s.refused("/login/answer", m{"flow": flow, "method": "new_password", "password": "short"}, 400, "invalid")
	at := s.step(s.send("/login/answer", m{"flow": flow, "method": "new_password", "password": "a new good password"}), "identify", "password", "passkey")
	s.refused("/login/answer", m{"flow": at.str("flow"), "method": "password", "login": "ben", "password": good}, 400, "wrong")
	s.redeem(s.send("/login/answer", m{"flow": at.str("flow"), "method": "password", "login": "ben", "password": "a new good password"}))

	// Without an application in the request, the tenant's main application gets people.
	s.in(func(tx *db.Tx) error {
		t, err := tenant.Get(s.ctx, tx)
		if err != nil {
			return err
		}
		t.Settings.Login.Application = s.client
		if err := tenant.Update(s.ctx, tx, t.Name, t.Settings); err != nil {
			return err
		}
		email := "eva@shop.test"
		u, err := s.OAuth.Authn.Dir.CreateUser(s.ctx, tx, directory.User{Username: "eva", Email: &email, Status: "invited"})
		if err != nil {
			return err
		}
		_, err = s.OAuth.Authn.Invite(s.ctx, tx, s.site.Site, u)
		return err
	})
	if out := s.send("/login/link", m{"token": s.link()}); out.str("purpose") != "invite" {
		t.Error(out.raw)
	}
}

func TestOwnPagesSecondFactor(t *testing.T) {
	s := newShop(t, func(set *tenant.Settings) { set.Login.MFA, set.Login.EmailCode = "all", true })
	s.person("ann")
	flow := s.step(s.send("/login", wanted(nil)), "identify", "password", "passkey", "email").str("flow")
	s.step(s.send("/login/answer", m{"flow": flow, "method": "password", "login": "ann", "password": good}), "enroll", "enroll_passkey", "enroll_totp")
	if out := s.send("/login/prepare", m{"flow": flow, "method": "enroll_totp"}); out.str("key") == "" || !strings.HasPrefix(out.str("uri"), "otpauth://") || out.str("qr") == "" {
		t.Error(out.raw)
	}
	s.refused("/login/answer", m{"flow": flow, "method": "enroll_totp", "code": "000000"}, 400, "wrong")
	key := &testkit.Authenticator{Origin: appPages, RPID: "localhost", UV: true}
	opts := s.send("/login/prepare", m{"flow": flow, "method": "enroll_passkey"}).body["options"]
	done := s.send("/login/answer", m{"flow": flow, "method": "enroll_passkey", "name": "Phone", "response": json.RawMessage(key.Register(opts))})
	if len(done.list("recovery_codes")) != 10 {
		t.Error("no recovery codes:", done.raw)
	}
	s.redeem(done)

	// A code by mail is a first factor only.
	flow = s.send("/login", wanted(nil)).str("flow")
	s.send("/login/prepare", m{"flow": flow, "method": "email", "login": "ann"})
	all := s.mail()
	code := regexp.MustCompile(`\d{8}`).FindString(all[len(all)-1].Body)
	s.step(s.send("/login/answer", m{"flow": flow, "method": "email", "code": code}), "second", "passkey", "recovery")
	s.redeem(s.send("/login/answer", m{"flow": flow, "method": "recovery", "code": done.list("recovery_codes")[0]}))
}

// idp is an OpenID provider that signs in whomever subject names.
func idp(t *testing.T, nonce, subject *string) string {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(m{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/auth", "token_endpoint": srv.URL + "/token", "jwks_uri": srv.URL + "/keys"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "1", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		b, _ := json.Marshal(m{"iss": srv.URL, "aud": "wardreeve", "sub": *subject, "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": *nonce, "preferred_username": *subject, "email": *subject + "@idp.test"})
		sg, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: "1"}}, nil)
		o, _ := sg.Sign(b)
		tok, _ := o.CompactSerialize()
		json.NewEncoder(w).Encode(m{"access_token": "x", "id_token": tok, "token_type": "Bearer"})
	})
	return srv.URL
}

func TestOwnPagesProvider(t *testing.T) {
	s := newShop(t, nil)
	s.person("ann")
	var nonce string
	subject := "zoe"
	issuer := idp(t, &nonce, &subject)
	s.in(func(tx *db.Tx) error {
		_, err := s.Fed.Save(s.owner, tx, federation.Connection{Slug: "corp", Kind: "oidc", Name: "Corp", Enabled: true, Settings: federation.Settings{Issuer: issuer, ClientID: "wardreeve", Domains: []string{"idp.test"}}}, nil)
		return err
	})
	// away sends the browser to the provider and back, and returns what arrives at the application.
	away := func(location string) map[string]string {
		t.Helper()
		u, err := url.Parse(location)
		if err != nil || !strings.HasPrefix(location, issuer+"/auth?") {
			t.Fatal(location, err)
		}
		q := u.Query()
		nonce = q.Get("nonce")
		back := q.Get("redirect_uri")
		if back != base+"/login/callback/corp" {
			t.Fatal("the provider answers to ", back)
		}
		back += "?code=c&extra=1&state=" + url.QueryEscape(q.Get("state"))
		w := get(s.App, back)
		to, _ := url.Parse(w.Header().Get("Location"))
		if w.Code != 303 || !strings.HasPrefix(to.String(), appPages+"/provider?") || to.Query().Has("extra") {
			t.Fatal(w.Code, to)
		}
		if w := get(s.App, back); w.Code != 400 {
			t.Error("the same answer again:", w.Code)
		}
		out := map[string]string{}
		for k := range to.Query() {
			out[k] = to.Query().Get(k)
		}
		return out
	}
	at := s.step(s.send("/login", wanted(nil)), "identify", "password", "passkey", "provider")
	flow := at.str("flow")
	if !strings.Contains(at.raw, `"slug":"corp"`) {
		t.Error(at.raw)
	}
	s.refused("/login/prepare", m{"flow": flow, "method": "provider", "provider": "corp", "return_to": "https://evil.test/"}, 400, "invalid_request")
	if out := s.send("/login/prepare", m{"flow": flow, "method": "provider", "login": "ann@shop.test", "return_to": appPages + "/provider"}); out.str("location") != "" {
		t.Error("a provider for a domain that nobody speaks for:", out.raw)
	}
	q := away(s.send("/login/prepare", m{"flow": flow, "method": "provider", "login": "zoe@idp.test", "return_to": appPages + "/provider"}).str("location"))
	// In a browser with another sign-in, the answer counts for nothing.
	s.refused("/login/answer", m{"flow": s.send("/login", wanted(nil)).str("flow"), "method": "provider", "query": q}, 400, "login_expired")
	s.redeem(s.send("/login/answer", m{"flow": flow, "method": "provider", "query": q}))

	// A provider that sends the browser on to another one does not get what that one answers (mix-up): the code came to
	// the address of other, and would be redeemed at corp.
	s.in(func(tx *db.Tx) error {
		_, err := s.Fed.Save(s.owner, tx, federation.Connection{Slug: "other", Kind: "oidc", Name: "Other", Enabled: true, Settings: federation.Settings{Issuer: idp(t, &nonce, &subject), ClientID: "wardreeve"}}, nil)
		return err
	})
	begun, _ := url.Parse(s.send("/login/prepare", m{"flow": s.send("/login", wanted(nil)).str("flow"), "method": "provider", "provider": "corp", "return_to": appPages + "/provider"}).str("location"))
	if w := get(s.App, base+"/login/callback/other?code=stolen&state="+url.QueryEscape(begun.Query().Get("state"))); w.Code != 400 || w.Header().Get("Location") != "" {
		t.Error("the answer of one provider was passed on for another:", w.Code, w.Header().Get("Location"))
	}

	// Connecting an account elsewhere to one's own.
	access, mine := s.redeem(s.password("ann", nil))
	subject = "ann-elsewhere"
	start := s.api(access, "POST", "/me/identities", m{"provider": "corp", "return_to": appPages + "/provider"})
	if start.status != 200 {
		t.Fatal(start.raw)
	}
	if out := s.api(s.token, "POST", "/login/answer", m{"flow": start.str("flow"), "method": "password", "password": good}); out.str("code") != "login_expired" {
		t.Error("connecting an account became a sign-in:", out.raw)
	}
	start = s.api(access, "POST", "/me/identities", m{"provider": "corp", "return_to": appPages + "/provider"})
	s.step(s.send("/login/answer", m{"flow": start.str("flow"), "method": "provider", "query": away(start.str("location"))}), "linked")
	if out := s.api(access, "GET", "/me/identities", nil); !strings.Contains(out.raw, "ann-elsewhere") {
		t.Error(out.raw)
	}
	flow = s.send("/login", wanted(nil)).str("flow")
	q = away(s.send("/login/prepare", m{"flow": flow, "method": "provider", "provider": "corp", "return_to": appPages + "/provider"}).str("location"))
	if _, id := s.redeem(s.send("/login/answer", m{"flow": flow, "method": "provider", "query": q})); id["sub"] != mine["sub"] {
		t.Error("the connected account signs in somebody else")
	}
}

func TestPasskeysOfOtherDomains(t *testing.T) {
	s := newShop(t, nil)
	if w := get(s.App, base+"/.well-known/webauthn"); w.Code != 404 {
		t.Error("a shared host speaks for all its tenants:", w.Code)
	}
	if w := get(s.App, "http://"+strings.Split(base, "/")[2]+"/.well-known/change-password"); w.Code != 404 {
		t.Error(w.Code)
	}
	s.in(func(tx *db.Tx) error {
		_, err := tx.Exec(s.ctx, `INSERT INTO tenant_domains (host, tenant_id, token, verified_at) VALUES ('id.shop.test', $1, 'x', now())`, tx.Tenant)
		return err
	})
	if w := get(s.App, "http://id.shop.test/.well-known/webauthn"); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"origins":["`+appPages+`"]}` {
		t.Error(w.Code, w.Body)
	}
	if w := get(s.App, "http://id.shop.test/.well-known/change-password"); w.Code != 302 || w.Header().Get("Location") != "http://id.shop.test/account/#signin" {
		t.Error(w.Code, w.Header())
	}
	var ten tenant.Tenant
	for host, want := range map[string]string{"id.shop.test": "id.shop.test", "id.shop.test:8080": "id.shop.test"} {
		if at := s.at(ten, "http://"+host, ""); at.PasskeyDomain() != want {
			t.Error(host, at.PasskeyDomain())
		}
	}
	ten.Settings.Login.PasskeyDomain = "shop.test"
	for host, want := range map[string]string{"id.shop.test:8080": "shop.test", "evilshop.test": "evilshop.test"} {
		if at := s.at(ten, "http://"+host, ""); at.PasskeyDomain() != want {
			t.Error(host, at.PasskeyDomain())
		}
	}
}

// IDs of objects and clients can hold a slash. In an address it is written %2F, and stays part of the ID.
func TestSlashInAnID(t *testing.T) {
	s := newShop(t, nil)
	id, secret := s.newClient(oauth.Settings{Name: "Job", Grants: []string{"client_credentials"}, Scopes: []string{"authz.write"}})
	token := s.own(id, secret, "authz.write")
	for _, object := range []string{"plain", "a%2Fb", "a%2Fb%2F", "%2Fa"} {
		if r := s.api(token, "DELETE", "/applications/store/objects/document/"+object, nil); r.status != 200 && r.status != 204 {
			t.Error(object, r.status, r.raw)
		}
	}
	if r := s.api(token, "DELETE", "/applications/store/objects/document/a/b", nil); r.status != 404 {
		t.Error("two parts are not one ID", r.status)
	}
}

package oauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/bloopdex/wardreeve/internal/db"
)

// Settings that would weaken a client are refused when they are saved, not when they are used.
func TestClientSettingsRefused(t *testing.T) {
	f := setup(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	public := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k"}}}
	private := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, KeyID: "k"}}}
	good := func() Settings { return Settings{Name: "x", RedirectURIs: []string{"https://a.test/cb"}} }
	for name, c := range map[string]struct {
		change func(*Settings)
		says   string
	}{
		"method":            {func(s *Settings) { s.Auth = "client_secret_jwt" }, "token_endpoint_auth_method"},
		"scope":             {func(s *Settings) { s.Scopes = []string{"a b"} }, "scope"},
		"long name":         {func(s *Settings) { s.Name = strings.Repeat("x", 101) }, "name"},
		"private logout":    {func(s *Settings) { s.BackchannelURI = "https://10.0.0.1/" }, ""},
		"private keys":      {func(s *Settings) { s.JWKSURI = "http://169.254.169.254/keys" }, ""},
		"logo":              {func(s *Settings) { s.LogoURI = "javascript:alert(1)" }, "https"},
		"plain logout":      {func(s *Settings) { s.FrontchannelURI = "http://a.test/" }, "https"},
		"no keys":           {func(s *Settings) { s.Auth = "private_key_jwt" }, "jwks"},
		"no name in cert":   {func(s *Settings) { s.Auth = "tls_client_auth" }, "tls_client_auth"},
		"two names in cert": {func(s *Settings) { s.Auth, s.TLSSubject, s.TLSSAN = "tls_client_auth", "CN=a", "a" }, "either"},
		"no certificate":    {func(s *Settings) { s.Auth = "self_signed_tls_client_auth" }, "x5c"},
		"secret key":        {func(s *Settings) { s.Auth, s.JWKS = "private_key_jwt", private }, "public keys"},
		"kept refresh":      {func(s *Settings) { s.Auth, s.KeepRefresh = "none", true }, "rotated"},
		"binding":           {func(s *Settings) { s.BoundTokens = "cookie" }, "bound_tokens"},
		"no signature":      {func(s *Settings) { s.IDTokenAlg = "none" }, "signing"},
		"shared signature":  {func(s *Settings) { s.AccessTokenAlg = "HS256" }, "signing"},
		"aal":               {func(s *Settings) { s.MinAAL = 3 }, "min_aal"},
		"eternal access":    {func(s *Settings) { s.AccessMinutes = 1441 }, "access_token_minutes"},
		"negative idle":     {func(s *Settings) { s.RefreshIdleHours = -1 }, "refresh_idle_hours"},
		"eternal refresh":   {func(s *Settings) { s.RefreshMaxDays = 3651 }, "refresh_max_days"},
	} {
		s := good()
		c.change(&s)
		if err := s.check(f.Net); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Error(name, err)
		}
	}
	for name, change := range map[string]func(*Settings){
		"plain": func(*Settings) {}, "key": func(s *Settings) { s.Auth, s.JWKS = "private_key_jwt", public }, "subject": func(s *Settings) { s.Auth, s.TLSSubject = "tls_client_auth", "CN=a" }} {
		s := good()
		change(&s)
		if err := s.check(f.Net); err != nil || s.IDTokenAlg != "RS256" || s.AccessTokenAlg != "ES256" || len(s.Scopes) != 3 {
			t.Error(name, err, s)
		}
	}
}

// Switching a client off ends what it holds and everything it could still ask for.
func TestDisabledClient(t *testing.T) {
	f := setup(t)
	tok := f.redeem(f.code(f.client, "scope", "openid offline_access"))
	dev := f.post("/oauth/device", vals("scope", "openid"), f.auth()...)
	pushed := f.post("/oauth/par", vals("response_type", "code", "scope", "openid", "code_challenge", challenge, "code_challenge_method", "S256", "redirect_uri", "https://shop.test/cb"), f.auth()...)
	pushed.want(t, 201, "")
	enable := func(on bool) {
		f.do(func(tx *db.Tx) error {
			_, _, err := f.SaveClient(f.ctx, tx, f.client.ID, f.app.ID, f.client.Settings, on)
			return err
		})
	}
	enable(false)
	f.refresh(str(tok.J, "refresh_token")).want(t, 401, "invalid_client")
	if f.userinfo(str(tok.J, "access_token")) != 401 {
		t.Error("its access tokens go on working")
	}
	if r := f.authorize(f.client); r.Code != 400 || r.Q.Get("code") != "" {
		t.Error("it can ask for a sign-in", r.Code)
	}
	if r := f.authorize(f.client, "request_uri", str(pushed.J, "request_uri")); r.Code != 400 || r.Q.Get("code") != "" {
		t.Error("what it pushed before is answered", r.Code, r.Header())
	}
	f.do(func(tx *db.Tx) error {
		if _, err := FindDevice(f.ctx, tx, str(dev.J, "user_code")); err != db.ErrNotFound {
			t.Error("its device waits on", err)
		}
		if a, _, err := f.LogoutToken(f.ctx, tx, f.site.Issuer(), f.client.ID, "x", "y"); a != "" || err != nil {
			t.Error("it is told of sign-outs", a, err)
		}
		return nil
	})
	enable(true)
	f.refresh(str(tok.J, "refresh_token")).want(t, 400, "invalid_grant") // on again does not revive them
	// A client of one application is not reached through another.
	if err := f.DB.InTenant(f.ctx, f.site.Tenant.ID, func(tx *db.Tx) error {
		_, _, err := f.SaveClient(f.ctx, tx, f.client.ID, uuid.New(), f.client.Settings, true)
		return err
	}); err != db.ErrNotFound {
		t.Error("changed through another application:", err)
	}
}

func TestSecretsRunOut(t *testing.T) {
	f := setup(t)
	old := f.auth()
	used := func() (at *time.Time) {
		f.do(func(tx *db.Tx) error { c, err := GetClient(f.ctx, tx, f.client.ID); at = c.LastUsedAt; return err })
		return at
	}
	f.post("/oauth/introspect", vals("token", "x"), "Authorization", "Basic eDp5").want(t, 401, "invalid_client")
	f.post("/oauth/introspect", vals("token", "x"), basic(f.client.ID, "wrong")...).want(t, 401, "invalid_client")
	if at := used(); at != nil {
		t.Error("used by somebody who could not prove it:", at)
	}
	f.post("/oauth/introspect", vals("token", "x"), old...).want(t, 200, "")
	if at := used(); at == nil || time.Since(*at) > time.Minute {
		t.Error("the use is not recorded:", at)
	}
	f.do(func(tx *db.Tx) error { _, err := f.RotateSecret(f.ctx, tx, f.client.ID, time.Hour); return err })
	f.post("/oauth/introspect", vals("token", "x"), old...).want(t, 200, "")
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE clients SET secrets = (SELECT jsonb_agg(CASE WHEN s->>'expires_at' IS NULL THEN s ELSE jsonb_set(s, '{expires_at}', '"2020-01-01T00:00:00Z"') END) FROM jsonb_array_elements(secrets) s) WHERE tenant_id = $1 AND id = $2`, tx.Tenant, f.client.ID)
		return err
	})
	f.post("/oauth/introspect", vals("token", "x"), old...).want(t, 401, "invalid_client")
	if err := f.DB.InTenant(f.ctx, f.site.Tenant.ID, func(tx *db.Tx) error {
		_, err := f.RotateSecret(f.ctx, tx, f.public.ID, 0)
		return err
	}); err == nil {
		t.Error("a public client got a secret")
	}
}

// What clients may not ask for, each with the error the standard names.
func TestTokenRequestsRefused(t *testing.T) {
	f := setup(t)
	type head = []string
	job, jobSecret := f.add(Settings{Name: "Job", Auth: "client_secret_basic", Grants: []string{grantClient, grantExchange}, Scopes: []string{"openid", "orders.read"}})
	auth := basic(job.ID, jobSecret)
	me := f.redeem(f.code(f.client))
	at := str(me.J, "access_token")
	exchange := func(kv ...string) url.Values {
		v := vals("grant_type", grantExchange, "subject_token", at, "subject_token_type", tokenTypeAccess)
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	for name, c := range map[string]struct {
		path   string
		form   url.Values
		head   head
		status int
		code   string
	}{
		"unknown grant":        {"token", vals("grant_type", "password"), f.auth(), 400, "unsupported_grant_type"},
		"grant not registered": {"token", vals("grant_type", grantClient), f.auth(), 400, "unauthorized_client"},
		"device not allowed":   {"device", vals("scope", "openid"), auth, 400, "unauthorized_client"},
		"scope of a person":    {"token", vals("grant_type", grantClient, "scope", "openid"), auth, 400, "invalid_scope"},
		"foreign resource":     {"token", vals("grant_type", grantClient, "resource", "https://other.test"), auth, 400, "invalid_target"},
		"two resources":        {"token", url.Values{"grant_type": {grantClient}, "resource": {"https://shop.test", "https://shop.test"}}, auth, 400, "invalid_target"},
		"twice":                {"token", url.Values{"grant_type": {grantClient, grantClient}}, auth, 400, "invalid_request"},
		"changed resource":     {"token", vals("grant_type", grantCode, "code", f.code(f.client), "redirect_uri", "https://shop.test/cb", "code_verifier", verifier, "resource", "https://other.test"), f.auth(), 400, "invalid_target"},
		"bearer":               {"token", vals("grant_type", grantClient, "client_id", job.ID), head{"Authorization", "Bearer x"}, 401, "invalid_client"},
		"assertion type":       {"token", vals("grant_type", grantClient, "client_id", job.ID, "client_assertion", "x", "client_assertion_type", "saml"), nil, 401, "invalid_client"},
		"nobody":               {"token", vals("grant_type", grantClient), nil, 401, "invalid_client"},
		"foreign device code":  {"token", vals("grant_type", grantDevice, "device_code", "x"), f.auth(), 400, "invalid_grant"},
		"not an access token":  {"token", exchange("subject_token_type", "urn:ietf:params:oauth:token-type:id_token"), auth, 400, "invalid_request"},
		"wants an ID token":    {"token", exchange("requested_token_type", "urn:ietf:params:oauth:token-type:id_token"), auth, 400, "invalid_request"},
		"names an actor":       {"token", exchange("actor_token", at), auth, 400, "invalid_request"},
		"broken subject":       {"token", exchange("subject_token", at+"x"), auth, 400, "invalid_grant"},
		"empty revocation":     {"revoke", vals("token", ""), f.auth(), 400, "invalid_request"},
		"two proofs":           {"token", vals("grant_type", grantClient), append(head{"DPoP", "a", "DPoP", "b"}, auth...), 400, "invalid_dpop_proof"},
		"no proof at all":      {"token", vals("grant_type", grantClient), append(head{"DPoP", "a"}, auth...), 400, "invalid_dpop_proof"},
	} {
		if r := f.post("/oauth/"+c.path, c.form, c.head...); r.Code != c.status || str(r.J, "error") != c.code {
			t.Error(name, r.Code, r.Body)
		}
	}
	// A proof signed as something else is none.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	plain := signed(t, key, "JWT", map[string]any{"jti": uuid.NewString(), "htm": "POST", "htu": f.site.Base + "/oauth/token", "iat": time.Now().Unix()})
	f.post("/oauth/token", vals("grant_type", grantClient), append(head{"DPoP", plain}, auth...)...).want(t, 400, "invalid_dpop_proof")

	// A device code of one client is no use to another.
	dev := f.post("/oauth/device", vals("scope", "openid"), f.auth()...)
	tv, tvSecret := f.add(Settings{Name: "TV", Grants: []string{grantDevice}})
	f.post("/oauth/token", vals("grant_type", grantDevice, "device_code", str(dev.J, "device_code")), basic(tv.ID, tvSecret)...).want(t, 400, "invalid_grant")

	// Userinfo is for tokens of people who signed in with openid.
	own := f.post("/oauth/token", vals("grant_type", grantClient), auth...)
	if own.want(t, 200, ""); f.userinfo(str(own.J, "access_token")) == 200 {
		t.Error("userinfo for a token without openid")
	}
}

func TestDeviceNeedsTheLevel(t *testing.T) {
	f := setup(t)
	f.change(&f.client, func(s *Settings) { s.MinAAL = 2 })
	answer := func() error {
		d := f.post("/oauth/device", vals("scope", "openid"), f.auth()...)
		return f.DB.InTenant(f.ctx, f.site.Tenant.ID, func(tx *db.Tx) error {
			return f.AnswerDevice(f.ctx, tx, f.site, f.sess, str(d.J, "user_code"), true)
		})
	}
	if err := answer(); err == nil {
		t.Error("a password alone let a device in")
	}
	f.login(2)
	if err := answer(); err != nil {
		t.Error(err)
	}
}

// A key named in the address of the sign-in, and the key that pushed the request, are the same.
func TestPushedKey(t *testing.T) {
	f := setup(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	push := func(kv ...string) reply {
		v := vals("response_type", "code", "scope", "openid", "code_challenge", challenge, "code_challenge_method", "S256", "redirect_uri", "https://shop.test/cb")
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return f.post("/oauth/par", v, append([]string{"DPoP", proof(t, key, "POST", f.site.Base+"/oauth/par", "", nil)}, f.auth()...)...)
	}
	push("dpop_jkt", "short").want(t, 400, "invalid_request")
	push("dpop_jkt", strings.Repeat("A", 43)).want(t, 400, "invalid_dpop_proof")
	r := push()
	r.want(t, 201, "")
	code := f.authorize(f.client, "request_uri", str(r.J, "request_uri")).Q.Get("code")
	if code == "" {
		t.Fatal("no code")
	}
	f.redeem(code).want(t, 400, "invalid_grant") // stolen: without the key
}

// Another site may post a sign-in request, but the answer never depends on that post.
func TestPostedByAnotherSite(t *testing.T) {
	f := setup(t)
	v := vals("client_id", f.client.ID, "redirect_uri", "https://shop.test/cb", "response_type", "code", "scope", "openid", "code_challenge", challenge, "code_challenge_method", "S256", "answer", "allow")
	r := httptest.NewRequest("POST", f.site.Base+"/oauth/authorize", strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if w := f.send(r); w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), f.site.Base+"/oauth/authorize?") {
		t.Error(w.Code, w.Header())
	}
	f.visit(f.site.Base + "/oauth/authorize?" + v.Encode()) // "answer" in an address answers nothing
	if r := f.authorize(f.client, "state", strings.Repeat("s", 2049)); r.Q.Get("error") != "invalid_request" {
		t.Error("an oversized parameter was accepted", r.Header())
	}
}

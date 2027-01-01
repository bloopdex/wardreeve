package oauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/go-jose/go-jose/v4"
)

// The database goes away before every single query of a request for tokens. A code or refresh token gives at most one
// answer, "used twice" is said only when everything has ended, and nothing that ended comes back.
func TestEveryQueryForTokensMayBeTheLast(t *testing.T) {
	f := setup(t)
	scope := []string{"scope", "openid email offline_access"}
	var r reply
	var code, old string
	answer := func() error {
		if r.Code >= 500 {
			return errors.New("no answer")
		}
		return nil
	}
	mute := func(what string, n int) { // a failure tells nothing
		if r.Code >= 400 && (r.J["access_token"] != nil || r.J["refresh_token"] != nil || r.J["id_token"] != nil) {
			t.Errorf("%s cut before query %d: %d with tokens", what, n, r.Code)
		}
	}

	code = f.code(f.client, scope...)
	testkit.Cut(t, f.DB, func() error { r = f.redeem(code); return answer() }, func(n int, err error) {
		mute("code", n)
		if err == nil {
			r.want(t, 200, "")
		} else if r = f.redeem(code); r.Code != 200 {
			t.Errorf("after the cut before query %d the code is lost: %d %v", n, r.Code, r.J)
		}
		first := r
		f.redeem(code).want(t, 400, "invalid_grant")
		if f.refresh(str(first.J, "refresh_token")).Code == 200 {
			t.Errorf("cut before query %d: the code was used twice, and its tokens live", n)
		}
		code = f.code(f.client, scope...)
	})

	fresh := func() { old = str(f.redeem(f.code(f.client, scope...)).J, "refresh_token") }
	fresh()
	testkit.Cut(t, f.DB, func() error { r = f.refresh(old); return answer() }, func(n int, err error) {
		mute("refresh", n)
		if err == nil {
			r.want(t, 200, "")
		} else if r = f.refresh(old); r.Code != 200 {
			t.Errorf("after the cut before query %d the token is lost: %d %v", n, r.Code, r.J)
		}
		fresh()
	})

	// Somebody uses a token that was used before: when that is answered, all that came of it has ended.
	var last string
	steal := func() {
		fresh()
		last = str(f.refresh(str(f.refresh(old).J, "refresh_token")).J, "refresh_token")
	}
	steal()
	testkit.Cut(t, f.DB, func() error { r = f.refresh(old); return answer() }, func(n int, err error) {
		mute("theft", n)
		if err == nil {
			r.want(t, 400, "invalid_grant")
			if r := f.refresh(last); r.Code == 200 {
				t.Errorf("theft cut before query %d was answered, and the tokens live", n)
			}
		} else if r := f.refresh(old); r.Code == 200 {
			t.Errorf("after the cut before query %d an old token works", n)
		}
		steal()
	})

	// What ended with the session stays ended, whichever query fails.
	online := f.redeem(f.code(f.client))
	f.do(func(tx *db.Tx) error { return session.End(f.ctx, tx, "test", f.sess.ID) })
	for what, ask := range map[string]func() reply{
		"refresh": func() reply { return f.refresh(str(online.J, "refresh_token")) },
		"introspection": func() reply {
			return f.post("/oauth/introspect", vals("token", str(online.J, "access_token")), f.auth()...)
		},
	} {
		testkit.Cut(t, f.DB, func() error { r = ask(); return answer() }, func(n int, err error) {
			if r.J["access_token"] != nil || r.J["active"] == true {
				t.Errorf("%s of an ended session cut before query %d: %v", what, n, r.J)
			}
		})
	}
}

// A database that is away says nothing about a token or a client. Called invalid, a token is thrown away by the
// application, and the person is asked to sign in again although everything is in order.
func TestABrokenDatabaseRefusesNobody(t *testing.T) {
	f := setup(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwt, _ := f.add(Settings{Name: "Service", Auth: "private_key_jwt", JWKS: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k1", Algorithm: "ES256", Use: "sig"}}}, Grants: []string{grantClient}, Scopes: []string{"orders.read"}})
	tok := f.redeem(f.code(f.client))
	access, hint := str(tok.J, "access_token"), str(tok.J, "id_token")
	var r reply
	for _, x := range []struct {
		what string
		ask  func() reply
	}{
		{"introspection", func() reply { return f.post("/oauth/introspect", vals("token", access), f.auth()...) }},
		{"userinfo", func() reply { return f.post("/oauth/userinfo", vals("access_token", access)) }},
		{"an assertion", func() reply {
			now := time.Now().Unix()
			s := signed(t, key, "JWT", map[string]any{"iss": jwt.ID, "sub": jwt.ID, "aud": f.site.Issuer(), "jti": secret.Token(), "iat": now, "exp": now + 60})
			return f.post("/oauth/token", vals("grant_type", grantClient, "client_assertion_type", assertionType, "client_assertion", s))
		}},
		{"a hint", func() reply { // the last one: it ends the session
			return f.visit(f.site.Base + "/oauth/logout?" + vals("id_token_hint", hint, "client_id", f.client.ID).Encode())
		}},
	} {
		testkit.Cut(t, f.DB, func() error {
			if r = x.ask(); r.Code >= 500 {
				return errors.New("no answer")
			}
			return nil
		}, func(n int, _ error) {
			if r.Code >= 400 && r.Code < 500 || r.J["active"] == false {
				t.Errorf("%s cut before query %d: %d %s", x.what, n, r.Code, r.Body)
			}
		})
	}
}

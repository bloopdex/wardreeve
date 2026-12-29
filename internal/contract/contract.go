// Package contract is a stand-in for a server that behaves well and badly in every way that a client
// library must cope with. All libraries, whatever their language, are tested against the same cases.
package contract

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type m = map[string]any

// Cases is what a library's tests go through. A case that is not OK must end in an error.
type Cases struct {
	Audience     string `json:"audience"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`

	Verify    []Token `json:"verify"`     // access tokens; every refusal says that the token is not valid, except Unavailable
	SignedOut []Token `json:"signed_out"` // back-channel logout tokens
	Finish    []Login `json:"finish"`
	Calls     []Call  `json:"calls"`
}

type Token struct {
	Name        string `json:"name"`
	Issuer      string `json:"issuer"`
	Token       string `json:"token"`
	OK          bool   `json:"ok"`
	Unavailable bool   `json:"unavailable"` // the error is about the server, not about the token
	Subject     string `json:"subject"`
	Session     string `json:"session"`
}

type Login struct {
	Name   string `json:"name"`
	Issuer string `json:"issuer"`
	Login  struct {
		State    string `json:"state"`
		Nonce    string `json:"nonce"`
		Verifier string `json:"verifier"`
		Redirect string `json:"redirect"`
		Strong   bool   `json:"strong"`
		After    int64  `json:"after"` // seconds; 0: does not matter
	} `json:"login"`
	Query string `json:"query"`
	OK    bool   `json:"ok"`
	Code  string `json:"code"` // of the OAuth error, if it is one
}

// Call is one use of a client with the ID and secret above, or with the agent if there is one.
type Call struct {
	Name     string `json:"name"`
	Issuer   string `json:"issuer"`
	Agent    string `json:"agent"`
	Do       string `json:"do"` // "check": two questions; "post": POST /api/v1/things; "delete": DELETE /api/v1/things/1
	OK       bool   `json:"ok"`
	Status   int    `json:"status"` // of the error, if the server answered
	Code     string `json:"code"`
	Requests int    `json:"requests"` // that the API must have received, each with the X-Request-Id "caller-1": GET issuer + "/count"
	Events   int    `json:"events"`   // that the application must hear of; the last one has the ID of the error's request
}

const (
	aud    = "https://api.test"
	id     = "client-1"
	secret = "s:cret/+%"
	sub    = "01890000-0000-7000-8000-000000000001"
	sid    = "01890000-0000-7000-8000-000000000002"
)

// Server is the stand-in.
type Server struct {
	http.Handler
	Cases Cases

	mu    sync.Mutex
	count map[string]int // API requests by issuer
}

// New makes a server that will be reached at base.
func New(base string) *Server {
	s := &Server{count: map[string]int{}}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	stranger, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rs, _ := rsa.GenerateKey(rand.Reader, 2048)
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &ec.PublicKey, KeyID: "ec", Algorithm: "ES256", Use: "sig"}, {Key: &rs.PublicKey, KeyID: "rs", Algorithm: "RS256", Use: "sig"}}}
	now := time.Now().Unix()

	sign := func(alg jose.SignatureAlgorithm, key any, head, claims m) string {
		o := &jose.SignerOptions{ExtraHeaders: map[jose.HeaderKey]any{}}
		for k, v := range head {
			o.ExtraHeaders[jose.HeaderKey(k)] = v
		}
		g, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, o)
		if err != nil {
			panic(err)
		}
		b, _ := json.Marshal(claims)
		j, err := g.Sign(b)
		if err != nil {
			panic(err)
		}
		t, _ := j.CompactSerialize()
		return t
	}
	raw := func(head, claims m) string {
		h, _ := json.Marshal(head)
		c, _ := json.Marshal(claims)
		return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c) + "."
	}
	with := func(base, more m) m {
		c := maps.Clone(base)
		for k, v := range more {
			if c[k] = v; v == nil {
				delete(c, k)
			}
		}
		return c
	}
	n := 0
	issuer := func(kind string) string { n++; return fmt.Sprintf("%s/%s/%d", base, kind, n) }

	// ------------------------------------------------------------ access tokens
	access := func(name string, ok bool, token func(claims m) string) {
		iss := issuer("ok")
		s.Cases.Verify = append(s.Cases.Verify, Token{Name: name, Issuer: iss, OK: ok, Subject: sub,
			Token: token(m{"iss": iss, "sub": sub, "aud": aud, "client_id": "web", "scope": "openid profile", "iat": now, "exp": now + 300, "jti": "1"})})
	}
	at := m{"typ": "at+jwt", "kid": "ec"}
	change := func(name string, ok bool, more m) {
		access(name, ok, func(c m) string { return sign(jose.ES256, ec, at, with(c, more)) })
	}
	change("good", true, nil)
	access("good, RS256", true, func(c m) string { return sign(jose.RS256, rs, m{"typ": "at+jwt", "kid": "rs"}, c) })
	access("good, long type", true, func(c m) string { return sign(jose.ES256, ec, m{"typ": "application/at+jwt", "kid": "ec"}, c) })
	change("just expired, within the tolerance for clocks", true, m{"exp": now - 5})
	change("expired", false, m{"exp": now - 60})
	change("no expiry", false, m{"exp": nil})
	change("from the future", false, m{"iat": now + 300, "exp": now + 600})
	change("another audience", false, m{"aud": "https://other.test"})
	change("no audience", false, m{"aud": nil})
	change("another issuer", false, m{"iss": base + "/ok/0"})
	change("no subject", false, m{"sub": nil})
	change("bound to a key", false, m{"cnf": m{"jkt": "x"}})
	access("an ID token", false, func(c m) string { return sign(jose.ES256, ec, m{"typ": "JWT", "kid": "ec"}, c) })
	access("no type", false, func(c m) string { return sign(jose.ES256, ec, m{"kid": "ec"}, c) })
	access("a stranger's key", false, func(c m) string { return sign(jose.ES256, stranger, at, c) })
	access("an unknown key", false, func(c m) string { return sign(jose.ES256, stranger, m{"typ": "at+jwt", "kid": "who"}, c) })
	access("no key ID", false, func(c m) string { return sign(jose.ES256, ec, m{"typ": "at+jwt"}, c) })
	access("unsigned", false, func(c m) string { return raw(m{"alg": "none", "typ": "at+jwt", "kid": "ec"}, c) })
	access("signed with the public key as a password", false, func(c m) string {
		p, _ := ec.PublicKey.Bytes()
		return sign(jose.HS256, p, at, c)
	})
	access("an algorithm that is not the key's", false, func(c m) string {
		t := sign(jose.RS256, rs, m{"typ": "at+jwt", "kid": "ec"}, c)
		return t
	})
	access("an extension that must be understood", false, func(c m) string {
		return sign(jose.ES256, ec, m{"typ": "at+jwt", "kid": "ec", "crit": []string{"x"}, "x": 1}, c)
	})
	access("changed", false, func(c m) string {
		p := strings.Split(sign(jose.ES256, ec, at, c), ".")
		b, _ := json.Marshal(with(c, m{"sub": "someone-else"}))
		return p[0] + "." + base64.RawURLEncoding.EncodeToString(b) + "." + p[2]
	})
	access("cut", false, func(c m) string { t := sign(jose.ES256, ec, at, c); return t[:len(t)-10] })
	access("nonsense", false, func(m) string { return "nonsense" })
	access("nothing", false, func(m) string { return "" })
	away := issuer("away")
	s.Cases.Verify = append(s.Cases.Verify, Token{Name: "the keys cannot be fetched", Issuer: away, Unavailable: true,
		Token: sign(jose.ES256, ec, at, m{"iss": away, "sub": sub, "aud": aud, "iat": now, "exp": now + 300})})

	// ------------------------------------------------------------ logout tokens
	out := func(name string, ok bool, typ string, more m, session, subject string) {
		iss := issuer("ok")
		c := with(m{"iss": iss, "sub": sub, "sid": sid, "aud": id, "iat": now, "exp": now + 120, "jti": "1", "events": m{"http://schemas.openid.net/event/backchannel-logout": m{}}}, more)
		s.Cases.SignedOut = append(s.Cases.SignedOut, Token{Name: name, Issuer: iss, Token: sign(jose.ES256, ec, m{"typ": typ, "kid": "ec"}, c), OK: ok, Session: session, Subject: subject})
	}
	out("good", true, "logout+jwt", nil, sid, sub)
	out("every session", true, "logout+jwt", m{"sid": nil}, "", sub)
	out("nobody", false, "logout+jwt", m{"sid": nil, "sub": nil}, "", "")
	out("an ID token", false, "JWT", nil, "", "")
	out("a nonce", false, "logout+jwt", m{"nonce": "n"}, "", "")
	out("no event", false, "logout+jwt", m{"events": m{}}, "", "")
	out("for another client", false, "logout+jwt", m{"aud": "client-2"}, "", "")
	out("expired", false, "logout+jwt", m{"exp": now - 60}, "", "")

	// ------------------------------------------------------------ sign-in
	type grant struct{ idToken, userinfo string }
	grants := map[string]grant{} // by code
	login := func(name string, ok bool, claims m, change func(l *Login, q url.Values, g *grant)) {
		iss := issuer("ok")
		l := Login{Name: name, Issuer: iss, OK: ok}
		l.Login.State, l.Login.Nonce, l.Login.Verifier, l.Login.Redirect = "state", "nonce", strings.Repeat("v", 43), "https://app.test/callback"
		q := url.Values{"code": {fmt.Sprint("code-", n)}, "state": {"state"}, "iss": {iss}}
		g := grant{sign(jose.ES256, ec, m{"typ": "JWT", "kid": "ec"}, with(m{"iss": iss, "sub": sub, "aud": id, "sid": sid, "nonce": "nonce", "iat": now, "exp": now + 600, "auth_time": now - 1000, "acr": "aal1", "amr": []string{"pwd"}}, claims)),
			`{"sub":"` + sub + `","preferred_username":"ulf","name":"Ulf Ü","email":"ulf@example.com","email_verified":true,"groups":["staff"]}`}
		if change != nil {
			change(&l, q, &g)
		}
		grants[q.Get("code")] = g
		l.Query = q.Encode()
		s.Cases.Finish = append(s.Cases.Finish, l)
	}
	login("good", true, nil, nil)
	login("two factors", true, m{"acr": "aal2"}, func(l *Login, _ url.Values, _ *grant) { l.Login.Strong = true })
	login("one factor instead of two", false, nil, func(l *Login, _ url.Values, _ *grant) { l.Login.Strong = true })
	login("signed in again", true, m{"auth_time": now}, func(l *Login, _ url.Values, _ *grant) { l.Login.After = now - 5 })
	login("not signed in again", false, nil, func(l *Login, _ url.Values, _ *grant) { l.Login.After = now - 5 })
	login("no time of the sign-in", false, m{"auth_time": nil}, func(l *Login, _ url.Values, _ *grant) { l.Login.After = now - 5 })
	login("another state", false, nil, func(_ *Login, q url.Values, _ *grant) { q.Set("state", "x") })
	login("no state", false, nil, func(_ *Login, q url.Values, _ *grant) { q.Del("state") })
	login("no state on either side", false, nil, func(l *Login, q url.Values, _ *grant) { q.Del("state"); l.Login.State = "" })
	login("another server", false, nil, func(_ *Login, q url.Values, _ *grant) { q.Set("iss", "https://evil.test") })
	login("no server", false, nil, func(_ *Login, q url.Values, _ *grant) { q.Del("iss") })
	login("refused", false, nil, func(l *Login, q url.Values, _ *grant) { q.Set("error", "access_denied"); l.Code = "access_denied" })
	login("a used code", false, nil, func(l *Login, q url.Values, _ *grant) { q.Set("code", "used"); l.Code = "invalid_grant" })
	login("another nonce", false, m{"nonce": "x"}, nil)
	login("no nonce", false, m{"nonce": nil}, nil)
	login("an ID token for another client", false, m{"aud": "client-2"}, nil)
	login("an expired ID token", false, m{"exp": now - 60}, nil)
	login("an unsigned ID token", false, nil, func(l *Login, _ url.Values, g *grant) {
		p := strings.Split(g.idToken, ".")
		g.idToken = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + p[1] + "."
	})
	login("no ID token", false, nil, func(_ *Login, _ url.Values, g *grant) { g.idToken = "" })
	login("another person's information", false, nil, func(_ *Login, _ url.Values, g *grant) { g.userinfo = `{"sub":"x"}` })
	login("no information", false, nil, func(_ *Login, _ url.Values, g *grant) { g.userinfo = "" })

	// ------------------------------------------------------------ calls
	call := func(name, kind, do string, c Call) {
		c.Name, c.Do = name, do
		if c.Issuer = issuer(kind); strings.HasPrefix(kind, "agent") {
			c.Agent, c.Issuer = c.Issuer, issuer("ok")
		}
		c.Events = max(c.Events, c.Requests)
		s.Cases.Calls = append(s.Cases.Calls, c)
	}
	call("good", "ok", "check", Call{OK: true, Requests: 1})
	call("busy twice", "busy", "check", Call{OK: true, Requests: 3})
	call("away", "away", "check", Call{Status: 503, Code: "unavailable", Requests: 3})
	call("a mistake", "wrong", "check", Call{Status: 400, Code: "invalid", Requests: 1})
	call("an error page", "broken", "check", Call{Status: 500, Requests: 1})
	call("a token that ended early", "revoked", "check", Call{OK: true, Requests: 2})
	call("a token that is never right", "never", "check", Call{Status: 401, Code: "invalid_token", Requests: 2})
	call("too few answers", "short", "check", Call{Requests: 1})
	call("an answer that is none", "nonsense", "check", Call{Requests: 1})
	call("a change is not repeated", "away", "post", Call{Status: 503, Code: "unavailable", Requests: 1})
	call("a removal is repeated", "busy", "delete", Call{OK: true, Requests: 3})
	call("an agent", "agent", "check", Call{OK: true, Requests: 0, Events: 1})
	call("an agent that is away", "agent-away", "check", Call{Status: 503, Code: "unavailable", Requests: 0, Events: 3})

	s.Cases.Audience, s.Cases.ClientID, s.Cases.ClientSecret = aud, id, secret

	// ------------------------------------------------------------ the server
	answer := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	tokens := map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /cases", func(w http.ResponseWriter, r *http.Request) { answer(w, 200, s.Cases) })
	mux.HandleFunc("GET /{kind}/{n}/count", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		fmt.Fprint(w, s.count[r.PathValue("n")])
	})
	mux.HandleFunc("GET /{kind}/{n}/oauth/jwks", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("kind") == "away" {
			answer(w, 503, m{})
			return
		}
		answer(w, 200, set)
	})
	mux.HandleFunc("POST /{kind}/{n}/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		user, pass, _ := r.BasicAuth() // RFC 6749 §2.3.1: both are form-encoded first
		user, _ = url.QueryUnescape(user)
		if pass, _ = url.QueryUnescape(pass); user != id || pass != secret {
			answer(w, 401, m{"error": "invalid_client", "error_description": "The client is unknown."})
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		n := r.PathValue("n")
		switch r.PostFormValue("grant_type") {
		case "client_credentials":
			tokens[n]++
			answer(w, 200, m{"access_token": fmt.Sprint("t", tokens[n]), "token_type": "Bearer", "expires_in": 300, "scope": r.PostFormValue("scope")})
		case "authorization_code":
			g, ok := grants[r.PostFormValue("code")]
			if r.PostFormValue("code") == "used" || !ok || r.PostFormValue("code_verifier") != strings.Repeat("v", 43) || r.PostFormValue("redirect_uri") != "https://app.test/callback" {
				answer(w, 400, m{"error": "invalid_grant", "error_description": "The code is not valid."})
				return
			}
			t := m{"access_token": r.PostFormValue("code"), "token_type": "Bearer", "expires_in": 300, "scope": "openid"}
			if g.idToken != "" {
				t["id_token"] = g.idToken
			}
			answer(w, 200, t)
		default:
			answer(w, 400, m{"error": "unsupported_grant_type", "error_description": "x"})
		}
	})
	mux.HandleFunc("GET /{kind}/{n}/oauth/userinfo", func(w http.ResponseWriter, r *http.Request) {
		g := grants[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		if g.userinfo == "" {
			answer(w, 500, m{})
			return
		}
		io.WriteString(w, g.userinfo)
	})
	mux.HandleFunc("/{kind}/{n}/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		n, kind := r.PathValue("n"), r.PathValue("kind")
		s.mu.Lock()
		s.count[n]++
		c := s.count[n]
		if r.Header.Get("X-Request-Id") != "caller-1" {
			s.count[n] = -1000
		}
		s.mu.Unlock()
		w.Header().Set("X-Request-Id", fmt.Sprint("answer-", c))
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		problem := func(status int, code string) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(m{"type": "about:blank", "title": "x", "status": status, "code": code, "detail": "Not now."})
		}
		if strings.HasPrefix(kind, "agent") {
			if token != "agent-token" {
				problem(403, "wrong_agent_token") // the application's own token has no business here
				return
			}
		} else if !strings.HasPrefix(token, "t") {
			problem(403, "wrong_token")
			return
		}
		switch {
		case kind == "away" || kind == "agent-away" || kind == "busy" && c < 3:
			problem(503, "unavailable")
			return
		case kind == "wrong":
			problem(400, "invalid")
			return
		case kind == "never" || kind == "revoked" && token == "t1":
			problem(401, "invalid_token")
			return
		case kind == "broken":
			w.WriteHeader(500)
			io.WriteString(w, "<html>oh</html>")
			return
		case kind == "nonsense":
			io.WriteString(w, "<html>oh</html>")
			return
		}
		w.Header().Set("X-Authz-Revision", "rev-1")
		if !strings.HasSuffix(r.URL.Path, "/check") {
			w.WriteHeader(204)
			return
		}
		var in struct{ Requests []json.RawMessage }
		json.NewDecoder(r.Body).Decode(&in)
		ds := []m{}
		for range in.Requests {
			ds = append(ds, m{"allowed": true, "result": "allow", "reason": "permitted", "revision": "rev-1", "policy_version": 1})
		}
		if kind == "short" {
			ds = ds[1:]
		}
		answer(w, 200, m{"decisions": ds})
	})
	s.Handler = mux
	return s
}

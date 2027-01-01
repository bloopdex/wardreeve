// Package contract is a stand-in for a server that behaves well and badly in every way that a client
// library must cope with. All libraries, whatever their language, are tested against the same cases.
package contract

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"reflect"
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
	Own       []Own   `json:"own"`
	Calls     []Call  `json:"calls"`
	Webhooks  []Hook  `json:"webhooks"`
	Visible   []View  `json:"visible"`
	Lists     []List  `json:"lists"`
}

// List is an answer of list-objects, and an object of the type docs.document with everything it lies in. Want is "yes",
// "no" or "ask", if only check can tell.
type List struct {
	Name   string           `json:"name"`
	List   map[string]any   `json:"list"`
	Object map[string]any   `json:"object"`
	Inside []map[string]any `json:"inside"`
	Want   string           `json:"want"`
}

// View is a record that somebody may read, and what the obligations of the decision leave of it. One that is not OK must
// end in an error.
type View struct {
	Name     string         `json:"name"`
	Decision map[string]any `json:"decision"`
	Record   map[string]any `json:"record"`
	Want     map[string]any `json:"want"`
	OK       bool           `json:"ok"`
}

// Own is a sign-in on the application's own pages, with the browser at 198.51.100.7, "Test Browser", whose person reads Japanese ("ja"):
// begin (strong or not), answer the step identify with the username ulf and the password, and read the
// person's account with their token.
type Own struct {
	Name     string `json:"name"`
	Issuer   string `json:"issuer"`
	Strong   bool   `json:"strong"`
	Password string `json:"password"`
	OK       bool   `json:"ok"`
	Code     string `json:"code"` // of the server's refusal, if it is one
}

// Hook is a message to a webhook. A good one gives an event of the type user.created.
type Hook struct {
	Name    string            `json:"name"`
	Secret  string            `json:"secret"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	OK      bool              `json:"ok"`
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
	Do       string `json:"do"` // "check": two questions; "post": POST /api/v1/things; "delete": DELETE /api/v1/things/1; "name": document 1 of docs is called Budget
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
	change("another audience by a slash", false, m{"aud": aud + "/"})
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

	// ------------------------------------------------------------ fields
	view := func(name string, allowed bool, want m, obligations ...m) {
		s.Cases.Visible = append(s.Cases.Visible, View{Name: name, OK: want != nil, Want: want, Record: m{"id": "1", "iban": "DE02", "salary": 100},
			Decision: m{"allowed": allowed, "result": "allow", "reason": "granted", "obligations": obligations}})
	}
	view("no conditions", true, m{"id": "1", "iban": "DE02", "salary": 100})
	view("hidden fields, and one that is not there", true, m{"id": "1", "iban": nil, "salary": 100}, m{"kind": "mask_fields", "args": []string{"iban", "phone"}})
	view("some fields only", true, m{"id": "1", "salary": 100}, m{"kind": "limit_fields", "args": []string{"id", "salary"}})
	view("both", true, m{"id": "1", "salary": nil}, m{"kind": "limit_fields", "args": []string{"id", "salary"}}, m{"kind": "mask_fields", "args": []string{"salary"}})
	view("two policies that have no field in common", true, m{}, m{"kind": "limit_fields"})
	view("two permits, each with its own", true, m{"salary": nil, "id": nil}, m{"kind": "limit_fields", "args": []string{"id", "salary"}}, m{"kind": "mask_fields", "args": []string{"id"}},
		m{"kind": "limit_fields", "args": []string{"salary", "iban", "id"}}, m{"kind": "mask_fields", "args": []string{"salary"}})
	view("two permits that have no field in common", true, m{}, m{"kind": "limit_fields", "args": []string{"id"}}, m{"kind": "limit_fields", "args": []string{"salary"}})
	view("hidden, but one does not say what", true, nil, m{"kind": "mask_fields", "args": []string{"id"}}, m{"kind": "mask_fields"})
	view("hidden, but not what", true, nil, m{"kind": "mask_fields"})
	view("refused", false, nil)

	// ------------------------------------------------------------ lists
	folder := func(ids ...string) (out []m) {
		for _, id := range ids {
			out = append(out, m{"type": "docs.folder", "id": id})
		}
		return out
	}
	list := func(name, want string, has m, inside ...string) {
		all := with(m{"all": false, "all_conditional": false, "ids": []string{}, "conditional_ids": nil, "under": []m{}, "under_conditional": nil, "except": []m{}, "complete": true, "revision": "1"}, has)
		s.Cases.Lists = append(s.Cases.Lists, List{Name: name, List: all, Object: m{"type": "docs.document", "id": "1"}, Inside: folder(inside...), Want: want})
	}
	one := []m{{"type": "docs.document", "id": "1"}}
	list("nothing", "no", nil)
	list("named", "yes", m{"ids": []string{"1"}})
	list("named, in a folder that depends", "ask", m{"ids": []string{"1"}, "under_conditional": folder("a")}, "a")
	list("another is named", "no", m{"ids": []string{"2"}})
	list("all", "yes", m{"all": true})
	list("all but this one", "no", m{"all": true, "except": one})
	list("all but a folder of the same name", "yes", m{"all": true, "except": folder("1")})
	list("all but the folder it lies in", "no", m{"all": true, "except": folder("a")}, "b", "a")
	list("named, in a folder that is refused", "ask", m{"all": true, "ids": []string{"1"}, "except": folder("a")}, "a")
	list("all, and this one depends", "ask", m{"all": true, "conditional_ids": []string{"1"}})
	list("all, and its folder depends", "ask", m{"all": true, "under_conditional": folder("a")}, "a")
	list("all of them depend", "ask", m{"all_conditional": true})
	list("in a folder", "yes", m{"under": folder("a")}, "b", "a")
	list("in another folder", "no", m{"under": folder("a")}, "b")
	list("in a folder that depends", "ask", m{"under_conditional": folder("a")}, "a")
	list("refused, in a folder that is not", "ask", m{"under": folder("a"), "except": one}, "a")
	list("in two folders that disagree", "ask", m{"under": folder("a"), "except": folder("b")}, "a", "b")
	list("cut off", "ask", m{"complete": false})
	list("cut off, but named", "yes", m{"complete": false, "ids": []string{"1"}})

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

	// ------------------------------------------------------------ sign-in on own pages
	type attempt struct{ challenge, nonce string }
	attempts := map[string]attempt{} // by issuer number
	changes := map[string]m{}        // what is different in the ID token
	own := func(name string, ok, strong bool, claims m, password, code string) {
		s.Cases.Own = append(s.Cases.Own, Own{Name: name, Issuer: issuer("own"), OK: ok, Strong: strong, Password: password, Code: code})
		changes[fmt.Sprint(n)] = claims
	}
	own("good", true, false, nil, "right", "")
	own("two factors", true, true, m{"acr": "aal2"}, "right", "")
	own("one factor instead of two", false, true, nil, "right", "")
	own("another sign-in's nonce", false, false, m{"nonce": "x"}, "right", "")
	own("somebody else's information", false, false, m{"sub": "01890000-0000-7000-8000-000000000009"}, "right", "")
	own("a wrong password", false, false, nil, "wrong", "wrong")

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
	call("an answer of a later version", "later", "check", Call{OK: true, Requests: 1})
	call("an answer without a verdict", "silent", "check", Call{Requests: 1})
	call("a verdict that is none", "odd", "check", Call{Requests: 1})
	call("a change is not repeated", "away", "post", Call{Status: 503, Code: "unavailable", Requests: 1})
	call("a removal is repeated", "busy", "delete", Call{OK: true, Requests: 3})
	call("the name of an object", "busy", "name", Call{OK: true, Requests: 3})
	call("no token at first", "late", "check", Call{OK: true, Requests: 1})
	call("no token at first, and a change", "late", "post", Call{OK: true, Requests: 1})
	call("an agent", "agent", "check", Call{OK: true, Requests: 0, Events: 1})
	call("an agent that is away", "agent-away", "check", Call{Status: 503, Code: "unavailable", Requests: 0, Events: 3})

	hook := func(name string, ok bool, change func(h *Hook, sign func(key, id, at, body string) string)) {
		const good = "0123456789abcdef"
		sign := func(key, id, at, body string) string {
			h := hmac.New(sha256.New, []byte(key))
			h.Write([]byte(id + "." + at + "." + body))
			return "v1," + base64.StdEncoding.EncodeToString(h.Sum(nil))
		}
		at := fmt.Sprint(now + 200) // so that slow tests still find it fresh
		h := Hook{Name: name, OK: ok, Secret: "whsec_" + base64.StdEncoding.EncodeToString([]byte(good)), Headers: map[string]string{"webhook-id": "e1", "webhook-timestamp": at},
			Body: `{"id":"e1","type":"user.created","at":"2026-12-29T10:00:00Z","actor":"user:1","target":"user:2","outcome":"ok","data":{"name":"Ulf Ü 日本"}}`}
		h.Headers["webhook-signature"] = sign(good, "e1", at, h.Body)
		if change != nil {
			change(&h, func(key, id, at, body string) string { return sign(cmp.Or(key, good), id, at, body) })
		}
		s.Cases.Webhooks = append(s.Cases.Webhooks, h)
	}
	type signer = func(key, id, at, body string) string
	moment := func(h *Hook, sign signer, at string) {
		h.Headers["webhook-timestamp"], h.Headers["webhook-signature"] = at, sign("", "e1", at, h.Body)
	}
	hook("good", true, nil)
	hook("while the secret changes", true, func(h *Hook, sign signer) {
		h.Headers["webhook-signature"] = sign("another", "e1", "1", "") + " " + h.Headers["webhook-signature"]
	})
	hook("with a signature of a later version", true, func(h *Hook, sign signer) {
		h.Headers["webhook-signature"] = "v2,AAAA " + h.Headers["webhook-signature"]
	})
	hook("another secret", false, func(h *Hook, sign signer) {
		h.Headers["webhook-signature"] = sign("another", "e1", h.Headers["webhook-timestamp"], h.Body)
	})
	hook("another body", false, func(h *Hook, sign signer) { h.Body = strings.Replace(h.Body, "user:2", "user:3", 1) })
	hook("another ID", false, func(h *Hook, sign signer) { h.Headers["webhook-id"] = "e2" })
	hook("an old message", false, func(h *Hook, sign signer) { moment(h, sign, fmt.Sprint(now-301)) })
	hook("a message of the future", false, func(h *Hook, sign signer) { moment(h, sign, fmt.Sprint(now+3600)) })
	hook("a moment that is none", false, func(h *Hook, sign signer) { moment(h, sign, "soon") })
	hook("a moment that is not a number", false, func(h *Hook, sign signer) { moment(h, sign, "NaN") })
	hook("no moment", false, func(h *Hook, sign signer) { delete(h.Headers, "webhook-timestamp") })
	hook("no signature", false, func(h *Hook, sign signer) { delete(h.Headers, "webhook-signature") })
	hook("an empty signature", false, func(h *Hook, sign signer) { h.Headers["webhook-signature"] = "v1," })
	hook("a signature that says another version", false, func(h *Hook, sign signer) { h.Headers["webhook-signature"] = "v2" + h.Headers["webhook-signature"][2:] })
	hook("a signature without letters of ours", false, func(h *Hook, sign signer) { h.Headers["webhook-signature"] = "v1,%%%" })
	hook("no secret", false, func(h *Hook, sign signer) {
		h.Secret = "whsec_"
		e := hmac.New(sha256.New, nil)
		e.Write([]byte("e1." + h.Headers["webhook-timestamp"] + "." + h.Body))
		h.Headers["webhook-signature"] = "v1," + base64.StdEncoding.EncodeToString(e.Sum(nil))
	})
	hook("not an event", false, func(h *Hook, sign signer) { h.Body = "[]"; moment(h, sign, h.Headers["webhook-timestamp"]) })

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
			if r.PathValue("kind") == "late" && tokens[n] == 1 {
				answer(w, 503, m{"error": "temporarily_unavailable", "error_description": "Please try again."})
				return
			} else if r.PathValue("kind") == "late" && tokens[n] == 2 {
				answer(w, 502, m{})
				return
			}
			answer(w, 200, m{"access_token": fmt.Sprint("t", tokens[n]), "token_type": "Bearer", "expires_in": 300, "scope": r.PostFormValue("scope")})
		case "authorization_code":
			if at, ok := attempts[n]; ok && r.PathValue("kind") == "own" {
				h := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
				if r.PostFormValue("code") != "own-code" || r.PostForm.Has("redirect_uri") || base64.RawURLEncoding.EncodeToString(h[:]) != at.challenge {
					answer(w, 400, m{"error": "invalid_grant", "error_description": "The code is not valid."})
					return
				}
				grants["person"] = grant{userinfo: `{"sub":"` + sub + `","preferred_username":"ulf","name":"Ulf Ü","email":"ulf@example.com","email_verified":true,"groups":["staff"]}`}
				answer(w, 200, m{"access_token": "person", "token_type": "Bearer", "expires_in": 300, "scope": "openid",
					"id_token": sign(jose.ES256, ec, m{"typ": "JWT", "kid": "ec"}, with(m{"iss": base + "/own/" + n, "sub": sub, "aud": id, "sid": sid, "nonce": at.nonce, "iat": now, "exp": now + 600, "auth_time": now, "acr": "aal1"}, changes[n]))})
				return
			}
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
		} else if !strings.HasPrefix(token, "t") && !(kind == "own" && token == "person" && strings.HasSuffix(r.URL.Path, "/me")) {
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
		if kind == "own" {
			var in struct {
				Browser             struct{ IP, User_Agent string }
				Code_Challenge      string
				Nonce, ACR_Values   string
				Flow, Method, Login string
				Password            string
			}
			json.NewDecoder(r.Body).Decode(&in)
			path, _ := strings.CutPrefix(r.URL.Path, "/own/"+n+"/api/v1/")
			forBrowser := in.Browser.IP == "198.51.100.7" && in.Browser.User_Agent == "Test Browser" && r.Header.Get("Accept-Language") == "ja"
			s.mu.Lock()
			defer s.mu.Unlock()
			switch {
			case path == "login" && forBrowser && len(in.Nonce) > 20:
				attempts[n] = attempt{in.Code_Challenge, in.Nonce}
				answer(w, 200, m{"flow": "f1", "step": "identify", "methods": []string{"password", "provider"}, "kind": "login",
					"providers": []m{{"id": "p1", "slug": "corp", "name": "Corp", "provider": "okta", "from": "a later server"}}})
			case path == "login/answer" && forBrowser && in.Flow == "f1" && in.Method == "password" && in.Login == "ulf":
				if in.Password != "right" {
					problem(400, "wrong")
					return
				}
				answer(w, 200, m{"step": "done", "methods": []string{}, "user": m{"username": "ulf"}, "code": "own-code"})
			case path == "me" && r.Method == "GET" && r.Header.Get("X-Browser-IP") == "198.51.100.7" && r.Header.Get("X-Browser-Agent") == "Test Browser" && r.Header.Get("Accept-Language") == "ja":
				answer(w, 200, m{"user": m{"id": sub, "username": "ulf", "name": "Ulf Ü", "email_verified": true}, "factors": m{"password": true, "passkeys": nil, "totps": nil, "recovery_codes_left": 0}, "min_password": 8})
			default:
				problem(400, "unexpected")
			}
			return
		}
		w.Header().Set("X-Authz-Revision", "rev-1")
		if strings.HasSuffix(r.URL.Path, "/objects") {
			var in, want any
			json.NewDecoder(r.Body).Decode(&in)
			json.Unmarshal([]byte(`{"objects":[{"type":"document","id":"1","name":"Budget"}]}`), &want)
			if r.Method != "PUT" || !strings.HasSuffix(r.URL.Path, "/api/v1/applications/docs/objects") || !reflect.DeepEqual(in, want) {
				problem(400, "unexpected")
				return
			}
		}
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
		switch d := ds[0]; kind {
		case "short":
			ds = ds[1:]
		case "later":
			d["later"], d["obligations"] = m{"a": 1}, []m{{"kind": "mask", "later": true}}
		case "silent":
			delete(d, "allowed")
		case "odd":
			d["allowed"] = "yes"
		}
		answer(w, 200, m{"decisions": ds})
	})
	s.Handler = mux
	return s
}

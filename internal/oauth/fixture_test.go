package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/safehttp"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testkit.DropTemplate()
	os.Exit(code)
}

// pages is a UI that records what it was asked to show.
type pages struct{ flow atomic.Pointer[authn.Flow] }

func (p *pages) Session(r *http.Request, tx *db.Tx) (*session.Session, error) {
	c, err := r.Cookie("sid")
	if err != nil {
		return nil, nil
	}
	s, err := session.Get(r.Context(), tx, c.Value)
	if err == db.ErrNotFound {
		return nil, nil
	}
	return &s, err
}
func (p *pages) SignIn(w http.ResponseWriter, r *http.Request, site Site, f authn.Flow) {
	p.flow.Store(&f)
	http.Error(w, "SIGNIN", 200)
}
func (p *pages) Consent(w http.ResponseWriter, r *http.Request, site Site, c Consent) {
	http.Error(w, "CONSENT "+c.ID+" "+strings.Join(c.Scopes, ",")+" "+c.In, 200)
}
func (p *pages) SignOut(w http.ResponseWriter, r *http.Request, site Site, o SignOut) {
	w.Write([]byte("SIGNOUT ask=" + o.Ask.Encode() + " next=" + o.Next + " frames=" + strings.Join(o.Frames, " ")))
}
func (p *pages) Problem(w http.ResponseWriter, r *http.Request, site Site, status int, text string) {
	http.Error(w, "PROBLEM "+text, status)
}
func (p *pages) Posted(r *http.Request) bool             { return r.Header.Get("X-Own") != "" }
func (p *pages) Forget(w http.ResponseWriter, site Site) { w.Header().Set("X-Forget", "1") }

type fix struct {
	*testing.T
	*Server
	ctx    context.Context
	site   Site
	app    authz.App
	pages  *pages
	mux    *http.ServeMux
	client Client // confidential and trusted
	secret string
	public Client
	user   directory.User
	sess   session.Session
	cookie string
}

func setup(t *testing.T) *fix {
	d := testkit.Open(t)
	box, _ := secret.NewBox("dGVzdHRlc3R0ZXN0dGVzdHRlc3R0ZXN0dGVzdHRlc3Q=")
	ctx := authz.AsSystem(audit.WithOrigin(context.Background(), "", "192.0.2.7", "Test Browser"))
	eng := authz.NewEngine(d)
	p := &pages{}
	f := &fix{T: t, ctx: ctx, pages: p}
	f.Server = &Server{DB: d, Keys: &keys.Service{Box: box}, Authz: eng, UI: p, Net: safehttp.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, true),
		Authn: &authn.Service{DB: d, Box: box, Dir: &directory.Directory{Authz: eng}, Hash: authn.NewHasher(4)}}
	f.site = f.tenant("acme")
	f.do(func(tx *db.Tx) (err error) {
		f.app, err = authz.SaveApp(ctx, tx, authz.App{Slug: "shop", Name: "Shop", Audience: "https://shop.test"})
		return err
	})
	f.client, f.secret = f.add(Settings{Name: "Web", RedirectURIs: []string{"https://shop.test/cb"}, PostLogoutURIs: []string{"https://shop.test/bye"}, Scopes: []string{"openid", "profile", "email", "offline_access", "orders.read"},
		Trusted: true, Grants: []string{grantCode, grantRefresh, grantDevice}, FrontchannelURI: "https://shop.test/front", BackchannelURI: "https://127.0.0.1/back"})
	f.public, _ = f.add(Settings{Name: "App", Auth: "none", RedirectURIs: []string{"http://127.0.0.1/cb", "com.example.shop:/cb", "https://spa.test/cb"}, Scopes: []string{"openid", "offline_access"}})
	f.do(func(tx *db.Tx) (err error) {
		email := "ann@example.com"
		f.user, err = f.Authn.Dir.CreateUser(ctx, tx, directory.User{Username: "ann", Name: "Ann", Email: &email, EmailVerified: true})
		return err
	})
	f.login(1)
	f.mux = http.NewServeMux()
	f.routes("acme")
	return f
}

func (f *fix) routes(slug string) {
	for path, h := range map[string]func(http.ResponseWriter, *http.Request, Site){"/oauth/authorize": f.Authorize, "/oauth/token": f.Token, "/oauth/par": f.PAR, "/oauth/introspect": f.Introspect, "/oauth/revoke": f.Revoke,
		"/oauth/userinfo": f.UserInfo, "/oauth/device": f.Device, "/oauth/logout": f.Logout, "/oauth/jwks": f.JWKS, "/.well-known/openid-configuration": f.Metadata} {
		f.mux.HandleFunc("/t/"+slug+path, func(w http.ResponseWriter, r *http.Request) { h(w, r, f.site) })
	}
}

func (f *fix) tenant(slug string) Site {
	f.Helper()
	ten, err := tenant.Create(f.ctx, f.DB, f.Keys, slug, slug, nil)
	if err != nil {
		f.Fatal(err)
	}
	return Site{Site: authn.Site{Origin: "https://id.test", Base: "https://id.test/t/" + slug, Host: "id.test", Name: slug}, Tenant: ten}
}

func (f *fix) do(fn func(*db.Tx) error) {
	f.Helper()
	if err := f.DB.InTenant(f.ctx, f.site.Tenant.ID, fn); err != nil {
		f.Fatal(err)
	}
}

func (f *fix) add(s Settings) (c Client, secret string) {
	f.Helper()
	f.do(func(tx *db.Tx) (err error) {
		c, secret, err = f.SaveClient(f.ctx, tx, "", f.app.ID, s, true)
		return err
	})
	return c, secret
}

func (f *fix) change(c *Client, fn func(*Settings)) {
	f.Helper()
	fn(&c.Settings)
	f.do(func(tx *db.Tx) (err error) {
		*c, _, err = f.SaveClient(f.ctx, tx, c.ID, f.app.ID, c.Settings, true)
		return err
	})
}

func (f *fix) login(aal int) {
	f.Helper()
	f.do(func(tx *db.Tx) (err error) {
		f.sess, f.cookie, err = session.Create(f.ctx, tx, session.New{UserID: f.user.ID, AMR: []string{"pwd"}, AAL: aal, Idle: time.Hour, Max: time.Hour})
		return err
	})
}

func (f *fix) suspend(id uuid.UUID) {
	f.Helper()
	f.do(func(tx *db.Tx) error {
		u, err := directory.GetUser(f.ctx, tx, id)
		if err == nil {
			u.Status = "suspended"
			_, err = f.Authn.Dir.UpdateUser(f.ctx, tx, u)
		}
		return err
	})
}

type reply struct {
	*httptest.ResponseRecorder
	J map[string]any
	Q url.Values // of the redirect
}

func (f *fix) send(r *http.Request) reply {
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	out := reply{ResponseRecorder: w}
	json.Unmarshal(w.Body.Bytes(), &out.J)
	if u, err := url.Parse(w.Header().Get("Location")); err == nil {
		out.Q = u.Query()
	}
	return out
}

func vals(kv ...string) url.Values {
	v := url.Values{}
	for i := 0; i < len(kv); i += 2 {
		v.Add(kv[i], kv[i+1])
	}
	return v
}

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

// authorize sends the browser with a valid request, changed by kv ("-" removes).
func (f *fix) authorize(c Client, kv ...string) reply {
	v := vals("client_id", c.ID, "redirect_uri", c.Settings.RedirectURIs[0], "response_type", "code", "scope", "openid email", "state", "st", "nonce", "n1", "code_challenge", challenge, "code_challenge_method", "S256")
	for i := 0; i < len(kv); i += 2 {
		if v.Del(kv[i]); kv[i+1] != "-" {
			v.Set(kv[i], kv[i+1])
		}
	}
	return f.visit(f.site.Base + "/oauth/authorize?" + v.Encode())
}

func (f *fix) visit(address string) reply {
	r := httptest.NewRequest("GET", address, nil)
	r.AddCookie(&http.Cookie{Name: "sid", Value: f.cookie})
	return f.send(r)
}

func (f *fix) code(c Client, kv ...string) string {
	f.Helper()
	r := f.authorize(c, kv...)
	if r.Q.Get("code") == "" {
		f.Fatalf("no code: %d %s %s", r.Code, r.Header().Get("Location"), r.Body)
	}
	return r.Q.Get("code")
}

func (f *fix) post(path string, v url.Values, head ...string) reply {
	r := httptest.NewRequest("POST", f.site.Base+path, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := 0; i < len(head); i += 2 {
		r.Header.Add(head[i], head[i+1])
	}
	return f.send(r)
}

func basic(id, secret string) []string {
	return []string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secret)))}
}

func (f *fix) auth() []string { return basic(f.client.ID, f.secret) }

func (f *fix) redeem(code string) reply {
	return f.post("/oauth/token", vals("grant_type", grantCode, "code", code, "redirect_uri", "https://shop.test/cb", "code_verifier", verifier), f.auth()...)
}

func (f *fix) refresh(token string) reply {
	return f.post("/oauth/token", vals("grant_type", grantRefresh, "refresh_token", token), f.auth()...)
}

func (f *fix) userinfo(token string) int {
	r := httptest.NewRequest("GET", f.site.Base+"/oauth/userinfo", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return f.send(r).Code
}

func (r reply) want(t *testing.T, status int, errCode string) {
	t.Helper()
	if got := str(r.J, "error"); r.Code != status || got != errCode {
		t.Errorf("got %d %q, want %d %q: %s", r.Code, got, status, errCode, r.Body)
	}
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func claimsOf(t *testing.T, token string) map[string]any {
	t.Helper()
	p := strings.Split(token, ".")
	if len(p) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(p[1])
	m := map[string]any{}
	json.Unmarshal(raw, &m)
	return m
}

func signed(t *testing.T, key *ecdsa.PrivateKey, typ string, claims any) string {
	t.Helper()
	opts := &jose.SignerOptions{EmbedJWK: typ == "dpop+jwt"}
	var k any = jose.JSONWebKey{Key: key, KeyID: "k1"}
	if opts.EmbedJWK {
		k = key
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k}, opts.WithType(jose.ContentType(typ)))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(claims)
	o, _ := s.Sign(b)
	out, _ := o.CompactSerialize()
	return out
}

func proof(t *testing.T, key *ecdsa.PrivateKey, method, address, token string, change map[string]any) string {
	t.Helper()
	c := map[string]any{"jti": uuid.NewString(), "htm": method, "htu": address, "iat": time.Now().Unix()}
	if token != "" {
		h := sha256.Sum256([]byte(token))
		c["ath"] = base64.RawURLEncoding.EncodeToString(h[:])
	}
	for k, v := range change {
		c[k] = v
	}
	return signed(t, key, "dpop+jwt", c)
}

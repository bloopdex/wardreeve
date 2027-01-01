package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"html"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/crewjam/saml"
	"github.com/go-jose/go-jose/v4"
)

type m = map[string]any

const (
	back   = "https://id.test/t/acme/login/callback/corp"
	pass   = "a-secret-that-is-long-enough-to-be-one"
	verify = "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"
)

func challenge() string {
	h := sha256.Sum256([]byte(verify))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// corp is a SAML identity provider that says whatever the test wants.
type corp struct {
	*saml.IdentityProvider
	session saml.Session
	sp      *saml.EntityDescriptor
}

func (c *corp) GetSession(http.ResponseWriter, *http.Request, *saml.IdpAuthnRequest) *saml.Session {
	s := c.session
	if s.CreateTime.IsZero() {
		s.CreateTime = time.Now()
	}
	return &s
}
func (c *corp) GetServiceProvider(*http.Request, string) (*saml.EntityDescriptor, error) {
	return c.sp, nil
}

func newCorp(t *testing.T, host string) *corp {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	cert, _ := x509.ParseCertificate(der)
	c := &corp{session: saml.Session{NameID: "u1", NameIDFormat: string(saml.PersistentNameIDFormat)}}
	c.IdentityProvider = &saml.IdentityProvider{Key: key, Certificate: cert, SignatureMethod: rsaSHA256, MetadataURL: url.URL{Scheme: "https", Host: host, Path: "/metadata"}, SSOURL: url.URL{Scheme: "https", Host: host, Path: "/sso"},
		SessionProvider: c, ServiceProviderProvider: c}
	return c
}

type fixture struct {
	*testing.T
	*bridge
	srv  *httptest.Server
	corp map[string]*corp
	log  bytes.Buffer
	file string // the configuration
	conf m
	h    atomic.Pointer[http.Handler]
}

func (f *fixture) use(b *bridge) { h := b.handler(); f.h.Store(&h) }

func setup(t *testing.T, more m, slugs ...string) *fixture {
	t.Helper()
	f := &fixture{T: t, corp: map[string]*corp{}}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*f.h.Load()).ServeHTTP(w, r) }))
	t.Cleanup(f.srv.Close)
	if err := keygen(dir); err != nil {
		t.Fatal(err)
	}
	write("secret", []byte(secret.NewKey()))
	write("client", []byte(pass+"\n"))
	ups := m{}
	for _, s := range slugs {
		f.corp[s] = newCorp(t, s+".test")
		raw, _ := xmlOf(f.corp[s].Metadata())
		ups[s] = m{"metadata_file": write(s+".xml", raw), "client_id": "acme", "client_secret_file": "client", "redirect_uris": []string{back}}
	}
	c := m{"url": f.srv.URL, "secret_file": "secret", "key_file": "saml.key", "cert_file": "saml.crt", "upstreams": ups}
	for k, v := range more {
		if k == "corp" { // changes to the upstream corp
			for k, v := range v.(m) {
				ups["corp"].(m)[k] = v
			}
			continue
		}
		c[k] = v
	}
	if a, ok := c["apps"].(m); ok {
		for _, x := range a {
			x.(m)["metadata_file"] = write("sp.xml", x.(m)["metadata"].([]byte))
			delete(x.(m), "metadata")
		}
	}
	raw, _ := json.Marshal(c)
	f.file, f.conf = filepath.Join(dir, write("config.json", raw)), c
	b, err := load(f.file, slog.New(slog.NewJSONHandler(&f.log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	f.bridge = b
	f.use(b)
	for s, c := range f.corp {
		c.sp = b.ups[s].sp.Metadata()
	}
	return f
}

// browser keeps cookies and does not follow redirects.
func (f *fixture) browser() *http.Client {
	c := *f.srv.Client()
	c.Jar, _ = cookiejar.New(nil)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func (f *fixture) begin(b *http.Client, up string, more url.Values) *http.Response {
	f.Helper()
	q := url.Values{"client_id": {"acme"}, "redirect_uri": {back}, "response_type": {"code"}, "scope": {"openid"}, "state": {"st"}, "nonce": {"no"}, "code_challenge": {challenge()}, "code_challenge_method": {"S256"}}
	for k, v := range more {
		q[k] = v
	}
	a, err := b.Get(f.srv.URL + "/idp/" + up + "/authorize?" + q.Encode())
	if err != nil {
		f.Fatal(err)
	}
	a.Body.Close()
	return a
}

var field = regexp.MustCompile(`name="(SAMLResponse|RelayState)" value="([^"]*)"`)

// login lets a corp answer the request that a redirect carries.
func (f *fixture) login(c *corp, to string) url.Values {
	f.Helper()
	w := httptest.NewRecorder()
	c.ServeSSO(w, httptest.NewRequest("GET", to, nil))
	v := url.Values{}
	for _, m := range field.FindAllStringSubmatch(w.Body.String(), -1) {
		v.Set(m[1], html.UnescapeString(m[2]))
	}
	if v.Get("SAMLResponse") == "" {
		f.Fatalf("no answer: %d %s", w.Code, w.Body)
	}
	return v
}

// arrive posts the answer and returns the query for the tenant.
func (f *fixture) arrive(b *http.Client, up string, v url.Values) (int, url.Values) {
	f.Helper()
	a, err := b.PostForm(f.srv.URL+"/idp/"+up+"/acs", v)
	if err != nil {
		f.Fatal(err)
	}
	a.Body.Close()
	to, _ := url.Parse(a.Header.Get("Location"))
	return a.StatusCode, to.Query()
}

func (f *fixture) exchange(up, user, password, code, verifier, redirect string) (int, m) {
	f.Helper()
	r, _ := http.NewRequest("POST", f.srv.URL+"/idp/"+up+"/token", strings.NewReader(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirect}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(user, password)
	a, err := f.srv.Client().Do(r)
	if err != nil {
		f.Fatal(err)
	}
	defer a.Body.Close()
	var out struct {
		ID string `json:"id_token"`
	}
	json.NewDecoder(a.Body).Decode(&out)
	if a.StatusCode != 200 {
		return a.StatusCode, nil
	}
	j, err := jose.ParseSignedCompact(out.ID, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		f.Fatal(err)
	}
	raw, err := j.Verify(f.jwk())
	if err != nil {
		f.Fatal(err)
	}
	var claims m
	json.Unmarshal(raw, &claims)
	return 200, claims
}

func attribute(name string, vs ...string) saml.Attribute {
	a := saml.Attribute{Name: name, NameFormat: basic}
	for _, v := range vs {
		a.Values = append(a.Values, saml.AttributeValue{Type: "xs:string", Value: v})
	}
	return a
}

func TestUpstream(t *testing.T) {
	f := setup(t, m{"corp": m{"claims": m{"cost_center": "cc"}}}, "corp", "evil")
	c := f.corp["corp"]
	c.session.CustomAttributes = []saml.Attribute{attribute("email", "ann@corp.test"), attribute("displayName", "Ann"), attribute("groups", "staff"), attribute("cc", "7"), attribute("role", "admin")}
	c.session.AuthnContextClassRef = refedsMFA
	b := f.browser()
	a := f.begin(b, "corp", nil)
	if a.StatusCode != 302 || !strings.HasPrefix(a.Header.Get("Location"), "https://corp.test/sso?SAMLRequest=") {
		t.Fatal(a.Status, a.Header)
	}
	if ck := a.Cookies()[0]; !strings.HasPrefix(ck.Name, "__Host-") || !ck.Secure || !ck.HttpOnly || ck.SameSite != http.SameSiteNoneMode || strings.Contains(ck.Value, "id.test") {
		t.Errorf("cookie: %+v", ck)
	}
	v := f.login(c, a.Header.Get("Location"))
	status, q := f.arrive(b, "corp", v)
	if status != 303 || q.Get("state") != "st" || q.Get("iss") != f.URL+"/idp/corp" || q.Get("code") == "" {
		t.Fatal(status, q, f.log.String())
	}
	st, cl := f.exchange("corp", "acme", pass, q.Get("code"), verify, back)
	if st != 200 || cl["sub"] != "u1" || cl["email"] != "ann@corp.test" || cl["name"] != "Ann" || cl["cost_center"] != "7" || cl["nonce"] != "no" || cl["aud"] != "acme" || cl["iss"] != f.URL+"/idp/corp" || cl["email_verified"] != nil || cl["role"] != nil {
		t.Errorf("%d %v", st, cl)
	}
	if g, _ := cl["groups"].([]any); len(g) != 1 || g[0] != "staff" {
		t.Errorf("groups: %v", cl["groups"])
	}
	if a, _ := cl["amr"].([]any); len(a) != 1 || a[0] != "mfa" {
		t.Errorf("amr: %v", cl["amr"])
	}
	if st, _ := f.exchange("corp", "acme", pass, q.Get("code"), verify, back); st != 400 {
		t.Error("a code works twice")
	}
	if st, _ := f.arrive(b, "corp", v); st != 400 {
		t.Error("an answer is taken twice")
	}
}

// What an attacker could send instead of a good answer.
func TestUpstreamRefuses(t *testing.T) {
	f := setup(t, nil, "corp", "evil")
	c := f.corp["corp"]
	for _, c := range f.corp { // no encryption, so that there is something to change
		d := &c.sp.SPSSODescriptors[0]
		d.KeyDescriptors = slices.DeleteFunc(d.KeyDescriptors, func(k saml.KeyDescriptor) bool { return k.Use == "encryption" })
	}
	refused := func(name string, b *http.Client, up string, v url.Values, want int) {
		t.Helper()
		if st, q := f.arrive(b, up, v); st != want || q.Get("code") != "" || want == 303 && q.Get("error") != "server_error" {
			t.Errorf("%s: %d %v", name, st, q)
		}
	}
	edit := func(v url.Values, fn func(string) string) url.Values {
		raw, _ := base64.StdEncoding.DecodeString(v.Get("SAMLResponse"))
		out := fn(string(raw))
		if out == string(raw) {
			t.Fatal("nothing was changed")
		}
		return url.Values{"RelayState": v["RelayState"], "SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(out))}}
	}
	fresh := func(up string) (*http.Client, string) {
		b := f.browser()
		return b, f.begin(b, up, nil).Header.Get("Location")
	}

	b, to := fresh("corp")
	good := f.login(c, to)
	refused("another browser, as in a forged sign-in", f.browser(), "corp", good, 400)
	refused("no RelayState", b, "corp", url.Values{"SAMLResponse": good["SAMLResponse"]}, 400)
	refused("another provider's address", b, "evil", good, 400)

	b, to = fresh("corp")
	refused("another name", b, "corp", edit(f.login(c, to), func(s string) string { return strings.Replace(s, ">u1<", ">u2<", 1) }), 303)

	b, to = fresh("corp")
	refused("no signatures", b, "corp", edit(f.login(c, to), func(s string) string {
		return regexp.MustCompile(`(?s)<ds:Signature.*?</ds:Signature>`).ReplaceAllString(s, "")
	}), 303)

	b, to = fresh("corp")
	refused("a second assertion before the signed one", b, "corp", edit(f.login(c, to), func(s string) string {
		as := regexp.MustCompile(`(?s)<saml:Assertion.*</saml:Assertion>`).FindString(s)
		forged := regexp.MustCompile(`(?s)<ds:Signature.*?</ds:Signature>`).ReplaceAllString(strings.Replace(as, ">u1<", ">admin<", 1), "")
		forged = strings.Replace(forged, `ID="`, `ID="x`, 1)
		return strings.Replace(s, as, forged+as, 1)
	}), 303)

	b, to = fresh("corp")
	refused("a comment in the name", b, "corp", edit(f.login(c, to), func(s string) string { return strings.Replace(s, ">u1<", ">u<!---->1x<", 1) }), 303)

	b, to = fresh("corp")
	refused("an entity in the name", b, "corp", edit(f.login(c, to), func(s string) string {
		return `<!DOCTYPE x [<!ENTITY e "u1">]>` + strings.Replace(s, ">u1<", ">&e;<", 1)
	}), 303)

	// An answer to one request does not answer another.
	b, _ = fresh("corp")
	relay := ""
	b2, to2 := fresh("corp")
	relay = f.login(c, to2).Get("RelayState")
	_, to3 := fresh("corp")
	other := f.login(c, to3)
	other.Set("RelayState", relay)
	refused("an answer to another request", b2, "corp", other, 303)
	_ = b

	// One provider cannot speak for another.
	b, to = fresh("corp")
	evil := *f.corp["evil"].IdentityProvider
	f.corp["evil"].session = c.session
	evil.MetadataURL, evil.SSOURL = c.MetadataURL, c.SSOURL
	x := &corp{IdentityProvider: &evil, session: c.session, sp: c.sp}
	evil.SessionProvider, evil.ServiceProviderProvider = x, x
	refused("another provider's key", b, "corp", f.login(x, to), 303)

	// Names that change, and accounts that nobody proved to be there now.
	b, to = fresh("corp")
	c.session.NameIDFormat = string(saml.TransientNameIDFormat)
	refused("a transient name", b, "corp", f.login(c, to), 303)
	c.session.NameIDFormat = string(saml.PersistentNameIDFormat)
	b = f.browser()
	for _, asked := range []url.Values{{"prompt": {"login"}}, {"max_age": {"0"}}} {
		to = f.begin(b, "corp", asked).Header.Get("Location")
		c.session.CreateTime = time.Now().Add(-time.Hour)
		refused("an old sign-in although a new one was asked for", b, "corp", f.login(c, to), 303)
		c.session.CreateTime = time.Time{}
	}

	// The tenant's side.
	for name, q := range map[string]url.Values{"address": {"redirect_uri": {"https://evil.test/"}}, "client": {"client_id": {"x"}}} {
		if a := f.begin(f.browser(), "corp", q); a.StatusCode != 400 || a.Header.Get("Location") != "" {
			t.Errorf("%s: %s %v", name, a.Status, a.Header)
		}
	}
	for name, q := range map[string]url.Values{"no PKCE": {"code_challenge": nil}, "plain PKCE": {"code_challenge_method": {"plain"}}, "implicit": {"response_type": {"token"}}} {
		if a := f.begin(f.browser(), "corp", q); a.StatusCode != 303 || !strings.Contains(a.Header.Get("Location"), "error=invalid_request") {
			t.Errorf("%s: %s %v", name, a.Status, a.Header)
		}
	}
	code := func() string {
		b, to := fresh("corp")
		_, q := f.arrive(b, "corp", f.login(c, to))
		return q.Get("code")
	}
	for name, a := range map[string][]string{"secret": {"corp", "acme", "x", code(), verify, back}, "client": {"corp", "x", pass, code(), verify, back}, "verifier": {"corp", "acme", pass, code(), "w" + verify, back},
		"address": {"corp", "acme", pass, code(), verify, back + "x"}, "provider": {"evil", "acme", pass, code(), verify, back}, "no code": {"corp", "acme", pass, "", verify, back}} {
		if st, _ := f.exchange(a[0], a[1], a[2], a[3], a[4], a[5]); st != 400 && st != 401 {
			t.Errorf("wrong %s: %d", name, st)
		}
	}
	if st, _ := f.exchange("corp", "acme", pass, code(), verify, back); st != 200 {
		t.Error("a good code is refused:", st)
	}
}

// tenant is as much of a server as the way out needs. It signs in at once.
type tenant struct {
	*httptest.Server
	key    *rsa.PrivateKey
	person m
	nonce  string
	asked  url.Values
	refuse string
}

func newTenant(t *testing.T) *tenant {
	x := &tenant{person: m{"sub": "s1", "preferred_username": "ann", "name": "Ann", "email": "ann@corp.test", "email_verified": true, "groups": []string{"staff", "ops"}, "acr": "aal1"}}
	x.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	mux := http.NewServeMux()
	x.Server = httptest.NewServer(mux)
	t.Cleanup(x.Close)
	mux.HandleFunc("/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		x.asked, x.nonce = r.URL.Query(), r.FormValue("nonce")
		q := url.Values{"state": {r.FormValue("state")}, "iss": {x.URL}, "code": {"c"}}
		if x.refuse != "" {
			q = url.Values{"state": {r.FormValue("state")}, "iss": {x.URL}, "error": {x.refuse}, "error_description": {"No."}}
		}
		http.Redirect(w, r, r.FormValue("redirect_uri")+"?"+q.Encode(), 303)
	})
	mux.HandleFunc("/oauth/jwks", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: x.key.Public(), KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/oauth/userinfo", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, x.person) })
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		cl := m{"iss": x.URL, "aud": "wiki", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "auth_time": time.Now().Unix(), "nonce": x.nonce, "sub": x.person["sub"], "acr": x.person["acr"]}
		raw, _ := json.Marshal(cl)
		s, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: x.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k"))
		j, _ := s.Sign(raw)
		id, _ := j.CompactSerialize()
		reply(w, 200, m{"access_token": "a", "token_type": "Bearer", "id_token": id})
	})
	return x
}

func TestApplications(t *testing.T) {
	x := newTenant(t)
	wiki := newCorp(t, "wiki.test") // for its key
	sp := &saml.ServiceProvider{EntityID: "https://wiki.test/", Key: wiki.Key.(*rsa.PrivateKey), Certificate: wiki.Certificate, AcsURL: url.URL{Scheme: "https", Host: "wiki.test", Path: "/acs"}, MetadataURL: url.URL{Scheme: "https", Host: "wiki.test", Path: "/metadata"},
		AuthnNameIDFormat: saml.UnspecifiedNameIDFormat, AllowIDPInitiated: true, ClientAddress: func(*http.Request) string { return "" }}
	md := sp.Metadata()
	raw, _ := xmlOf(md)
	f := setup(t, m{"issuer": x.URL, "apps": m{"wiki": m{"metadata": raw, "client_id": "wiki", "client_secret_file": "client", "attributes": m{"mail": "email", "urn:x:groups": "groups"}, "relay_state": "/start"}}})
	sp.IDPMetadata = f.idp.Metadata()

	// walk goes from an address of the bridge through the tenant to the answer for the application.
	walk := func(b *http.Client, to string) (int, url.Values) {
		t.Helper()
		for range 4 {
			a, err := b.Get(to)
			if err != nil {
				t.Fatal(err)
			}
			if to = a.Header.Get("Location"); to == "" {
				page := new(bytes.Buffer)
				page.ReadFrom(a.Body)
				v := url.Values{}
				for _, m := range field.FindAllStringSubmatch(page.String(), -1) {
					v.Set(m[1], html.UnescapeString(m[2]))
				}
				if a.StatusCode == 200 && (!strings.Contains(page.String(), `action="https://wiki.test/acs"`) || !strings.Contains(a.Header.Get("Content-Security-Policy"), "script-src 'sha256-")) {
					t.Errorf("page: %v %s", a.Header, page)
				}
				return a.StatusCode, v
			}
		}
		t.Fatal("no end")
		return 0, nil
	}
	read := func(v url.Values, ids ...string) (*saml.Assertion, error) {
		r := httptest.NewRequest("POST", "https://wiki.test/acs", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.ParseForm()
		as, err := sp.ParseResponse(r, ids)
		if e, ok := err.(*saml.InvalidResponseError); ok {
			err = e.PrivateErr
		}
		return as, err
	}
	ask := func(change func(*saml.AuthnRequest)) (string, string) {
		t.Helper()
		req, err := sp.MakeAuthenticationRequest(f.URL+"/saml/sso", saml.HTTPRedirectBinding, saml.HTTPPostBinding)
		if err != nil {
			t.Fatal(err)
		}
		if change != nil {
			change(req)
		}
		to, err := req.Redirect("deep/link", sp)
		if err != nil {
			t.Fatal(err)
		}
		return to.String(), req.ID
	}
	values := func(as *saml.Assertion, name string) (out []string) {
		for _, s := range as.AttributeStatements {
			for _, a := range s.Attributes {
				if a.Name == name {
					for _, v := range a.Values {
						out = append(out, v.Value)
					}
				}
			}
		}
		return out
	}

	to, id := ask(nil)
	st, v := walk(f.browser(), to)
	as, err := read(v, id)
	if st != 200 || err != nil || v.Get("RelayState") != "deep/link" {
		t.Fatal(st, err, v.Get("RelayState"), f.log.String())
	}
	if n := as.Subject.NameID; n.Value != "s1" || n.Format != string(saml.PersistentNameIDFormat) {
		t.Errorf("name: %+v", n)
	}
	if e, g := values(as, "mail"), values(as, "urn:x:groups"); len(e) != 1 || e[0] != "ann@corp.test" || len(g) != 2 || values(as, "email") != nil {
		t.Errorf("attributes: %+v", as.AttributeStatements)
	}
	if as.Subject.SubjectConfirmations[0].SubjectConfirmationData.Address != "" {
		t.Error("the assertion is bound to the address of a proxy")
	}
	if c := as.AuthnStatements[0].AuthnContext.AuthnContextClassRef.Value; c != classPPT {
		t.Error("class", c)
	}

	// A sign-in with two factors, when asked for.
	mfa := func(q *saml.AuthnRequest) {
		q.RequestedAuthnContext = &saml.RequestedAuthnContext{Comparison: "exact", AuthnContextClassRefs: []string{refedsMFA}}
	}
	to, id = ask(mfa)
	_, v = walk(f.browser(), to)
	if x.asked.Get("acr_values") != "aal2" {
		t.Error("two factors were not asked for")
	}
	if _, err := read(v, id); err == nil {
		t.Error("one factor passes for two")
	}
	x.person["acr"] = "aal2"
	to, id = ask(mfa)
	_, v = walk(f.browser(), to)
	if as, err := read(v, id); err != nil || as.AuthnStatements[0].AuthnContext.AuthnContextClassRef.Value != refedsMFA {
		t.Error(err)
	}

	// An address that nobody has proven is not given to the application, in any way.
	x.person["email_verified"] = false
	to, id = ask(nil)
	_, v = walk(f.browser(), to)
	if as, err := read(v, id); err != nil || values(as, "mail") != nil {
		t.Error("an unverified address is sent:", err)
	}
	email := func(q *saml.AuthnRequest) {
		q.NameIDPolicy = &saml.NameIDPolicy{Format: new(string(saml.EmailAddressNameIDFormat))}
	}
	to, id = ask(email)
	_, v = walk(f.browser(), to)
	if _, err := read(v, id); err == nil || !strings.Contains(err.Error(), "InvalidNameIDPolicy") {
		t.Error("an unverified address is a name:", err)
	}
	x.person["email_verified"] = true
	to, id = ask(email)
	_, v = walk(f.browser(), to)
	if as, err := read(v, id); err != nil || as.Subject.NameID.Value != "ann@corp.test" {
		t.Error(err)
	}

	// Refusals reach the application as such.
	x.refuse = "login_required"
	to, id = ask(func(q *saml.AuthnRequest) { q.IsPassive = new(true) })
	_, v = walk(f.browser(), to)
	if _, err := read(v, id); err == nil || !strings.Contains(err.Error(), "NoPassive") || x.asked.Get("prompt") != "none" {
		t.Error("passive:", err, x.asked)
	}
	x.refuse = "access_denied"
	to, id = ask(func(q *saml.AuthnRequest) { q.ForceAuthn = new(true) })
	_, v = walk(f.browser(), to)
	if _, err := read(v, id); err == nil || !strings.Contains(err.Error(), "RequestDenied") || x.asked.Get("prompt") != "login" {
		t.Error("denied:", err, x.asked)
	}
	if st, _ := walk(f.browser(), f.URL+"/saml/start/wiki"); st != 403 {
		t.Error("a refusal that nobody asked for is sent to the application:", st)
	}
	x.refuse = ""

	// From a start page.
	if st, v := walk(f.browser(), f.URL+"/saml/start/wiki"); st != 200 || v.Get("RelayState") != "/start" {
		t.Error(st, v)
	} else if _, err := read(v); err != nil {
		t.Error(err)
	}

	// Requests that must not be answered.
	for name, change := range map[string]func(*saml.AuthnRequest){
		"an unknown application": func(q *saml.AuthnRequest) { q.Issuer.Value = "https://evil.test/" },
		"another address":        func(q *saml.AuthnRequest) { q.AssertionConsumerServiceURL = "https://evil.test/acs" },
	} {
		to, _ := ask(change)
		if st, v := walk(f.browser(), to); st != 400 || v.Get("SAMLResponse") != "" {
			t.Errorf("%s: %d %v", name, st, v)
		}
	}
	x.asked = nil
	to, id = ask(func(q *saml.AuthnRequest) { q.IssueInstant = time.Now().Add(-time.Hour) })
	_, v = walk(f.browser(), to)
	if _, err := read(v, id); err == nil || !strings.Contains(err.Error(), "status") || x.asked != nil {
		t.Error("an old request:", err)
	}
	// The answer of the tenant works only in the browser that asked.
	b := f.browser()
	to, _ = ask(nil)
	a, _ := b.Get(to)
	a, _ = b.Get(a.Header.Get("Location"))
	cb := a.Header.Get("Location")
	if st, _ := walk(f.browser(), cb); st != 400 {
		t.Error("another browser finishes the sign-in:", st)
	}
	if st, _ := walk(b, cb); st != 200 {
		t.Error("the browser that asked cannot finish:", st)
	}
	if st, _ := walk(b, cb); st != 400 {
		t.Error("an answer works twice:", st)
	}
}

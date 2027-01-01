package federation

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/safehttp"
)

func TestConnectionSettingsRefused(t *testing.T) {
	s := &Service{Net: safehttp.New([]netip.Prefix{}, false)}
	oidc := func() Connection {
		return Connection{Slug: "corp", Kind: "oidc", Name: "Corp", Settings: Settings{Issuer: "https://idp.test", ClientID: "x"}}
	}
	dir := func() Connection {
		return Connection{Slug: "corp", Kind: "ldap", Name: "Corp", Settings: Settings{LDAP: &LDAP{URL: "ldaps://dir.test", BindDN: "cn=reader", BaseDN: "dc=corp"}}}
	}
	for _, c := range []Connection{oidc(), dir()} {
		if err := s.check(&c); err != nil {
			t.Fatal(err)
		}
	}
	for name, change := range map[string]func(*Connection){
		"no name":       func(c *Connection) { c.Name = " " },
		"short name":    func(c *Connection) { c.Slug = "Corp/x" },
		"no domain":     func(c *Connection) { c.Settings.Domains = []string{"com"} },
		"any domain":    func(c *Connection) { c.Settings.Domains = []string{"*.corp.test"} },
		"trust for all": func(c *Connection) { c.Settings.TrustEmail = true },
		"mfa":           func(c *Connection) { c.Settings.MFA = "yes" },
		"plain issuer":  func(c *Connection) { c.Settings.Issuer = "http://idp.test" },
		"inside issuer": func(c *Connection) { c.Settings.Issuer = "https://169.254.169.254" },
		"no client":     func(c *Connection) { c.Settings.ClientID = "" },
		"no openid":     func(c *Connection) { c.Settings.Scopes = []string{"email"} },
		"with ldap":     func(c *Connection) { c.Settings.LDAP = &LDAP{} },
		"kind":          func(c *Connection) { c.Kind = "saml" },
	} {
		c := oidc()
		if change(&c); s.check(&c) == nil {
			t.Error(name, "accepted")
		}
	}
	for name, change := range map[string]func(*LDAP){
		"unencrypted":     func(l *LDAP) { l.URL = "ldap://dir.test" },
		"password in URL": func(l *LDAP) { l.URL = "ldaps://a:b@dir.test" },
		"no host":         func(l *LDAP) { l.URL = "ldaps://" },
		"another scheme":  func(l *LDAP) { l.URL = "https://dir.test" },
		"no base":         func(l *LDAP) { l.BaseDN = "" },
		"bad base":        func(l *LDAP) { l.BaseDN = "corp" },
		"anonymous":       func(l *LDAP) { l.BindDN = "" },
		"fixed filter":    func(l *LDAP) { l.Filter = "(uid=ann)" },
		"broken filter":   func(l *LDAP) { l.Filter = "(uid={login}" },
		"no certificate":  func(l *LDAP) { l.CA = "x" },
	} {
		c := dir()
		if change(c.Settings.LDAP); s.check(&c) == nil {
			t.Error(name, "accepted")
		}
	}
	mixed := dir()
	mixed.Settings.Issuer = "https://idp.test"
	if s.check(&mixed) == nil {
		t.Error("a directory with an issuer accepted")
	}
	if _, err := s.dial(&LDAP{URL: "ldaps://127.0.0.1:1"}); err == nil || !strings.Contains(err.Error(), safehttp.ErrBlocked.Error()) {
		t.Error("a directory at an inside address:", err)
	}
}

func TestAnswersRefused(t *testing.T) {
	f := setup(t)
	p := newProvider(t)
	c := f.save(Connection{Slug: "corp", Kind: "oidc", Name: "Corp", Settings: Settings{Issuer: p.URL, ClientID: "wardreeve", Domains: []string{"corp.test"}}}, "x")
	p.claims = map[string]any{"email": "ann@corp.test", "email_verified": true, "preferred_username": "ann"}
	for name, x := range map[string]struct {
		change func(url.Values)
		says   string
	}{
		"cancelled":      {func(q url.Values) { q.Del("code"); q.Set("error", "access_denied") }, "cancelled"},
		"error":          {func(q url.Values) { q.Set("error", "server_error") }, ""}, // also when a code comes along
		"no code":        {func(q url.Values) { q.Del("code") }, ""},
		"another issuer": {func(q url.Values) { q.Set("iss", "https://evil.test") }, ""}, // mix-up, RFC 9207
	} {
		if _, u, err := f.signIn(p, "login", uuid.Nil, x.change); err == nil || !strings.Contains(err.Error(), x.says) {
			t.Error(name, u, err)
		}
	}
	_, ann, err := f.signIn(p, "login", uuid.Nil, func(q url.Values) { q.Set("iss", p.URL) })
	if err != nil {
		t.Fatal(err)
	}

	try := func(fn func(*db.Tx) error) error { return f.DB.InTenant(f.ctx, f.t, fn) }
	other := c
	other.Kind, other.Settings = "github", Settings{ClientID: "x"}
	if err := try(func(tx *db.Tx) error { _, err := f.Save(f.ctx, tx, other, nil); return err }); err == nil {
		t.Error("the identities of one kind of provider were given to another")
	}
	twin := c
	twin.ID = uuid.Nil
	if err := try(func(tx *db.Tx) error { _, err := f.Save(f.ctx, tx, twin, nil); return err }); err == nil {
		t.Error("two connections with one short name")
	}
	lost := c
	lost.Settings.Groups = map[string]uuid.UUID{"staff": uuid.New()}
	if err := try(func(tx *db.Tx) error { _, err := f.Save(f.ctx, tx, lost, nil); return err }); err == nil {
		t.Error("a group that does not exist")
	}
	f.do(func(tx *db.Tx) error {
		if x, err := ForEmail(f.ctx, tx, " Bob@CORP.test"); err != nil || x == nil || x.ID != c.ID {
			t.Error(x, err)
		}
		for _, a := range []string{"bob", "bob@other.test", "bob@corp.test.evil.test"} {
			if x, err := ForEmail(f.ctx, tx, a); err != nil || x != nil {
				t.Error(a, x, err)
			}
		}
		return f.Authn.SetPassword(f.ctx, tx, directory.User{ID: ann, Kind: "human", Username: "ann"}, "correct horse battery staple", false)
	})
	if err := try(func(tx *db.Tx) error { return Unlink(f.ctx, tx, ann, uuid.New()) }); err != db.ErrNotFound {
		t.Error(err)
	}
	f.do(func(tx *db.Tx) error { return Unlink(f.ctx, tx, ann, c.ID) })

	// Its secret is changed while somebody is at the provider: the code is redeemed with the new one.
	if _, _, err := f.signIn(p, "login", uuid.Nil, func(url.Values) { c = f.save(c, "new") }); err != nil || p.auth != "Basic "+base64.StdEncoding.EncodeToString([]byte("wardreeve:new")) {
		t.Error(p.auth, err)
	}

	// Switched off, it neither starts nor finishes a sign-in.
	c.Enabled = false
	f.do(func(tx *db.Tx) (err error) { c, err = f.Save(f.ctx, tx, c, nil); return err })
	f.do(func(tx *db.Tx) error {
		if x, err := ForEmail(f.ctx, tx, "bob@corp.test"); err != nil || x != nil {
			t.Error(x, err)
		}
		return nil
	})
	var flow string
	f.do(func(tx *db.Tx) (err error) {
		flow, err = f.Authn.Begin(f.ctx, tx, authn.Flow{Kind: "login"})
		return err
	})
	if _, err := f.Start(f.ctx, f.t, flow, "corp", f.site, ""); err == nil {
		t.Error("a sign-in through a connection that is switched off")
	}
	f.do(func(tx *db.Tx) error { return Delete(f.ctx, tx, c.ID) })
	if err := try(func(tx *db.Tx) error { return Delete(f.ctx, tx, c.ID) }); err != db.ErrNotFound {
		t.Error(err)
	}
}

// A provider that describes itself with another name, or sends people and secrets elsewhere.
func TestMetadataRefused(t *testing.T) {
	doc := ""
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.ReplaceAll(doc, "SELF", "http://"+r.Host)))
	}))
	defer idp.Close()
	s := &Service{Net: safehttp.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, true)}
	for _, bad := range []string{
		`{"issuer":"https://evil.test","authorization_endpoint":"SELF/a","token_endpoint":"SELF/t","jwks_uri":"SELF/k"}`,
		`{"issuer":"SELF","authorization_endpoint":"SELF/a","token_endpoint":"http://169.254.169.254/","jwks_uri":"SELF/k"}`,
		`{"issuer":"SELF","authorization_endpoint":"javascript:alert(1)","token_endpoint":"SELF/t","jwks_uri":"SELF/k"}`,
		`{"issuer":"SELF","authorization_endpoint":"SELF/a","token_endpoint":"SELF/t"}`,
		`{"issuer":"SELF","authorization_endpoint":"SELF/a?` + strings.Repeat("x", 10<<10) + `","token_endpoint":"SELF/t","jwks_uri":"SELF/k"}`, // it stays in memory
	} {
		doc = bad
		if _, err := s.discover(t.Context(), idp.URL); err == nil {
			t.Error("accepted", bad)
		}
	}
	doc = `{"issuer":"SELF","authorization_endpoint":"SELF/a","token_endpoint":"SELF/t","jwks_uri":"SELF/k"}`
	if _, err := s.discover(t.Context(), idp.URL); err != nil {
		t.Error(err)
	}
}

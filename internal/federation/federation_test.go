package federation

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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
	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testkit.DropTemplate()
	os.Exit(code)
}

type fix struct {
	*testing.T
	*Service
	ctx  context.Context
	t    uuid.UUID
	site authn.Site
}

func setup(t *testing.T) *fix {
	d := testkit.Open(t)
	box, _ := secret.NewBox("dGVzdHRlc3R0ZXN0dGVzdHRlc3R0ZXN0dGVzdHRlc3Q=")
	ctx := authz.AsSystem(audit.WithOrigin(context.Background(), "", "192.0.2.7", "Test Browser"))
	ten, err := tenant.Create(ctx, d, &keys.Service{Box: box}, "acme", "Acme", nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := &directory.Directory{Authz: authz.NewEngine(d)}
	an := &authn.Service{DB: d, Box: box, Dir: dir, Hash: authn.NewHasher(4)}
	s := &Service{DB: d, Box: box, Dir: dir, Authn: an, Net: safehttp.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}, true)}
	an.Outside = s.Outside
	return &fix{t, s, ctx, ten.ID, authn.Site{Origin: "https://id.test", Base: "https://id.test/t/acme", Host: "id.test", Name: "Acme"}}
}

func (f *fix) do(fn func(*db.Tx) error) {
	f.Helper()
	if err := f.DB.InTenant(f.ctx, f.t, fn); err != nil {
		f.Fatal(err)
	}
}

func (f *fix) save(c Connection, pw string) (out Connection) {
	f.Helper()
	c.Enabled = true
	f.do(func(tx *db.Tx) (err error) { out, err = f.Save(f.ctx, tx, c, &pw); return err })
	return out
}

func (f *fix) user(name string, verified bool) (u directory.User) {
	f.Helper()
	email := name + "@corp.test"
	f.do(func(tx *db.Tx) (err error) {
		u, err = f.Dir.CreateUser(f.ctx, tx, directory.User{Username: name, Email: &email, EmailVerified: verified})
		return err
	})
	return u
}

func (f *fix) group(name string) (g directory.Group) {
	f.Helper()
	f.do(func(tx *db.Tx) (err error) {
		g, err = f.Dir.SaveGroup(f.ctx, tx, directory.Group{Name: name})
		return err
	})
	return g
}

func (f *fix) members(g uuid.UUID) (n int) {
	f.Helper()
	f.do(func(tx *db.Tx) error {
		ts, err := authz.Find(f.ctx, tx, authz.Filter{Object: authz.Ref{Type: "group", ID: g.String()}})
		n = len(ts)
		return err
	})
	return n
}

// provider is an OpenID provider that can misbehave.
type provider struct {
	*httptest.Server
	key, other *ecdsa.PrivateKey
	claims     map[string]any
	unsigned   bool
	nonce      string
	auth       string
	during     func() // the exchange of a code
}

func newProvider(t *testing.T) *provider {
	p := &provider{claims: map[string]any{}}
	p.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.other, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mux := http.NewServeMux()
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": p.URL, "authorization_endpoint": p.URL + "/auth", "token_endpoint": p.URL + "/token", "jwks_uri": p.URL + "/keys", "userinfo_endpoint": p.URL + "/me"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: "1", Use: "sig"}}})
	})
	mux.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"sub": p.claims["userinfo_sub"], "email": "from-userinfo@corp.test", "email_verified": true})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		p.auth = r.Header.Get("Authorization")
		if p.during != nil {
			p.during()
		}
		if len(r.FormValue("code_verifier")) < 43 {
			t.Error("no PKCE verifier")
		}
		c := map[string]any{"iss": p.URL, "aud": "wardreeve", "sub": "s-1", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": p.nonce}
		for k, v := range p.claims {
			c[k] = v
		}
		b, _ := json.Marshal(c)
		k := p.key
		if p.unsigned {
			k = p.other
		}
		s, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: k, KeyID: "1"}}, nil)
		o, _ := s.Sign(b)
		tok, _ := o.CompactSerialize()
		json.NewEncoder(w).Encode(map[string]any{"access_token": "x", "id_token": tok, "token_type": "Bearer"})
	})
	return p
}

// signIn goes through the provider and returns the signed-in user.
func (f *fix) signIn(p *provider, kind string, user uuid.UUID, change func(url.Values)) (string, uuid.UUID, error) {
	f.Helper()
	var flow string
	f.do(func(tx *db.Tx) (err error) {
		in := authn.Flow{Kind: kind, User: user}
		if kind == "link" { // somebody who is signed in
			sess, _, err := session.Create(f.ctx, tx, session.New{UserID: user, AMR: []string{"pwd"}, AAL: 1, Idle: time.Hour, Max: time.Hour})
			if err != nil {
				return err
			}
			in.Session = sess.ID
		}
		flow, err = f.Authn.Begin(f.ctx, tx, in)
		return err
	})
	to, err := f.Start(f.ctx, f.t, flow, "corp", f.site, "")
	if err != nil {
		f.Fatal(err)
	}
	u, _ := url.Parse(to)
	p.nonce = u.Query().Get("nonce")
	q := url.Values{"code": {"c"}, "state": {u.Query().Get("state")}}
	if change != nil {
		change(q)
	}
	if _, err := f.Callback(f.ctx, f.t, flow, "corp", q, f.site); err != nil {
		return flow, uuid.Nil, err
	}
	var st authn.Step
	f.do(func(tx *db.Tx) (err error) { st, err = f.Authn.Next(f.ctx, tx, flow); return err })
	return flow, st.User.ID, nil
}

func TestOpenIDProvider(t *testing.T) {
	f := setup(t)
	p := newProvider(t)
	staff := f.group("Staff")
	c := f.save(Connection{Slug: "corp", Kind: "oidc", Name: "Corp", Settings: Settings{Issuer: p.URL, ClientID: "wardreeve", Domains: []string{"corp.test"}, Groups: map[string]uuid.UUID{"staff": staff.ID}, Attributes: map[string]string{"department": "dept"}, MFA: "claim"}}, "s3cret")

	// Anything wrong with the answer refuses it.
	for name, bad := range map[string]map[string]any{
		"issuer": {"iss": "https://evil.test"}, "audience": {"aud": "other"}, "two audiences": {"aud": []string{"wardreeve", "other"}}, "azp": {"azp": "other"},
		"expired": {"exp": time.Now().Add(-time.Hour).Unix()}, "nonce": {"nonce": "x"}, "future": {"iat": time.Now().Add(time.Hour).Unix()}, "no subject": {"sub": ""}, "userinfo about another": {"userinfo_sub": "s-2"}} {
		p.claims = bad
		if bad["userinfo_sub"] == nil {
			bad["email"] = "eve@elsewhere.test"
		}
		if _, u, err := f.signIn(p, "login", uuid.Nil, nil); err == nil {
			t.Error(name, "accepted for", u)
		}
	}
	p.claims, p.unsigned = map[string]any{"email": "eve@corp.test"}, true
	if _, _, err := f.signIn(p, "login", uuid.Nil, nil); err == nil {
		t.Error("wrong signature accepted")
	}
	p.unsigned = false
	if _, _, err := f.signIn(p, "login", uuid.Nil, func(q url.Values) { q.Set("state", "x") }); err != authn.ErrFlow {
		t.Error("wrong state:", err)
	}

	// The first sign-in creates an account, the next finds it again by subject only.
	p.claims = map[string]any{"email": "ann@corp.test", "email_verified": true, "preferred_username": "ann", "name": "Ann", "groups": []string{"staff", "other"}, "dept": "sales", "amr": []string{"pwd", "mfa"}}
	state := ""
	flow, ann, err := f.signIn(p, "login", uuid.Nil, func(q url.Values) { state = q.Get("state") })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p.auth, "Basic ") {
		t.Error("client secret not sent")
	}
	if _, err := f.Callback(f.ctx, f.t, flow, "corp", url.Values{"code": {"c"}, "state": {state}}, f.site); err != authn.ErrFlow {
		t.Error("answer counted twice:", err)
	}
	s, _, _, err := f.Authn.Finish(f.ctx, f.t, flow)
	if err != nil || s.AAL != 2 || s.Connection == nil || *s.Connection != c.ID || s.UserID != ann {
		t.Errorf("%+v %v", s, err)
	}
	if f.members(staff.ID) != 1 {
		t.Error("group not given")
	}
	p.claims = map[string]any{"email": "renamed@corp.test", "preferred_username": "other", "groups": []string{}}
	if _, again, err := f.signIn(p, "login", uuid.Nil, nil); err != nil || again != ann {
		t.Error("another account:", again, err)
	}
	if f.members(staff.ID) != 0 {
		t.Error("group not taken away")
	}
	f.do(func(tx *db.Tx) error {
		u, err := directory.GetUser(f.ctx, tx, ann)
		if u.Attributes["department"] != nil || *u.Email != "ann@corp.test" {
			t.Error(u)
		}
		return err
	})
}

// Somebody who is still signed in at the provider has not signed in now: an application that asks for a fresh sign-in, and
// everything here that needs one, would take whoever sits at the open browser for the person.
func TestSignedInLongAgo(t *testing.T) {
	f := setup(t)
	p := newProvider(t)
	f.save(Connection{Slug: "corp", Kind: "oidc", Name: "Corp", Settings: Settings{Issuer: p.URL, ClientID: "wardreeve", Domains: []string{"corp.test"}}}, "s3cret")
	then := time.Now().Add(-5 * time.Hour).Truncate(time.Second)
	claims := func(at any) {
		p.claims = map[string]any{"email": "ann@corp.test", "email_verified": true, "auth_time": at}
	}
	start := func(in authn.Flow) (flow string, sent url.Values) {
		in.Kind = "login"
		f.do(func(tx *db.Tx) (err error) { flow, err = f.Authn.Begin(f.ctx, tx, in); return err })
		to, err := f.Start(f.ctx, f.t, flow, "corp", f.site, "")
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(to)
		p.nonce = u.Query().Get("nonce")
		return flow, u.Query()
	}
	back := func(flow string, sent url.Values) (session.Session, error) {
		if _, err := f.Callback(f.ctx, f.t, flow, "corp", url.Values{"code": {"c"}, "state": {sent.Get("state")}}, f.site); err != nil {
			return session.Session{}, err
		}
		s, _, _, err := f.Authn.Finish(f.ctx, f.t, flow)
		return s, err
	}

	claims(then.Unix())
	flow, sent := start(authn.Flow{})
	s, err := back(flow, sent)
	if err != nil || !s.AuthTime.Equal(then) || sent.Has("max_age") {
		t.Fatal("an old sign-in at the provider:", s.AuthTime, err, sent)
	}
	// To sign in again is to sign in again there.
	for name, in := range map[string]authn.Flow{"with a session": {Session: s.ID}, "the client asks": {Fresh: true}} {
		claims(then.Unix())
		if flow, sent = start(in); sent.Get("max_age") != "0" {
			t.Error(name, "the provider is not told:", sent)
		}
		if _, err := back(flow, sent); err == nil {
			t.Error(name, "an old sign-in counts as a new one")
		}
		claims(time.Now().Add(-20 * time.Second).Unix()) // its clock is a little behind
		flow, sent = start(in)
		if s, err := back(flow, sent); err != nil || time.Since(s.AuthTime) > 10*time.Second {
			t.Error(name, s.AuthTime, err)
		}
	}
	// One that does not say when is believed.
	claims(nil)
	flow, sent = start(authn.Flow{Fresh: true})
	if s, err := back(flow, sent); err != nil || time.Since(s.AuthTime) > 10*time.Second {
		t.Error(s.AuthTime, err)
	}
}

// Who gets an existing account (FE-02).
func TestLinking(t *testing.T) {
	f := setup(t)
	p := newProvider(t)
	c := f.save(Connection{Slug: "corp", Kind: "oidc", Name: "Corp", Settings: Settings{Issuer: p.URL, ClientID: "wardreeve", Domains: []string{"corp.test"}}}, "x")
	come := func(sub, email string, verified bool) (uuid.UUID, error) {
		t.Helper()
		p.claims = map[string]any{"sub": sub, "email": email, "email_verified": verified, "preferred_username": strings.Split(email, "@")[0]}
		_, u, err := f.signIn(p, "login", uuid.Nil, nil)
		return u, err
	}
	bob := f.user("bob", true)
	if _, err := come("b", "bob@corp.test", false); err != errExists {
		t.Error("unverified address linked:", err)
	}
	if u, err := come("b", "BOB@corp.test", true); err != nil || u != bob.ID {
		t.Error("not linked:", u, err)
	}
	// A new way into an account is told to its person, and nobody is told about an account that is new.
	if _, err := come("n", "nina@corp.test", true); err != nil {
		t.Error(err)
	}
	f.do(func(tx *db.Tx) error {
		n, err := db.Column[int](f.ctx, tx, `SELECT count(*)::int FROM outbox WHERE tenant_id = $1 AND kind = 'email'`, tx.Tenant)
		if err == nil && n[0] != 1 {
			t.Errorf("%d mails about one connected account", n[0])
		}
		return err
	})
	f.user("claimed", false) // someone registered with an address that they never proved
	if _, err := come("c", "claimed@corp.test", true); err != errExists {
		t.Error("linked to an unproven account:", err)
	}
	boss := f.user("boss", true)
	f.do(func(tx *db.Tx) error {
		return f.Dir.Authz.Assign(f.ctx, tx, authz.Assignment{Role: "user_admin", Scope: authz.Ref{Type: "tenant", ID: f.t.String()}, Subject: authz.Node{Ref: authz.Ref{Type: "user", ID: boss.ID.String()}}})
	})
	if _, err := come("d", "boss@corp.test", true); err != errExists {
		t.Error("an administrator was linked without asking:", err)
	}
	// Signed in, the person can connect it, but not any more once they have ended that session.
	p.claims = map[string]any{"sub": "d"}
	p.claims["email"] = "boss@corp.test"
	if _, _, err := f.signIn(p, "link", boss.ID, func(url.Values) {
		f.do(func(tx *db.Tx) error {
			ids, err := db.Column[uuid.UUID](f.ctx, tx, `SELECT id FROM sessions WHERE tenant_id = $1 AND user_id = $2`, tx.Tenant, boss.ID)
			for _, id := range ids {
				err = errors.Join(err, session.Expel(f.ctx, tx, "x", id))
			}
			return err
		})
	}); err != authn.ErrFlow {
		t.Error("connected although the session has ended:", err)
	}
	if _, _, err := f.signIn(p, "link", boss.ID, nil); err != nil {
		t.Error(err)
	}
	if u, err := come("d", "boss@corp.test", true); err != nil || u != boss.ID {
		t.Error(u, err)
	}
	p.claims = map[string]any{"sub": "b", "email": "x@corp.test"}
	if _, _, err := f.signIn(p, "link", boss.ID, nil); err == nil {
		t.Error("an identity moved to another account")
	}
	// Nobody takes an address with one that the provider does not vouch for. It waits for whoever opens the link.
	if u, err := come("h", "dora@corp.test", false); err != nil {
		t.Error(err)
	} else {
		f.do(func(tx *db.Tx) error {
			if got, err := directory.GetUser(f.ctx, tx, u); err != nil || got.Email != nil {
				t.Errorf("%+v %v", got, err)
			}
			to, err := authn.PendingEmail(f.ctx, tx, u)
			if to != "dora@corp.test" {
				t.Error("no question whether the address is theirs:", to)
			}
			return err
		})
	}
	// A provider speaks only for its domains.
	mail := "zoe@elsewhere.test"
	f.do(func(tx *db.Tx) error {
		_, err := f.Dir.CreateUser(f.ctx, tx, directory.User{Username: "zoe", Email: &mail, EmailVerified: true})
		return err
	})
	if _, err := come("e", mail, true); err != errExists {
		t.Error("linked outside its domains:", err)
	}
	// Taken usernames
	u1, err1 := come("f", "bob@second.test", true)
	if err1 != nil || u1 == bob.ID {
		t.Error(u1, err1)
	}
	f.do(func(tx *db.Tx) error {
		if err := Unlink(f.ctx, tx, u1, c.ID); err == nil {
			t.Error("the last way to sign in was removed")
		}
		c.Settings.Existing = true
		_, err := f.Save(f.ctx, tx, c, nil)
		return err
	})
	if _, err := come("g", "new@corp.test", true); err != errNoAccount {
		t.Error("account created:", err)
	}
	f.do(func(tx *db.Tx) error {
		pw, err := f.secret(f.ctx, tx, c.ID)
		if pw != "x" {
			t.Error("secret lost when nothing new was given")
		}
		return err
	})
}

// The only owner comes without the group that makes them one: they get in, and keep it.
func TestLastOwnerComesWithoutTheGroup(t *testing.T) {
	f := setup(t)
	owners, staff := f.group("Owners"), f.group("Staff")
	c := f.save(Connection{Slug: "corp", Kind: "oidc", Name: "Corp", Settings: Settings{Issuer: "https://corp.test", ClientID: "wardreeve", Groups: map[string]uuid.UUID{"owners": owners.ID, "staff": staff.ID}}}, "x")
	come := func(groups ...string) error {
		return f.DB.InTenant(f.ctx, f.t, func(tx *db.Tx) error {
			_, err := f.resolve(f.ctx, tx, c, Identity{Subject: "s", Username: "sam", Groups: groups}, uuid.Nil)
			return err
		})
	}
	if err := come("owners", "staff"); err != nil {
		t.Fatal(err)
	}
	f.do(func(tx *db.Tx) error {
		return f.Dir.Authz.Assign(f.ctx, tx, authz.Assignment{Role: "owner", Scope: authz.Ref{Type: "tenant", ID: f.t.String()}, Subject: authz.Node{Ref: authz.Ref{Type: "group", ID: owners.ID.String()}, Rel: "member"}})
	})
	if err := come(); err != nil {
		t.Error("the last owner is locked out:", err)
	}
	if f.members(owners.ID) != 1 || f.members(staff.ID) != 0 {
		t.Error(f.members(owners.ID), "owners and", f.members(staff.ID), "of the staff")
	}
}

// People open several windows, and new people arrive together: each gets one account, and nobody an error.
func TestArrivingTogether(t *testing.T) {
	f := setup(t)
	corp := f.save(Connection{Slug: "corp", Kind: "oidc", Name: "Corp", Settings: Settings{Issuer: "https://corp.test", ClientID: "wardreeve"}}, "x")
	for round := range 5 {
		var ids [8]uuid.UUID
		var wg sync.WaitGroup
		for n := range ids {
			wg.Go(func() {
				err := f.DB.InTenant(f.ctx, f.t, func(tx *db.Tx) error {
					id := Identity{Subject: fmt.Sprint(round, "-", n/2), Username: fmt.Sprint("sam", round)} // four people who want the same name, twice each
					u, err := f.resolve(f.ctx, tx, corp, id, uuid.Nil)
					ids[n] = u.ID
					return err
				})
				if err != nil {
					t.Errorf("round %d, %d: %v", round, n, err)
				}
			})
		}
		wg.Wait()
		for n := 0; n < len(ids); n += 2 {
			if ids[n] != ids[n+1] || n > 0 && ids[n] == ids[n-1] {
				t.Error("accounts:", ids)
			}
		}
	}
}

// A delegated administrator must not become someone else through a connection of their own.
func TestConnectionAuthority(t *testing.T) {
	f := setup(t)
	mallory := f.user("mallory", true)
	owners := f.group("Owners")
	f.do(func(tx *db.Tx) error {
		if err := f.Dir.Authz.PutRole(f.ctx, tx, authz.Role{Name: "idp_admin", Permissions: []string{"tenant:connections.write", "tenant:connections.read"}}); err != nil {
			return err
		}
		for role, who := range map[string]authz.Node{"idp_admin": {Ref: authz.Ref{Type: "user", ID: mallory.ID.String()}}, "owner": {Ref: authz.Ref{Type: "group", ID: owners.ID.String()}, Rel: "member"}} {
			if err := f.Dir.Authz.Assign(f.ctx, tx, authz.Assignment{Role: role, Scope: authz.Ref{Type: "tenant", ID: f.t.String()}, Subject: who}); err != nil {
				return err
			}
		}
		return nil
	})
	as := audit.WithOrigin(context.Background(), "user:"+mallory.ID.String(), "", "")
	try := func(c Connection) (out Connection, err error) {
		err = f.DB.InTenant(as, f.t, func(tx *db.Tx) (err error) { out, err = f.Save(as, tx, c, nil); return err })
		return out, err
	}
	base := Settings{Issuer: "https://idp.example.com", ClientID: "x"}
	mine, err := try(Connection{Slug: "mine", Kind: "oidc", Name: "Mine", Settings: base, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Settings){
		"domains":    func(s *Settings) { s.Domains = []string{"corp.test"} },
		"attributes": func(s *Settings) { s.Attributes = map[string]string{"clearance": "x"} },
		"groups":     func(s *Settings) { s.Groups = map[string]uuid.UUID{"x": owners.ID} },
	} {
		c := mine
		change(&c.Settings)
		if _, err := try(c); !errors.Is(err, authz.ErrEscalation) {
			t.Error(name, err)
		}
	}
	// What an owner lets one provider say, nobody else may let another one say, even before anybody came.
	evil := func(s *Settings) { s.Issuer = "https://evil.example.com" }
	for name, c := range map[string]struct{ given, change func(*Settings) }{
		"domains then issuer":     {func(s *Settings) { s.Domains = []string{"corp.test"} }, evil},
		"attributes then issuer":  {func(s *Settings) { s.Attributes = map[string]string{"clearance": "x"} }, evil},
		"groups then issuer":      {func(s *Settings) { s.Groups = map[string]uuid.UUID{"x": owners.ID} }, evil},
		"groups then their claim": {func(s *Settings) { s.Groups = map[string]uuid.UUID{"x": owners.ID} }, func(s *Settings) { s.GroupClaim = "nickname" }},
	} {
		theirs := Connection{Slug: strings.ReplaceAll(name, " ", "-"), Kind: "oidc", Name: name, Settings: base}
		c.given(&theirs.Settings)
		theirs = f.save(theirs, "x")
		theirs.Name = "Renamed"
		if _, err := try(theirs); err != nil {
			t.Error(name, "- a new name was refused:", err)
		}
		c.change(&theirs.Settings)
		if _, err := try(theirs); !errors.Is(err, authz.ErrEscalation) {
			t.Error(name, err)
		}
	}
	// Once accounts hang on it, its issuer cannot be swapped.
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `INSERT INTO external_identities (tenant_id, connection_id, subject, user_id) VALUES ($1,$2,'1',$3)`, tx.Tenant, mine.ID, mallory.ID)
		return err
	})
	mine.Settings.Issuer = "https://evil.example.com"
	if _, err := try(mine); !errors.Is(err, authz.ErrEscalation) {
		t.Error("issuer changed:", err)
	}
}

func TestGitHub(t *testing.T) {
	f := setup(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_secret") != "gs" {
			t.Error("no secret in the body")
		}
		w.Write([]byte(`{"access_token":"t"}`))
	})
	mux.HandleFunc("/api/v3/user", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"id":42,"login":"octo","name":"Octo Cat"}`))
	})
	mux.HandleFunc("/api/v3/user/emails", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"email":"spare@x.test","verified":true},{"email":"octo@x.test","primary":true,"verified":true}]`))
	})
	hub := httptest.NewServer(mux)
	defer hub.Close()
	f.save(Connection{Slug: "corp", Kind: "github", Name: "GitHub", Settings: Settings{Issuer: hub.URL, ClientID: "gh"}}, "gs")
	_, u, err := f.signIn(&provider{}, "login", uuid.Nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.do(func(tx *db.Tx) error {
		x, err := directory.GetUser(f.ctx, tx, u)
		if x.Username != "octo" || *x.Email != "octo@x.test" || !x.EmailVerified {
			t.Errorf("%+v", x)
		}
		return err
	})
}

func ldapJar(t *testing.T) string {
	jar := os.Getenv("WARDREEVE_TEST_LDAP_JAR")
	if jar == "" {
		if os.Getenv("WARDREEVE_TEST_REQUIRE_LDAP") != "" {
			t.Fatal("WARDREEVE_TEST_LDAP_JAR is not set")
		}
		t.Skip("WARDREEVE_TEST_LDAP_JAR is not set")
	}
	return jar
}

// ldapServer runs the UnboundID in-memory directory server, a real LDAP implementation. more are its
// options, such as those for TLS.
func ldapServer(t *testing.T, more ...string) string {
	jar := ldapJar(t)
	ldif := filepath.Join(t.TempDir(), "d.ldif")
	os.WriteFile(ldif, []byte(`dn: dc=corp,dc=test
objectClass: domain
dc: corp

dn: ou=people,dc=corp,dc=test
objectClass: organizationalUnit
ou: people

dn: uid=ann,ou=people,dc=corp,dc=test
objectClass: inetOrgPerson
uid: ann
cn: Ann Archer
sn: Archer
mail: ann@corp.test
departmentNumber: 7
userPassword: ann-directory-password

dn: uid=ben*,ou=people,dc=corp,dc=test
objectClass: inetOrgPerson
uid: ben*
cn: Ben
sn: B
mail: ben@corp.test
userPassword: ben-directory-password

dn: cn=staff,dc=corp,dc=test
objectClass: groupOfNames
cn: staff
member: uid=ann,ou=people,dc=corp,dc=test
`), 0o600)
	java := "java"
	if h := os.Getenv("JAVA_HOME"); h != "" {
		java = filepath.Join(h, "bin", "java")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	cmd := exec.Command(java, append([]string{"-jar", jar, "in-memory-directory-server", "--baseDN", "dc=corp,dc=test", "--port", port, "--ldifFile", ldif,
		"--additionalBindDN", "cn=reader", "--additionalBindPassword", "reader-password"}, more...)...)
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	ready := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.Contains(sc.Text(), "istening") {
				ready <- true
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(30 * time.Second):
		t.Fatal("the directory server did not start")
	}
	return "ldap://127.0.0.1:" + port
}

// certificate makes a key store for the directory server, and the certificate in it as PEM.
func certificate(t *testing.T, names string) (store, pem string) {
	keytool := "keytool"
	if h := os.Getenv("JAVA_HOME"); h != "" {
		keytool = filepath.Join(h, "bin", "keytool")
	}
	store = filepath.Join(t.TempDir(), "store.p12")
	if out, err := exec.Command(keytool, "-genkeypair", "-alias", "dir", "-keyalg", "EC", "-dname", "CN=directory", "-ext", "san="+names, "-validity", "2",
		"-storetype", "PKCS12", "-keystore", store, "-storepass", "store-password").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	out, err := exec.Command(keytool, "-exportcert", "-rfc", "-alias", "dir", "-keystore", store, "-storepass", "store-password").Output()
	if err != nil {
		t.Fatal(err)
	}
	return store, string(out)
}

// People sign in through an encrypted connection, and only to the server whose certificate is expected.
func TestLDAPEncrypted(t *testing.T) {
	ldapJar(t)
	store, ca := certificate(t, "ip:127.0.0.1")
	_, stranger := certificate(t, "ip:127.0.0.1")
	elsewhere, otherName := certificate(t, "dns:directory.corp.test")
	with := func(store string, how string) []string {
		return []string{how, "--keyStorePath", store, "--keyStorePassword", "store-password"}
	}
	check := func(t *testing.T, how, at string) {
		f := setup(t)
		l := LDAP{URL: at, StartTLS: how == "starttls", BindDN: "cn=reader", BaseDN: "dc=corp,dc=test", CA: ca}
		c := f.save(Connection{Slug: how, Kind: "ldap", Name: how, Settings: Settings{LDAP: &l}}, "reader-password")
		if id, err := f.Test(f.ctx, f.t, c.ID, "ann"); err != nil || id == nil || id.Username != "ann" {
			t.Errorf("%s: %+v %v", how, id, err)
		}
		// What is counted lies above the encryption: below it, the directory decides when we write.
		if line, err := f.reach(&l); err != nil {
			t.Error(err)
		} else {
			if _, ok := line.Conn.(*tls.Conn); !ok {
				t.Errorf("%s: %T", how, line.Conn)
			}
			line.Close()
		}
		var flow string
		f.do(func(tx *db.Tx) (err error) {
			flow, err = f.Authn.Begin(f.ctx, tx, authn.Flow{Kind: "login"})
			return err
		})
		if err := f.Authn.Password(f.ctx, f.t, flow, "ann", "ann-directory-password"); err != nil {
			t.Errorf("%s: sign-in: %v", how, err)
		}
		for name, ca := range map[string]string{"the system's authorities": "", "another authority": stranger} {
			l := *c.Settings.LDAP
			l.CA = ca
			if conn, err := f.dial(&l); err == nil {
				conn.Close()
				t.Errorf("%s: a certificate that %s did not sign was accepted", how, name)
			}
		}
	}
	t.Run("ldaps", func(t *testing.T) {
		check(t, "ldaps", strings.Replace(ldapServer(t, with(store, "--useSSL")...), "ldap:", "ldaps:", 1))
	})
	t.Run("starttls", func(t *testing.T) { check(t, "starttls", ldapServer(t, with(store, "--useStartTLS")...)) })
	t.Run("another host", func(t *testing.T) {
		l := LDAP{URL: strings.Replace(ldapServer(t, with(elsewhere, "--useSSL")...), "ldap:", "ldaps:", 1), CA: otherName}
		var name x509.HostnameError
		if conn, err := setup(t).dial(&l); !errors.As(err, &name) {
			t.Errorf("the certificate of another host: %v %v", conn, err)
		}
	})
	t.Run("expired", func(t *testing.T) {
		// The directory server of these tests refuses to start with such a certificate, so this one only shakes hands.
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		form := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true}
		der, err := x509.CreateCertificate(rand.Reader, form, form, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			if c, err := ln.Accept(); err == nil {
				c.(*tls.Conn).Handshake()
				c.Close()
			}
		}()
		l := LDAP{URL: "ldaps://" + ln.Addr().String(), CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
		var over x509.CertificateInvalidError
		if conn, err := setup(t).dial(&l); !errors.As(err, &over) || over.Reason != x509.Expired {
			t.Errorf("a certificate that is over: %v %v", conn, err)
		}
	})
	t.Run("an authority of the installation", func(t *testing.T) {
		f, pool := setup(t), x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(ca))
		l := LDAP{URL: strings.Replace(ldapServer(t, with(store, "--useSSL")...), "ldap:", "ldaps:", 1)}
		f.Net = safehttp.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, true, pool)
		conn, err := f.dial(&l)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	})
}

// Neither a filter nor the answers of a directory take the server away from others.
func TestHostileDirectory(t *testing.T) {
	f := setup(t)
	l := LDAP{URL: "ldaps://ldap.test", BindDN: "cn=reader", BaseDN: "dc=corp", Filter: "(" + strings.Repeat("!", 3<<20) + "(uid={login}))"}
	if err := l.check(f.Net); err == nil {
		t.Error("a filter with three million levels was accepted")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sent := make(chan int64, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 1000))
		c.Write([]byte{0x04, 0x84, 0x7f, 0xff, 0xff, 0xf0}) // a text of almost 2 GiB
		c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		n, _ := io.Copy(c, io.LimitReader(zeros{}, 1<<30))
		sent <- n
	}()
	// The names of attributes stand in filters as well, also those that an older version has saved.
	for _, name := range []string{"!(a", "a=*)(b", strings.Repeat("a", 200), "b c"} {
		for _, x := range []LDAP{{ID: name}, {Username: name}} {
			x.URL, x.BindDN, x.BaseDN = l.URL, l.BindDN, l.BaseDN
			if err := x.check(f.Net); err == nil {
				t.Errorf("an attribute called %.20q was accepted", name)
			}
			if _, err := f.search(&x, "x"); !errors.As(err, new(authz.Invalid)) {
				t.Errorf("an attribute called %.20q was used: %v", name, err)
			}
		}
	}
	for _, name := range []string{"entryUUID", "userCertificate;binary", "2.5.4.3"} {
		if !attribute.MatchString(name) {
			t.Error(name, "was refused")
		}
	}
	l.URL, l.Filter, l.ID, l.Username = "ldap://"+ln.Addr().String(), "", "entryUUID", "uid"
	if _, err := f.search(&l, "x"); err == nil {
		t.Error("a bind without an answer worked")
	}
	if n := <-sent; n > 64<<20 {
		t.Errorf("%d MiB were read", n>>20)
	}
}

// Nor do many messages of a size that is allowed.
func TestTalkativeDirectory(t *testing.T) {
	f := setup(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sent := make(chan int64, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 1000))
		c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		// An answer to a question that nobody asked, with a text of a megabyte.
		body := append([]byte{0x02, 0x01, 0x63, 0x78, 0x83, 0x10, 0x00, 0x05, 0x04, 0x83, 0x10, 0x00, 0x00}, make([]byte, 1<<20)...)
		message := append([]byte{0x30, 0x83, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
		n := int64(0)
		for range 500 {
			k, err := c.Write(message)
			if n += int64(k); err != nil {
				break
			}
		}
		sent <- n
	}()
	if _, err := f.search(&LDAP{URL: "ldap://" + ln.Addr().String(), BindDN: "cn=reader", BaseDN: "dc=corp", ID: "entryUUID", Username: "uid"}, "x"); err == nil {
		t.Error("a bind without an answer worked")
	}
	if n := <-sent; n > 64<<20 {
		t.Errorf("%d MiB were read", n>>20)
	}
	// One connection asks about everybody, so what counts is each answer.
	here, there := net.Pipe()
	defer there.Close()
	line := &short{Conn: here}
	go func() {
		for question := make([]byte, 1); ; {
			if _, err := there.Read(question); err != nil {
				return
			}
			there.Write(make([]byte, 5<<20))
		}
	}()
	for range 4 {
		if _, err := line.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(line, make([]byte, 5<<20)); err != nil {
			t.Fatal(err)
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestLDAP(t *testing.T) {
	f := setup(t)
	at := ldapServer(t)
	staff := f.group("Staff")
	c := f.save(Connection{Slug: "corp", Kind: "ldap", Name: "Corp directory", Settings: Settings{Groups: map[string]uuid.UUID{"staff": staff.ID}, Attributes: map[string]string{"department": "departmentNumber"},
		LDAP: &LDAP{URL: at, BindDN: "cn=reader", BaseDN: "dc=corp,dc=test", GroupBase: "dc=corp,dc=test"}}}, "reader-password")
	in := func(login, pw string) (uuid.UUID, error) {
		t.Helper()
		f.do(func(tx *db.Tx) error {
			_, err := tx.Exec(f.ctx, `DELETE FROM throttles WHERE tenant_id = $1`, tx.Tenant)
			return err
		})
		var flow string
		f.do(func(tx *db.Tx) (err error) {
			flow, err = f.Authn.Begin(f.ctx, tx, authn.Flow{Kind: "login"})
			return err
		})
		if err := f.Authn.Password(f.ctx, f.t, flow, login, pw); err != nil {
			return uuid.Nil, err
		}
		s, _, _, err := f.Authn.Finish(f.ctx, f.t, flow)
		return s.UserID, err
	}
	for name, x := range map[string][2]string{"wrong password": {"ann", "x"}, "empty password": {"ann", ""}, "blank": {"ann", " "}, "wildcard": {"an*", "ann-directory-password"}, "injection": {"x)(|(uid=ann)", "ann-directory-password"},
		"other's password": {"ann", "ben-directory-password"}, "unknown": {"nobody", "ann-directory-password"}} {
		if u, err := in(x[0], x[1]); err != authn.ErrWrong {
			t.Error(name, u, err)
		}
	}
	// However a directory lets one person be called, guesses at them count together.
	many := c
	names := *c.Settings.LDAP
	names.Filter, many.Settings.LDAP = "(|(uid={login})(cn={login})(sn={login}))", &names
	f.save(many, "reader-password")
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `DELETE FROM throttles WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	slowed := false
	for i := range 9 {
		var flow string
		f.do(func(tx *db.Tx) (err error) {
			flow, err = f.Authn.Begin(f.ctx, tx, authn.Flow{Kind: "login"})
			return err
		})
		err := f.Authn.Password(f.ctx, f.t, flow, []string{"ann", "Ann Archer", "Archer"}[i%3], "guess")
		slowed = slowed || errors.As(err, new(authn.ErrThrottled))
	}
	if !slowed {
		t.Error("each name has guesses of its own")
	}
	f.save(c, "reader-password")
	ann, err := in("ann", "ann-directory-password")
	if err != nil {
		t.Fatal(err)
	}
	if again, err := in("ANN", "ann-directory-password"); err != nil || again != ann {
		t.Error("another account:", again, err)
	}
	if _, err := in("ben*", "ben-directory-password"); err != nil { // a real star in a name still works
		t.Error(err)
	}
	if f.members(staff.ID) != 1 {
		t.Error("group not given")
	}
	f.do(func(tx *db.Tx) error {
		u, err := directory.GetUser(f.ctx, tx, ann)
		if u.Attributes["department"] != "7" || u.Name != "Ann Archer" || *u.Email != "ann@corp.test" {
			t.Errorf("%+v", u)
		}
		return err
	})
	if id, err := f.Test(f.ctx, f.t, c.ID, "ann"); err != nil || id == nil || id.Username != "ann" {
		t.Error(id, err)
	}
	pw, wrongPW := "reader-password", "x"
	if got, err := f.Try(f.ctx, f.t, c, &pw, ""); err != nil || len(got) != 2 || got[0].Result != "ok" || got[1].Result != "ok" {
		t.Error(got, err)
	}
	if got, err := f.Try(f.ctx, f.t, c, &wrongPW, ""); err != nil || len(got) != 1 || got[0].Result != "failed" {
		t.Error(got, err)
	}
	// Someone who leaves the directory loses access here.
	conn, err := f.search(c.Settings.LDAP, "reader-password")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := f.Sweep(f.ctx, f.t); err != nil || f.members(staff.ID) != 1 {
		t.Error("sweep changed something:", err)
	}
	// Settings under which nobody is found any more are a mistake, not everybody's farewell.
	wrong := c
	l := *c.Settings.LDAP
	l.ID, wrong.Settings.LDAP = "uid", &l
	f.save(wrong, "reader-password")
	if err := f.Sweep(f.ctx, f.t); err == nil {
		t.Error("nobody was found, and nobody hears of it")
	}
	f.do(func(tx *db.Tx) error {
		if u, err := directory.GetUser(f.ctx, tx, ann); err != nil || u.Status != "active" {
			t.Error(u.Status, err)
		}
		return nil
	})
	// A filter that finds two people signs in neither.
	l.ID, l.Filter = "", "(|(uid={login})(sn={login}))"
	f.save(wrong, "reader-password")
	if err := conn.Add(&ldap.AddRequest{DN: "uid=zed,ou=people,dc=corp,dc=test", Attributes: []ldap.Attribute{{Type: "objectClass", Vals: []string{"inetOrgPerson"}}, {Type: "cn", Vals: []string{"Z"}}, {Type: "sn", Vals: []string{"ann"}}, {Type: "userPassword", Vals: []string{"zed-directory-password"}}}}); err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{"ann-directory-password", "zed-directory-password"} {
		if u, err := in("ann", pw); err == nil {
			t.Error("two entries match, and one of them was taken:", u)
		}
	}
	f.save(c, "reader-password")
	if err := conn.Del(&ldap.DelRequest{DN: "uid=ann,ou=people,dc=corp,dc=test"}); err != nil {
		t.Fatal(err)
	}
	if err := f.Sweep(f.ctx, f.t); err != nil {
		t.Fatal(err)
	}
	f.do(func(tx *db.Tx) error {
		u, err := directory.GetUser(f.ctx, tx, ann)
		if u.Status != "suspended" {
			t.Error("still", u.Status)
		}
		return err
	})
	// The last owner stays when the directory no longer knows them, and that keeps nobody else here.
	ben, err := in("ben*", "ben-directory-password")
	if err != nil {
		t.Fatal(err)
	}
	zed, err := in("zed", "zed-directory-password")
	if err != nil {
		t.Fatal(err)
	}
	f.do(func(tx *db.Tx) error {
		return f.Dir.Authz.Assign(f.ctx, tx, authz.Assignment{Role: "owner", Scope: authz.Ref{Type: "tenant", ID: f.t.String()}, Subject: authz.Node{Ref: authz.Ref{Type: "user", ID: zed.String()}}})
	})
	for _, dn := range []string{"uid=zed", `uid=ben\2a`} {
		if err := conn.Del(&ldap.DelRequest{DN: dn + ",ou=people,dc=corp,dc=test"}); err != nil {
			t.Fatal(err)
		}
	}
	f.do(func(tx *db.Tx) error { // others are still there
		_, err := tx.Exec(f.ctx, `DELETE FROM external_identities WHERE tenant_id = $1 AND user_id = $2`, tx.Tenant, ann)
		return err
	})
	comes := func(name string) {
		if err := conn.Add(&ldap.AddRequest{DN: "uid=" + name + ",ou=people,dc=corp,dc=test", Attributes: []ldap.Attribute{{Type: "objectClass", Vals: []string{"inetOrgPerson"}}, {Type: "cn", Vals: []string{name}}, {Type: "sn", Vals: []string{name}}, {Type: "userPassword", Vals: []string{name + "-password"}}}}); err != nil {
			t.Fatal(err)
		}
		if _, err := in(name, name+"-password"); err != nil {
			t.Fatal(err)
		}
	}
	comes("kim")
	if err := f.Sweep(f.ctx, f.t); !errors.Is(err, authz.ErrLastOwner) {
		t.Error("nobody hears that the last owner is gone:", err)
	}
	f.do(func(tx *db.Tx) error {
		z, _ := directory.GetUser(f.ctx, tx, zed)
		b, err := directory.GetUser(f.ctx, tx, ben)
		if z.Status != "active" || b.Status != "suspended" {
			t.Error("the last owner is", z.Status, "and the other", b.Status)
		}
		return err
	})
	// One odd entry does not keep the others here.
	odd := c
	odd.ID, odd.Slug, odd.Settings.Attributes, odd.Settings.Groups = uuid.Nil, "odd", nil, nil
	odd.Settings.LDAP = &LDAP{URL: at, BindDN: "cn=reader", BaseDN: "dc=corp,dc=test", ID: "employeeNumber"}
	odd = f.save(odd, "reader-password")
	link := map[string]uuid.UUID{}
	for _, number := range []string{"1", "2", "3"} {
		f.do(func(tx *db.Tx) error {
			u, err := f.Dir.CreateUser(f.ctx, tx, directory.User{Username: "odd" + number, Status: "active"})
			if err != nil {
				return err
			}
			link[number] = u.ID
			_, err = tx.Exec(f.ctx, `INSERT INTO external_identities (tenant_id, connection_id, subject, user_id) VALUES ($1,$2,$3,$4)`, tx.Tenant, odd.ID, number, u.ID)
			return err
		})
	}
	for name, number := range map[string]string{"twin1": "1", "twin2": "1", "other": "2"} { // 1 is there twice, and 3 has left
		if err := conn.Add(&ldap.AddRequest{DN: "uid=" + name + ",ou=people,dc=corp,dc=test", Attributes: []ldap.Attribute{{Type: "objectClass", Vals: []string{"inetOrgPerson"}}, {Type: "cn", Vals: []string{name}}, {Type: "sn", Vals: []string{name}}, {Type: "employeeNumber", Vals: []string{number}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Sweep(f.ctx, f.t); !errors.Is(err, errMany) {
		t.Error("nobody hears of two entries for one person:", err)
	}
	f.do(func(tx *db.Tx) error {
		for number, want := range map[string]string{"1": "active", "2": "active", "3": "suspended"} {
			if u, err := directory.GetUser(f.ctx, tx, link[number]); err != nil || u.Status != want {
				t.Error("number", number, "is", u.Status, err)
			}
		}
		return nil
	})
	// A broken directory is not taken as everyone having left.
	bad := c
	bad.Settings.LDAP = &LDAP{URL: at, BindDN: "cn=reader", BaseDN: "ou=people,dc=corp,dc=test", Filter: "(uid={login})", ID: "entryUUID", Username: "uid", StartTLS: true}
	if _, err := f.search(bad.Settings.LDAP, "reader-password"); err == nil {
		t.Error("StartTLS was skipped by a server that does not offer it")
	}
}

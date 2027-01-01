package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/governance"
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/ops"
	"github.com/bloopdex/wardreeve/internal/safehttp"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/google/uuid"
)

func TestMain(m *testing.M) { defer testkit.DropTemplate(); m.Run() }

// pages stands in for the web pages: only the session matters here.
type pages struct{ oauth.UI }

func (pages) Session(r *http.Request, tx *db.Tx) (*session.Session, error) {
	ck, err := r.Cookie("sid")
	if err != nil {
		return nil, nil
	}
	s, err := session.Get(r.Context(), tx, ck.Value)
	if err == db.ErrNotFound {
		return nil, nil
	}
	return &s, err
}

type fix struct {
	*testing.T
	*Server
	ctx     context.Context
	handler func(http.ResponseWriter, *http.Request, oauth.Site)
	acme    space
	other   space
	ifMatch string // sent with the next call
	from    string // address of the caller, if not 192.0.2.9
}

type txn = db.Tx

// space is a tenant with an owner, an ordinary user and an application with a policy.
type space struct {
	site        oauth.Site
	owner, user directory.User
	ownerSID    string
	userSID     string
	app         authz.App
	group       directory.Group
}

func siteOf(t tenant.Tenant) oauth.Site {
	return oauth.Site{Site: authn.Site{Origin: "https://id.test", Base: "https://id.test/t/" + t.Slug, Host: "id.test", Name: t.Name}, Tenant: t}
}

const model = `{"types":{"document":{"relations":{"owner":{"subjects":["user"]},"viewer":{"subjects":["user","group#member","user:*"]}},
	"actions":{"read":["owner","viewer"],"write":["owner"],"shred":[]},"attributes":{"class":"string?"}}}}`

func setup(t *testing.T) *fix {
	d := testkit.Open(t)
	box, _ := secret.NewBox("dGVzdHRlc3R0ZXN0dGVzdHRlc3R0ZXN0dGVzdHRlc3Q=")
	ctx := authz.AsSystem(audit.WithOrigin(context.Background(), "", "192.0.2.7", "Test Browser"))
	eng := authz.NewEngine(d)
	net := safehttp.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, true)
	dir := &directory.Directory{Authz: eng}
	an := &authn.Service{DB: d, Box: box, Dir: dir, Hash: authn.NewHasher(4)}
	f := &fix{T: t, ctx: ctx, Server: &Server{OAuth: &oauth.Server{DB: d, Keys: &keys.Service{Box: box}, Authz: eng, Authn: an, Net: net, UI: pages{}}, Box: box, Net: net,
		Fed: &federation.Service{DB: d, Box: box, Dir: dir, Net: net, Authn: an}, Gov: &governance.Service{Authz: eng, Authn: an}, SiteOf: siteOf,
		LookupTXT: func(context.Context, string) ([]string, error) { return nil, fmt.Errorf("no such host") }}}
	f.handler = f.Handler()
	f.acme, f.other = f.space("acme"), f.space("other")
	return f
}

func (f *fix) in(sp *space, fn func(*db.Tx) error) {
	f.Helper()
	if err := f.OAuth.DB.InTenant(f.ctx, sp.site.Tenant.ID, fn); err != nil {
		f.Fatal(err)
	}
}

func (f *fix) space(slug string) (sp space) {
	f.Helper()
	in := ops.NewTenant{Slug: slug, Name: strings.ToUpper(slug)}
	in.Owner.Username = "olga"
	ten, err := ops.CreateTenant(f.ctx, f.OAuth, siteOf, in)
	if err != nil {
		f.Fatal(err)
	}
	sp.site = siteOf(ten.Tenant)
	f.in(&sp, func(tx *db.Tx) (err error) {
		if sp.owner, err = directory.FindLogin(f.ctx, tx, "olga"); err != nil {
			return err
		}
		sp.owner.Status = "active"
		if sp.owner, err = f.OAuth.Authn.Dir.UpdateUser(f.ctx, tx, sp.owner); err != nil {
			return err
		}
		sp.group, err = f.OAuth.Authn.Dir.SaveGroup(f.ctx, tx, directory.Group{Name: "Staff"})
		if err != nil {
			return err
		}
		if sp.app, err = authz.SaveApp(f.ctx, tx, authz.App{Slug: "docs", Name: "Documents"}); err != nil {
			return err
		}
		n, err := authz.SaveDraft(f.ctx, tx, sp.app.ID, 0, authz.Version{Model: json.RawMessage(model)})
		if err != nil {
			return err
		}
		if err := authz.Submit(f.ctx, tx, sp.app.ID, n); err != nil {
			return err
		}
		return f.OAuth.Authz.Activate(f.ctx, tx, sp.app.ID, n)
	})
	sp.user = f.person(&sp, "ulf")
	sp.ownerSID, sp.userSID = f.login(&sp, sp.owner, 2), f.login(&sp, sp.user, 1)
	return sp
}

func (f *fix) person(sp *space, name string) (u directory.User) {
	f.Helper()
	f.in(sp, func(tx *db.Tx) (err error) {
		email := name + "@" + sp.site.Tenant.Slug + ".test"
		u, err = f.OAuth.Authn.Dir.CreateUser(f.ctx, tx, directory.User{Username: name, Email: &email, EmailVerified: true})
		return err
	})
	return u
}

// renew reads the tenant again, as the server does for each request.
func (f *fix) renew(sp *space) {
	f.Helper()
	f.in(sp, func(tx *db.Tx) error {
		t, err := tenant.Get(f.ctx, tx)
		sp.site = siteOf(t)
		return err
	})
}

func (f *fix) login(sp *space, u directory.User, aal int) (sid string) {
	f.Helper()
	f.in(sp, func(tx *db.Tx) (err error) {
		_, sid, err = session.Create(f.ctx, tx, session.New{UserID: u.ID, AMR: []string{"pwd"}, AAL: aal, Idle: time.Hour, Max: time.Hour})
		return err
	})
	return sid
}

func (f *fix) assign(sp *space, u directory.User, role string, scope authz.Ref) {
	f.Helper()
	f.in(sp, func(tx *db.Tx) error {
		return f.OAuth.Authz.Assign(f.ctx, tx, authz.Assignment{Role: role, Scope: scope, Subject: authz.Node{Ref: authz.Ref{Type: "user", ID: u.ID.String()}}})
	})
}

func (sp *space) tenant() authz.Ref { return authz.Ref{Type: "tenant", ID: sp.site.Tenant.ID.String()} }

type answer struct {
	status int
	body   map[string]any
	head   http.Header
	raw    string
}

func (a answer) str(k string) string { s, _ := a.body[k].(string); return s }
func (a answer) items() []any        { s, _ := a.body["items"].([]any); return s }

// call sends a request. cred is a session ("sid ..."), or an Authorization header.
func (f *fix) call(sp *space, cred, method, path string, body any) answer {
	f.Helper()
	var rd *strings.Reader
	switch b := body.(type) {
	case nil:
		rd = strings.NewReader("")
	case string:
		rd = strings.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = strings.NewReader(string(raw))
	}
	from := "192.0.2.9"
	if f.from != "" {
		from = f.from
	}
	r := httptest.NewRequestWithContext(audit.WithOrigin(context.Background(), "", from, "Test"), method, path, rd)
	r.Header.Set("Content-Type", "application/json")
	if h, ok := strings.CutPrefix(cred, "auth "); ok {
		r.Header.Set("Authorization", h)
	} else if cred != "" {
		r.AddCookie(&http.Cookie{Name: "sid", Value: cred})
		r.Header.Set("X-Requested-With", "fetch")
	}
	if f.ifMatch != "" {
		r.Header.Set("If-Match", f.ifMatch)
	}
	w := httptest.NewRecorder()
	f.handler(w, r, sp.site)
	a := answer{status: w.Code, head: w.Header(), raw: w.Body.String()}
	json.Unmarshal(w.Body.Bytes(), &a.body)
	return a
}

// ok is call that must succeed.
func (f *fix) ok(sp *space, cred, method, path string, body any) answer {
	f.Helper()
	a := f.call(sp, cred, method, path, body)
	if a.status >= 300 {
		f.Fatalf("%s %s: %d %s", method, path, a.status, a.raw)
	}
	return a
}

// no is call that must be refused with a status and code.
func (f *fix) no(sp *space, cred, method, path string, body any, status int, code string) answer {
	f.Helper()
	a := f.call(sp, cred, method, path, body)
	if a.status != status || code != "" && a.str("code") != code {
		f.Errorf("%s %s: got %d %s, want %d %s", method, path, a.status, a.raw, status, code)
	}
	return a
}

type m = map[string]any

var _ = uuid.Nil

func parsed(s string) (v any) { json.Unmarshal([]byte(s), &v); return v }

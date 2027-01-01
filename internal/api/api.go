// Package api serves the management and decision API of a tenant. Every endpoint is an entry in one
// table that names the permission it needs; the OpenAPI description comes from the same table.
package api

import (
	"bytes"
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/governance"
	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/safehttp"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/google/uuid"
)

// Server holds what the endpoints need.
type Server struct {
	OAuth     *oauth.Server // with the database, keys, authentication and the decision engine
	Fed       *federation.Service
	Gov       *governance.Service
	Box       *secret.Box
	Net       *safehttp.Client
	LookupTXT func(context.Context, string) ([]string, error)
	SiteOf    func(tenant.Tenant) oauth.Site // the address of another tenant
	Version   string
	Platform  func(context.Context) (Platform, error) // the state of this instance
	Stopping  <-chan struct{}                         // closed when the server stops: whoever waits for a change is answered

	routes []Route
	reads  map[string]*Route // single objects, by path
	mux    *http.ServeMux
}

// Route is one endpoint.
type Route struct {
	Method, Path string
	// Need is the permission: "tenant:users.read", or with a path parameter "application:write" and
	// "group:read". Alternatives are separated by "|". Empty: any signed-in caller. "body": what the
	// request names decides, and the handler checks it.
	Need    string
	Scope   string // of an access token; empty: admin
	Summary string
	Browser bool // only from a browser session: these change how the caller signs in
	Fresh   bool // a browser session must have signed in within the last hour
	NoTx    bool // the handler talks to the network, or to other tenants, and opens transactions itself
	Created bool // answers 201
	Snap    bool // everything is read from one snapshot, for decisions
	AuthZEN bool // follows that standard: unknown fields are ignored, other content types refused

	in, out reflect.Type
	run     func(*Call, any) (any, error)
}

// Call is one authenticated request.
type Call struct {
	context.Context
	*Server
	Tx     *db.Tx
	Site   oauth.Site
	Caller Caller
	App    authz.App          // of a path with {app}
	Group  directory.Group    // of a path with {group}
	people map[string]subject // by the tokens of questions
	gone   bool               // the caller deletes their own account, and what they came with goes along
	r      *http.Request
}

// Caller is who sent a request, and what is known about their sign-in.
type Caller struct {
	User   uuid.UUID
	Client string // ID of the OAuth client, if any
	App    string // slug of that client's application, or of the API token's
	Scopes []string
	Auth   authz.Session
	Sess   *session.Session // of a browser
	From   uuid.UUID        // the session that an access token came from, if any
	Token  uuid.UUID        // the API token, if it was one
	Grant  uuid.UUID        // what an access token came from, if a person gave it
	Own    bool             // the client is one that may handle what people sign in with
	stale  bool             // nobody noted in the last hour that the API token is used
}

func route[I, O any](method, path, need, summary string, fn func(*Call, I) (O, error), more ...func(*Route)) Route {
	r := Route{Method: method, Path: path, Need: need, Summary: summary, in: reflect.TypeFor[I](), out: reflect.TypeFor[O](),
		run: func(c *Call, in any) (any, error) { return fn(c, *in.(*I)) }}
	for _, m := range more {
		m(&r)
	}
	return r
}

func scope(s string) func(*Route) { return func(r *Route) { r.Scope = s } }
func browser(r *Route)            { r.Browser, r.Fresh = true, true }

// manage is for the account page, and for applications of the tenant that have one of their own.
func manage(r *Route)  { r.Browser, r.Fresh, r.Scope = true, true, oauth.ScopeManage }
func fresh(r *Route)   { r.Fresh = true }
func noTx(r *Route)    { r.NoTx = true }
func created(r *Route) { r.Created = true }
func snap(r *Route)    { r.Snap = true }
func authzen(r *Route) { r.Snap, r.AuthZEN, r.Scope = true, true, oauth.ScopeCheck }

type none struct{}

// Page is part of a list. Next is the "after" value of the next page.
type Page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next,omitempty"`
}

func page[T any](items []T, limit int, key func(T) string) Page[T] {
	p := Page[T]{Items: items}
	if len(items) == limit && limit > 0 {
		p.Next = key(items[limit-1])
	}
	return p
}

func all[T any](items []T, err error) (Page[T], error) {
	if items == nil {
		items = []T{}
	}
	return Page[T]{Items: items}, err
}

func limited(n int) int {
	if n <= 0 {
		return 50
	}
	return min(n, 500)
}

// ---------------------------------------------------------------- errors

// Problem is an error answer (RFC 9457).
type Problem struct {
	Type     string             `json:"type"`
	Title    string             `json:"title"`
	Status   int                `json:"status"`
	Code     string             `json:"code"`
	Detail   string             `json:"detail,omitempty"`
	Required []authz.Obligation `json:"required,omitempty"` // what would turn a refusal into a permit
	Findings any                `json:"findings,omitempty"` // of a policy version
}

func (p Problem) Error() string { return p.Code + ": " + p.Detail }

func problem(status int, code, detail string) Problem {
	return Problem{Type: "about:blank", Title: http.StatusText(status), Status: status, Code: code, Detail: detail}
}

func bad(f string, a ...any) error { return problem(400, "invalid", fmt.Sprintf(f, a...)) }

// problemOf translates the errors of the services. Everything unknown is a 503 without details:
// the caller was not served, and the reason is in the log.
func problemOf(err error) Problem {
	var p Problem
	var inv authz.Invalid
	var rej authz.Rejected
	var sod authz.ErrConflict
	var full db.Full
	var wait authn.ErrThrottled
	var oe *oauth.Error
	switch {
	case errors.As(err, &p):
		return p
	case errors.As(err, new(errType)):
		return problem(400, "invalid", err.Error())
	case errors.Is(err, directory.ErrTaken):
		return problem(409, "taken", err.Error())
	case errors.As(err, &rej):
		p = problem(422, "policy_rejected", err.Error())
		p.Findings = rej
		return p
	case errors.As(err, &full):
		return problem(409, "limit_reached", full.Error())
	case errors.As(err, &sod):
		return problem(409, "separation_of_duties", err.Error())
	case errors.As(err, &inv):
		return problem(400, "invalid", inv.Msg)
	case db.BadText(err):
		return problem(400, "invalid", "The text contains characters that are not allowed.")
	case errors.Is(err, db.ErrNotFound):
		return problem(404, "not_found", "There is no such object.")
	case errors.Is(err, authz.ErrEscalation):
		return problem(403, "escalation", err.Error())
	case errors.Is(err, governance.ErrNotApprover):
		return problem(403, "forbidden", err.Error())
	case errors.Is(err, governance.ErrUsed):
		return problem(409, "not_usable", err.Error())
	case errors.Is(err, authz.ErrLastOwner):
		return problem(409, "last_owner", err.Error())
	case errors.Is(err, authn.ErrWrong):
		return problem(400, "wrong", err.Error())
	case errors.Is(err, authn.ErrFlow):
		return problem(400, "login_expired", err.Error())
	case errors.As(err, &wait), errors.Is(err, authn.ErrBusy):
		return problem(429, "too_many_attempts", err.Error())
	case errors.As(err, &oe):
		return problem(oe.Status, oe.Code, oe.Desc)
	}
	return problem(503, "unavailable", "The request could not be carried out. Nothing was changed.")
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	p := problemOf(err)
	lang := i18n.From(r.Context())
	// Programs go by the code. The log below keeps the English text.
	defer func(said Problem) {
		said.Detail, said.Findings = i18n.Say(lang, p.Detail), i18n.Values(lang, p.Findings)
		reply(w, "application/problem+json", p.Status, said)
	}(p)
	if p.Status >= 500 {
		slog.Log(r.Context(), db.Severity(r.Context()), "api request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	}
	if wait := new(authn.ErrThrottled); errors.As(err, wait) {
		w.Header().Set("Retry-After", strconv.Itoa(int(time.Until(wait.Until).Seconds())+1))
	} else if p.Status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "2") // no slot for a password was free
	}
	if p.Status == http.StatusUnauthorized {
		oauth.Challenge(w, &oauth.Error{Code: p.Code, Desc: p.Detail, Status: p.Status})
	}
}

func reply(w http.ResponseWriter, typ string, status int, v any) {
	w.Header().Set("Content-Type", typ)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
}

// ---------------------------------------------------------------- authentication

// caller finds out who sent the request: a browser session, an access token for this API, or an
// API token.
func (s *Server) caller(ctx context.Context, tx *db.Tx, r *http.Request, site oauth.Site) (Caller, error) {
	unknown := problem(401, "invalid_token", "Sign in, or send a valid access token.")
	h := r.Header.Get("Authorization")
	if h == "" {
		// Other sites can make a browser send the cookie, but not this header: CORS does not allow it.
		if r.Header.Get("X-Requested-With") == "" {
			return Caller{}, unknown
		}
		sess, err := s.OAuth.UI.Session(r, tx)
		if err != nil {
			return Caller{}, err
		}
		if sess == nil {
			return Caller{}, unknown
		}
		return Caller{User: sess.UserID, Sess: sess, Scopes: []string{oauth.ScopeAdmin},
			Auth: authz.Session{AAL: sess.AAL, AMR: sess.AMR, AuthAt: sess.AuthTime, Risk: sess.Risk, Present: true}}, nil
	}
	if _, token, _ := strings.Cut(h, " "); strings.HasPrefix(token, "agt_") {
		t, err := db.All[struct {
			ID, UserID uuid.UUID
			Scopes     []string
			Stale      bool
			Elsewhere  bool
		}](ctx, tx, `SELECT t.id, t.user_id, t.scopes, NOT coalesce($3::text::inet <<= ANY (t.networks), t.networks IS NULL) AS elsewhere, coalesce(t.last_used_at < now() - interval '1 hour', true) AS stale FROM api_tokens t JOIN users u ON u.tenant_id = t.tenant_id AND u.id = t.user_id
			WHERE t.tenant_id = $1 AND t.hash = $2 AND t.revoked_at IS NULL AND t.expires_at > now() AND `+db.Live, tx.Tenant, secret.Hash(token), address(ctx))
		if err != nil {
			return Caller{}, err
		}
		if len(t) == 0 {
			return Caller{}, unknown
		}
		if t[0].Elsewhere {
			return Caller{}, elsewhere{t[0].ID, t[0].UserID}
		}
		return Caller{User: t[0].UserID, Scopes: t[0].Scopes, Token: t[0].ID, stale: t[0].Stale}, nil
	}
	c, err := s.OAuth.Bearer(ctx, tx, r, site, site.Base+r.URL.Path)
	if err != nil {
		return Caller{}, err
	}
	user, err := uuid.Parse(c.Subject)
	if c.Audience != site.API() || err != nil {
		return Caller{}, unknown // a token for an application must not work here
	}
	cl, err := oauth.GetClient(ctx, tx, c.Client)
	if err != nil {
		return Caller{}, err
	}
	out := Caller{User: user, Client: c.Client, App: cl.AppSlug, Scopes: strings.Fields(c.Scope), Auth: authz.Session{Client: c.Client}, Own: cl.FirstParty()}
	out.From, _ = uuid.Parse(c.Session) // absent for clients and offline grants
	out.Grant, _ = uuid.Parse(c.Grant)
	if c.AuthTime > 0 {
		out.Auth = authz.Session{AAL: c.AAL(), AMR: c.AMR, AuthAt: time.Unix(c.AuthTime, 0), Client: c.Client, Present: true}
	}
	return out, nil
}

// address is that of whoever sent the request, or nil where none is known.
func address(ctx context.Context) *string {
	a, err := netip.ParseAddr(audit.Peer(ctx))
	if err != nil {
		return nil
	}
	s := a.Unmap().WithZone("").String()
	return &s
}

// elsewhere is an API token that is right, but came from outside of its networks.
type elsewhere struct{ token, user uuid.UUID }

func (elsewhere) Error() string { return "an API token was used outside of its networks" }

// record keeps the attempt, once an hour: whoever holds the token there has probably stolen it.
func (e elsewhere) record(ctx context.Context, d *db.DB, t uuid.UUID) error {
	return d.InTenant(ctx, t, func(tx *db.Tx) error {
		n, err := tx.Exec(ctx, `UPDATE api_tokens SET refused_at = now() WHERE tenant_id = $1 AND id = $2 AND (refused_at IS NULL OR refused_at < now() - interval '1 hour')`, tx.Tenant, e.token)
		if err != nil || n.RowsAffected() == 0 {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{Type: "token.used_elsewhere", Target: "user:" + e.user.String(), Outcome: "refused", Data: map[string]any{"token": e.token}})
	})
}

// ---------------------------------------------------------------- permission

// may checks a management permission of the caller.
func (c *Call) may(permission string, on authz.Ref) error {
	ok, err := c.can(permission, on)
	if err != nil || ok {
		return err
	}
	return problem(403, "forbidden", "This needs the permission "+permission+" on "+on.String()+".")
}

func (c *Call) can(permission string, on authz.Ref) (bool, error) {
	if m := c.Site.Tenant.Settings.Login.MFA; c.Caller.Auth.Present && c.Caller.Auth.AAL < 2 && m != "optional" {
		p := problem(403, "step_up_required", "Administration needs a sign-in with a second factor.")
		p.Required = []authz.Obligation{{Kind: "require_aal", Args: []string{"2"}}}
		return false, p
	}
	if c.Caller.Auth.Present && !tenant.Inside(c.Site.Tenant.Settings.Administration.Networks, audit.Peer(c)) {
		return false, problem(403, "wrong_network", "Administration is not allowed from your network.")
	}
	_, action, _ := strings.Cut(permission, ":")
	req := []authz.Request{{Principal: c.Caller.User.String(), Action: action, Resource: authz.Resource{Ref: on}, Session: c.Caller.Auth}}
	ds, err := c.OAuth.Authz.CheckTx(c, c.Tx, req, authz.Options{})
	if err != nil {
		return false, err
	}
	c.OAuth.Authz.Log(c.Tx.Tenant, req, ds, false, false)
	return ds[0].Allowed, nil
}

func (c *Call) tenant() authz.Ref { return authz.Ref{Type: "tenant", ID: c.Site.Tenant.ID.String()} }

// recent asks for a sign-in within the last hour.
func (c *Call) recent() error {
	if time.Since(c.Caller.Auth.AuthAt) <= time.Hour {
		return nil
	}
	p := problem(403, "step_up_required", "Confirm that it is you: sign in again.")
	p.Required = []authz.Obligation{{Kind: "reauthenticate", Args: []string{"3600"}}}
	return p
}

// hold makes sure, when a change is made, that what the caller came with has not been ended meanwhile, and keeps it until the
// change is there. Otherwise somebody whose access is just being taken away could leave something behind that nobody sees, such
// as an API token. It comes last: whoever takes access away has the tenant's row before these. What the change itself ended
// does not count, but what is not there any more does: then somebody else deleted the account. The time alone does not say who
// ended it, because transactions can begin in the same microsecond.
func (c *Call) hold() error {
	var table string
	var id uuid.UUID
	switch w := c.Caller; {
	case w.Sess != nil:
		table, id = "sessions", w.Sess.ID
	case w.Token != uuid.Nil:
		table, id = "api_tokens", w.Token
	case w.Grant != uuid.Nil:
		table, id = "grants", w.Grant
	default:
		return nil
	}
	over, err := db.Column[bool](c, c.Tx, `SELECT revoked_at IS NOT NULL AND (revoked_at <> now() OR xmin IS DISTINCT FROM pg_current_xact_id_if_assigned()::xid) OR expires_at <= clock_timestamp() AND revoked_at IS NULL FROM `+table+` WHERE tenant_id = $1 AND id = $2 FOR SHARE`, c.Tx.Tenant, id)
	if err == nil && (len(over) == 0 && !c.gone || len(over) == 1 && over[0]) {
		err = problem(401, "invalid_token", "Sign in, or send a valid access token.")
	}
	return err
}

// allowed checks what the route needs.
func (c *Call) allowed(rt *Route) error {
	want := rt.Scope
	if want == "" {
		want = oauth.ScopeAdmin
	}
	admin := slices.Contains(c.Caller.Scopes, oauth.ScopeAdmin)
	if !slices.Contains(c.Caller.Scopes, want) && !admin {
		return problem(403, "insufficient_scope", "The access token needs the scope "+want+".")
	}
	// The scope admin alone is not enough: an administrator's token must not become a way to sign in as them.
	if c.Caller.Sess == nil && (rt.Browser || rt.Scope == oauth.ScopeManage && !admin) && !(rt.Scope == oauth.ScopeManage && c.Caller.Own && slices.Contains(c.Caller.Scopes, oauth.ScopeManage)) {
		return problem(403, "browser_only", "Sign-in methods can only be changed on the account page, or by an application of the organization with the scope "+oauth.ScopeManage+".")
	}
	if rt.Fresh && (c.Caller.Sess != nil || rt.Browser || rt.Scope == oauth.ScopeManage && !admin) {
		if err := c.recent(); err != nil {
			return err
		}
	}
	if rt.Need == "" || rt.Need == "body" {
		return nil
	}
	var last error
	for need := range strings.SplitSeq(rt.Need, "|") {
		on := c.tenant()
		switch typ, _, _ := strings.Cut(need, ":"); typ {
		case "application":
			on = authz.Ref{Type: "application", ID: c.App.ID.String()}
		case "group":
			on = authz.Ref{Type: "group", ID: c.Group.ID.String()}
		}
		if last = c.may(need, on); last == nil {
			return nil
		}
	}
	return last
}

// ---------------------------------------------------------------- serving

// Handler builds the API. Its paths start at the tenant's base address.
func (s *Server) Handler() func(http.ResponseWriter, *http.Request, oauth.Site) {
	s.routes = slices.Concat(s.login(), s.me(), s.directory(), s.access(), s.applications(), s.decisions(), s.authzen(), s.agents(), s.administration(), s.insight(), s.naming())
	s.mux = http.NewServeMux()
	s.reads = map[string]*Route{}
	doc := s.openapi()
	for i := range s.routes {
		rt := &s.routes[i]
		if rt.Method == "GET" && !rt.NoTx && (rt.single() || rt.Path == "/api/v1/tenant") {
			s.reads[rt.Path] = rt
		}
		s.mux.HandleFunc(rt.Method+" "+rt.Path, func(w http.ResponseWriter, r *http.Request) { s.serve(rt, w, r) })
	}
	s.scim()
	s.mux.HandleFunc("GET /.well-known/authzen-configuration", func(w http.ResponseWriter, r *http.Request) {
		reply(w, "application/json", 200, zenMetadata(r.Context().Value(siteKey{}).(oauth.Site).Base))
	})
	s.mux.HandleFunc("GET /api/v1/openapi.json", func(w http.ResponseWriter, r *http.Request) { reply(w, "application/json", 200, doc) })
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		var others []string
		for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
			if _, p := s.mux.Handler(&http.Request{Method: m, URL: r.URL, Host: r.Host}); p != "/" && p != "" {
				others = append(others, m)
			}
		}
		if others != nil {
			w.Header().Set("Allow", strings.Join(others, ", "))
			s.fail(w, r, problem(405, "method_not_allowed", "This endpoint does not know the method "+r.Method+"."))
			return
		}
		s.fail(w, r, problem(404, "not_found", "There is no such endpoint."))
	})
	return func(w http.ResponseWriter, r *http.Request, site oauth.Site) {
		// Callers with a token may live on any origin. The session cookie does not come along then.
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Expose-Headers", "WWW-Authenticate, ETag, X-Authz-Revision, X-Request-Id, Retry-After")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, DPoP, If-Match")
			w.Header().Set("Access-Control-Max-Age", "3600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		s.mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), siteKey{}, site)))
	}
}

type siteKey struct{}

// Routes lists the endpoints, for tests and documentation.
func (s *Server) Routes() []Route { return s.routes }

const maxBody = 4 << 20

func newInput(rt *Route) any { return reflect.New(rt.in).Interface() }

// single reports whether a path names one object and not a list.
func (rt *Route) single() bool { return strings.HasSuffix(rt.Path, "}") }

func (s *Server) serve(rt *Route, w http.ResponseWriter, r *http.Request) {
	in := newInput(rt)
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	unread := decode(r, in, rt.AuthZEN) // before the transaction, which must not wait for a slow sender
	var out any
	var revision string
	begin := s.OAuth.DB.InTenant
	if rt.Snap {
		begin = s.OAuth.DB.Consistent
	}
	err := s.do(begin, r, func(c *Call) (err error) {
		if err := c.resolve(); err != nil {
			return err
		}
		if err := c.allowed(rt); err != nil {
			return err
		}
		if unread != nil {
			return unread
		}
		if rt.NoTx {
			if r.Header.Get("If-Match") != "" {
				return bad(noMatch)
			}
			return nil
		}
		if err := c.unchanged(rt); err != nil {
			return err
		}
		if out, err = rt.run(c, in); err != nil {
			return err
		}
		if revision, err = c.revision(); err != nil || rt.Method == http.MethodGet || rt.Snap {
			return err
		}
		return c.hold()
	}, func(c *Call) (err error) {
		if rt.NoTx {
			c.Tx = nil
			out, err = rt.run(c, in)
		}
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if revision != "" {
		w.Header().Set("X-Authz-Revision", revision)
	}
	if read := s.reads[rt.Path]; read != nil && read.out == rt.out {
		if tag, err := etag(out); err == nil {
			w.Header().Set("ETag", tag)
		}
	}
	status := http.StatusOK
	if rt.Created {
		status = http.StatusCreated
	}
	if f, ok := out.(stream); ok {
		f(w)
	} else if rt.out == reflect.TypeFor[none]() {
		w.WriteHeader(http.StatusNoContent)
	} else {
		reply(w, "application/json", status, i18n.Values(i18n.From(r.Context()), out))
	}
}

// stream is an answer that is not JSON.
type stream func(http.ResponseWriter)

// do authenticates a request and runs in inside the tenant's transaction, then after outside of it.
func (s *Server) do(begin func(context.Context, uuid.UUID, func(*db.Tx) error) error, r *http.Request, in, after func(*Call) error) error {
	site := r.Context().Value(siteKey{}).(oauth.Site)
	var c *Call
	err := begin(r.Context(), site.Tenant.ID, func(tx *db.Tx) error {
		who, err := s.caller(r.Context(), tx, r, site)
		if err != nil {
			return err
		}
		ctx := r.Context()
		ip, agent := audit.IP(ctx), audit.Agent(ctx)
		if a, err := netip.ParseAddr(r.Header.Get("X-Browser-IP")); err == nil && who.Own {
			ctx, ip, agent = audit.Via(ctx), a.Unmap().WithZone("").String(), r.Header.Get("X-Browser-Agent")
		}
		ctx = audit.WithOrigin(ctx, "user:"+who.User.String(), ip, agent)
		if who.Token != uuid.Nil {
			ctx = audit.With(ctx, "api_token:"+who.Token.String())
		} else if who.Client != "" {
			ctx = audit.With(ctx, "client:"+who.Client)
		}
		c = &Call{Context: ctx, Server: s, Tx: tx, Site: site, Caller: who, r: r}
		if err := in(c); err != nil || !who.stale {
			return err
		}
		// At the end: others that came with the same token hold the tenant by now, and would wait for this row while this waits for them.
		tx.Note(ctx, `UPDATE api_tokens SET last_used_at = now() WHERE tenant_id = $1 AND id = (SELECT id FROM api_tokens WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE SKIP LOCKED)`, tx.Tenant, who.Token)
		return nil
	})
	if e := new(elsewhere); errors.As(err, e) {
		if err := e.record(r.Context(), s.OAuth.DB, site.Tenant.ID); err != nil {
			return err
		}
		return problem(403, "wrong_network", "This API token does not work from your network.")
	}
	if err != nil || after == nil {
		return err
	}
	return after(c)
}

// begin runs fn in a transaction of its own, for an endpoint that had to do something else before.
func (c *Call) begin(fn func() error) error {
	defer func() { c.Tx = nil }()
	return c.OAuth.DB.InTenant(c, c.Site.Tenant.ID, func(tx *db.Tx) error {
		c.Tx = tx
		if err := fn(); err != nil {
			return err
		}
		return c.hold()
	})
}

// revision is the consistency token of a change, for a later check that must see it (DA-02).
func (c *Call) revision() (string, error) {
	if c.Tx.Revision == 0 {
		return "", nil
	}
	var epoch int
	err := c.Tx.QueryRow(c, `SELECT epoch FROM tenants WHERE id = $1`, c.Tx.Tenant).Scan(&epoch)
	return authz.Revision(c.Tx.Tenant, epoch, c.Tx.Revision), err
}

// resolve loads the application or group that the path names, by ID or short name.
func (c *Call) resolve() (err error) {
	if v := c.r.PathValue("app"); v != "" {
		if c.App, err = findApp(c, c.Tx, v); err != nil {
			return err
		}
	}
	if v := c.r.PathValue("group"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			return db.ErrNotFound
		}
		if c.Group, err = directory.GetGroup(c, c.Tx, id); err != nil {
			return err
		}
	}
	return nil
}

func findApp(ctx context.Context, tx *db.Tx, v string) (authz.App, error) {
	id, err := uuid.Parse(v)
	if err != nil {
		ids, err := db.Column[uuid.UUID](ctx, tx, `SELECT id FROM applications WHERE tenant_id = $1 AND slug = $2`, tx.Tenant, v)
		if err != nil {
			return authz.App{}, err
		}
		if len(ids) == 0 {
			return authz.App{}, db.ErrNotFound
		}
		id = ids[0]
	}
	return authz.GetApp(ctx, tx, id)
}

// ---------------------------------------------------------------- input

// decode fills in from the body, then the fields tagged path and query from the address.
func decode(r *http.Request, in any, authzen bool) error {
	if typ, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); authzen && typ != "application/json" {
		return problem(415, "unsupported_media_type", "Send the request as application/json.")
	}
	v := reflect.ValueOf(in).Elem()
	if hasBody(v.Type()) {
		if err := read(r.Body, in, authzen); err != nil {
			return err
		}
	}
	q := r.URL.Query()
	known := []string{}
	for i := range v.NumField() {
		f := v.Type().Field(i)
		if n := f.Tag.Get("path"); n != "" {
			if err := set(v.Field(i), r.PathValue(n)); err != nil {
				return db.ErrNotFound // an ID that cannot exist
			}
		}
		if n := f.Tag.Get("query"); n != "" {
			known = append(known, n)
			if s := q.Get(n); s != "" {
				if err := set(v.Field(i), s); err != nil {
					return bad("the query parameter %s is not valid", n)
				}
			}
		}
	}
	for n, given := range q {
		if !slices.Contains(known, n) {
			return bad("unknown query parameter %s", n)
		}
		if len(given) > 1 { // two readers of one address could each take another one
			return bad("the query parameter %s is given twice", n)
		}
	}
	return nil
}

// strict reads one JSON value and refuses unknown fields: a misspelled setting must not pass silently.
func strict(r io.Reader, v any) error { return read(r, v, false) }

func read(r io.Reader, v any, unknown bool) error {
	d := json.NewDecoder(r)
	if !unknown {
		d.DisallowUnknownFields()
	}
	d.UseNumber() // whole numbers beyond 2^53 stay exact
	err := d.Decode(v)
	if err == nil {
		if _, more := d.Token(); more != io.EOF {
			err = errors.New("more than one value")
		}
	}
	if errors.Is(err, io.EOF) {
		return bad("the request needs a JSON body")
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		return problem(413, "too_large", "The request body is larger than "+strconv.Itoa(maxBody>>20)+" MiB.")
	}
	if err != nil {
		return bad("the body is not valid: %s", strings.TrimPrefix(err.Error(), "json: "))
	}
	return nil
}

func inAddress(f reflect.StructField) bool {
	return f.Tag.Get("path") != "" || f.Tag.Get("query") != ""
}

func hasBody(t reflect.Type) bool {
	for i := range t.NumField() {
		if !inAddress(t.Field(i)) {
			return true
		}
	}
	return false
}

func set(v reflect.Value, s string) error {
	if v.Kind() == reflect.Pointer {
		v.Set(reflect.New(v.Type().Elem()))
		v = v.Elem()
	}
	if u, ok := v.Addr().Interface().(encoding.TextUnmarshaler); ok {
		return u.UnmarshalText([]byte(s))
	}
	switch v.Kind() {
	case reflect.Int:
		n, err := strconv.Atoi(s)
		v.SetInt(int64(n))
		return err
	case reflect.Bool:
		b, err := strconv.ParseBool(s)
		v.SetBool(b)
		return err
	default:
		v.SetString(s)
		return nil
	}
}

// Merge is a JSON Merge Patch (RFC 7396) for a T: absent fields stay, null removes.
type Merge[T any] struct{ raw json.RawMessage }

func (m *Merge[T]) UnmarshalJSON(b []byte) error { m.raw = slices.Clone(b); return nil }
func (Merge[T]) of() reflect.Type                { return reflect.TypeFor[T]() }

// has reports whether the patch names a field, in any spelling that Into takes for it:
// encoding/json does not mind upper and lower case.
func (m Merge[T]) has(field string) bool {
	var f map[string]json.RawMessage
	json.Unmarshal(m.raw, &f)
	for k := range f {
		if strings.EqualFold(k, field) {
			return true
		}
	}
	return false
}

// Into applies the patch to a value.
func (m Merge[T]) Into(old T) (out T, err error) {
	var a, b any
	x, err := json.Marshal(old)
	if err != nil {
		return out, err
	}
	exact := func(raw []byte, v any) error {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		return d.Decode(v)
	}
	if err := errors.Join(exact(x, &a), exact(m.raw, &b)); err != nil {
		return out, bad("the body is not valid JSON")
	}
	if _, ok := b.(map[string]any); !ok {
		return out, bad("the body must be a JSON object")
	}
	if b, err = spelled(reflect.TypeFor[T](), b); err != nil {
		return out, err
	}
	if x, err = json.Marshal(mergePatch(a, b)); err != nil {
		return out, err
	}
	return out, strict(bytes.NewReader(x), &out)
}

// spelled gives the fields of a patch the names that they have in t. encoding/json takes other capitals for them as well,
// and "Status" beside the "status" that is there would change nothing. The names in a map are left as they are.
func spelled(t reflect.Type, patch any) (any, error) {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	p, ok := patch.(map[string]any)
	if !ok || t.Kind() != reflect.Struct {
		return patch, nil
	}
	out := make(map[string]any, len(p))
	for k, v := range p {
		for f := range t.Fields() {
			if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); name != "" && strings.EqualFold(name, k) {
				var err error
				if v, err = spelled(f.Type, v); err != nil {
					return nil, err
				}
				k = name
				break
			}
		}
		if _, twice := out[k]; twice {
			return nil, bad("the body is not valid: %s is there twice", k)
		}
		out[k] = v
	}
	return out, nil
}

func mergePatch(target, patch any) any {
	p, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	t, ok := target.(map[string]any)
	if !ok {
		t = map[string]any{}
	}
	for k, v := range p {
		if v == nil {
			delete(t, k)
		} else {
			t[k] = mergePatch(t[k], v)
		}
	}
	return t
}

// systemTenant reports whether the request came in for the platform's own tenant.
func (c *Call) systemTenant() error {
	if c.Site.Tenant.Slug != tenant.System {
		return problem(404, "not_found", "Tenants are managed in the tenant "+tenant.System+".")
	}
	return nil
}

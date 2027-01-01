package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/google/uuid"
)

// request is a checked authorization request. While the person signs in or consents it waits in the
// database, so nothing about it can be changed in the browser.
type request struct {
	Redirect  string    `json:"redirect_uri"`
	Mode      string    `json:"response_mode,omitempty"`
	State     string    `json:"state,omitempty"`
	Nonce     string    `json:"nonce,omitempty"`
	Scopes    []string  `json:"scopes"`
	Audience  string    `json:"audience"`
	Challenge string    `json:"challenge,omitempty"`
	Prompt    []string  `json:"prompt,omitempty"`
	MaxAge    *int      `json:"max_age,omitempty"`
	Hint      string    `json:"login_hint,omitempty"`
	Languages string    `json:"ui_locales,omitempty"`
	Subject   string    `json:"subject,omitempty"` // from id_token_hint
	AAL       int       `json:"aal,omitempty"`
	JKT       string    `json:"dpop_jkt,omitempty"`
	Started   time.Time `json:"started,omitzero"` // when the browser arrived; a login counts as new if it is later
}

// Consent is what the consent page shows.
type Consent struct {
	ID      string // to be posted back as rid, with the user's ID as user, and answer=allow or deny
	Client  Client
	Session session.Session
	In      string // the application that the access is for, which need not be the client's own
	Scopes  []string
	Host    string // where the browser goes afterwards
	From    string // the host that describes the client, if nobody has registered it
}

const requestPrefix = "urn:ietf:params:oauth:request_uri:"

var challengeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var verifierRE = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// target checks the two parameters that decide where an answer may go. Errors here are shown to
// the person and never redirected.
func target(ctx context.Context, tx *db.Tx, q url.Values) (Client, string, error) {
	c, err := GetClient(ctx, tx, q.Get("client_id"))
	if errors.Is(err, db.ErrNotFound) || err == nil && !c.Enabled {
		return c, "", fail("invalid_client", "This application is not known here.")
	} else if err != nil {
		return c, "", err
	}
	if c, err = at(ctx, tx, c, q.Get("resource")); err != nil {
		return c, "", err
	}
	to := q.Get("redirect_uri")
	if to == "" && len(c.Settings.RedirectURIs) == 1 && !slices.Contains(strings.Fields(q.Get("scope")), ScopeOpenID) {
		to = c.Settings.RedirectURIs[0]
	}
	if !redirectAllowed(c.Settings.RedirectURIs, to) && !(published(c.ID) && localhostAllowed(c.Settings.RedirectURIs, to)) {
		return c, "", fail("invalid_request", "The application asked to return to an address that is not registered for it.")
	}
	return c, to, nil
}

// parse checks the other parameters.
func (s *Server) parse(ctx context.Context, tx *db.Tx, site Site, c Client, to string, q url.Values) (request, error) {
	r := request{Redirect: to, State: q.Get("state"), Nonce: q.Get("nonce"), Hint: q.Get("login_hint"), Languages: i18n.Match(q.Get("ui_locales"), site.Tenant.Settings.Languages.Offered)}
	switch r.Mode = q.Get("response_mode"); r.Mode {
	case "", "query":
		r.Mode = ""
	case "form_post":
	default:
		r.Mode = ""
		return r, fail("invalid_request", "The response_mode is not supported.")
	}
	for k, v := range q {
		if len(v) > 1 && k != "resource" {
			return r, fail("invalid_request", "The parameter "+printable(k)+" is given twice.")
		}
		if k != "id_token_hint" && len(q.Get(k)) > 2048 {
			return r, fail("invalid_request", "The parameter "+printable(k)+" is too long.")
		}
	}
	switch {
	case q.Has("request"):
		// The object itself is refused, but this client may only listen to the mode that is named in it.
		var asked struct {
			Mode string `json:"response_mode"`
		}
		if p := strings.Split(q.Get("request"), "."); len(p) == 3 {
			raw, _ := base64.RawURLEncoding.DecodeString(p[1])
			if json.Unmarshal(raw, &asked); asked.Mode == "form_post" {
				r.Mode = asked.Mode
			}
		}
		return r, fail("request_not_supported", "Use a pushed authorization request.")
	case q.Has("request_uri"):
		return r, fail("request_uri_not_supported", "Only request_uri values from the pushed authorization endpoint work.")
	case q.Get("response_type") == "":
		return r, fail("invalid_request", "The response_type is missing.")
	case q.Get("response_type") != "code":
		return r, fail("unsupported_response_type", "Only the code flow is offered.")
	case !c.may(grantCode):
		return r, fail("unauthorized_client", "The client may not use the code flow.")
	}
	for _, x := range strings.Fields(q.Get("scope")) {
		if slices.Contains(c.Settings.Scopes, x) && !slices.Contains(r.Scopes, x) && (x != ScopeOffline || c.may(grantRefresh)) && x != ScopeLogin {
			r.Scopes = append(r.Scopes, x)
		}
	}
	if len(r.Scopes) == 0 {
		return r, fail("invalid_scope", "None of the requested scopes is allowed for the client.")
	}
	var err error
	if r.Audience, err = audienceFor(site, c, q["resource"], r.Scopes); err != nil {
		return r, err
	}
	r.Challenge = q.Get("code_challenge")
	switch {
	case r.Challenge != "" && q.Get("code_challenge_method") != "S256":
		return r, fail("invalid_request", "The code_challenge_method must be S256.")
	case r.Challenge != "" && !challengeRE.MatchString(r.Challenge):
		return r, fail("invalid_request", "The code_challenge is malformed.")
	case r.Challenge == "" && !c.Settings.PKCEOptional:
		return r, fail("invalid_request", "PKCE is required: code_challenge is missing.")
	}
	r.Prompt = strings.Fields(q.Get("prompt"))
	for _, p := range r.Prompt {
		if !slices.Contains([]string{"none", "login", "consent", "select_account", "create"}, p) || p == "none" && len(r.Prompt) > 1 {
			return r, fail("invalid_request", "The prompt value is not valid.")
		}
	}
	if v := q.Get("max_age"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return r, fail("invalid_request", "The max_age value is not valid.")
		}
		r.MaxAge = &n
	}
	if r.AAL, err = level(ctx, tx, c, r.Audience); err != nil {
		return r, err
	}
	for _, a := range strings.Fields(q.Get("acr_values")) {
		if a == "aal2" {
			r.AAL = max(r.AAL, 2)
		}
	}
	if h := q.Get("id_token_hint"); h != "" {
		var cl struct{ Iss, Sub string }
		if err := s.Keys.Verify(ctx, tx, h, typID, &cl); err != nil && !errors.Is(err, keys.ErrInvalid) {
			return r, err
		} else if err != nil || cl.Iss != site.Issuer() {
			return r, fail("invalid_request", "The id_token_hint is not one of ours.")
		}
		r.Subject = cl.Sub
	}
	if r.JKT = q.Get("dpop_jkt"); r.JKT != "" && !challengeRE.MatchString(r.JKT) {
		return r, fail("invalid_request", "The dpop_jkt value is malformed.")
	}
	return r, nil
}

func saveRequest(ctx context.Context, tx *db.Tx, client string, r request, life time.Duration) (string, error) {
	id := secret.Token()
	_, err := tx.Exec(ctx, `INSERT INTO pushed_requests (tenant_id, hash, client_id, params, expires_at) VALUES ($1,$2,$3,$4,$5)`, tx.Tenant, secret.Hash(id), client, r, time.Now().Add(life))
	return id, err
}

func loadRequest(ctx context.Context, tx *db.Tx, id string) (Client, request, error) {
	x, err := db.One[struct {
		ClientID string
		Params   request
	}](ctx, tx, `SELECT client_id, params FROM pushed_requests WHERE tenant_id = $1 AND hash = $2 AND expires_at > now() AND consumed_at IS NULL FOR UPDATE`, tx.Tenant, secret.Hash(id))
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			err = fail("invalid_request", "This request has expired or was already answered. Please go back to the application and start again.")
		}
		return Client{}, request{}, err
	}
	c, err := GetClient(ctx, tx, x.ClientID)
	if err == nil && !c.Enabled {
		err = fail("invalid_client", "This application is not known here.")
	}
	if err == nil {
		c, err = at(ctx, tx, c, x.Params.Audience)
	}
	return c, x.Params, err
}

// PAR stores a request sent directly by the client (RFC 9126).
func (s *Server) PAR(w http.ResponseWriter, r *http.Request, site Site) {
	s.post(statusWriter{w, http.StatusCreated}, r, site, func(ctx context.Context, tx *db.Tx, c Client) (any, error) {
		q := r.PostForm
		q.Set("client_id", c.ID)
		c, to, err := target(ctx, tx, q)
		if err != nil {
			return nil, err
		}
		for _, k := range []string{"client_secret", "client_assertion", "client_assertion_type"} {
			q.Del(k)
		}
		req, err := s.parse(ctx, tx, site, c, to, q)
		if err != nil {
			return nil, err
		}
		jkt, err := checkDPoP(ctx, tx, r, site.Base+"/oauth/par", "")
		if err != nil {
			return nil, err
		}
		if jkt != "" {
			if req.JKT != "" && req.JKT != jkt {
				return nil, fail("invalid_dpop_proof", "The dpop_jkt value names another key.")
			}
			req.JKT = jkt
		}
		id, err := saveRequest(ctx, tx, c.ID, req, 90*time.Second)
		return map[string]any{"request_uri": requestPrefix + id, "expires_in": 90}, err
	})
}

// statusWriter turns the usual 200 into another status.
type statusWriter struct {
	http.ResponseWriter
	ok int
}

func (w statusWriter) WriteHeader(code int) {
	if code == http.StatusOK {
		code = w.ok
	}
	w.ResponseWriter.WriteHeader(code)
}

// outcome of an authorization request: exactly one field is set.
type outcome struct {
	code    string
	login   *authn.Flow
	consent *Consent
}

// Authorize serves the authorization endpoint, and the consent form.
func (s *Server) Authorize(w http.ResponseWriter, r *http.Request, site Site) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		s.UI.Problem(w, r, site, http.StatusBadRequest, "The request cannot be read.")
		return
	}
	own := r.Method == http.MethodPost && s.UI.Posted(r)
	if r.Method == http.MethodPost && !own {
		// An application posted the request. The session cookie only comes along with a GET.
		http.Redirect(w, r, site.Base+"/oauth/authorize?"+r.Form.Encode(), http.StatusSeeOther)
		return
	}
	answer := ""
	if own {
		answer = r.PostForm.Get("answer")
	}
	if err := s.Learn(r.Context(), site, r.Form.Get("client_id")); err != nil {
		var e *Error
		if errors.As(err, &e) {
			s.UI.Problem(w, r, site, e.Status, e.Desc)
		} else {
			s.sendError(w, r, site, err)
		}
		return
	}
	var c Client
	var req request
	var out outcome
	redirect := false // whether errors may go to the client
	err := s.do(r.Context(), site, func(tx *db.Tx) (err error) {
		ctx, q := r.Context(), r.Form
		c, req, out, redirect = Client{}, request{}, outcome{}, false
		id := q.Get("rid")
		if v := q.Get("request_uri"); strings.HasPrefix(v, requestPrefix) {
			id = strings.TrimPrefix(v, requestPrefix)
		}
		if id != "" {
			if c, req, err = loadRequest(ctx, tx, id); err != nil {
				return err
			}
			if q.Get("rid") == "" && q.Get("client_id") != c.ID {
				return fail("invalid_request", "The request belongs to another application.")
			}
			redirect = true
		} else {
			var to string
			if c, to, err = target(ctx, tx, q); err != nil {
				return err
			}
			req, redirect = request{Redirect: to, State: q.Get("state")}, true
			if c.Settings.RequirePAR {
				return fail("invalid_request", "The client must push its authorization requests.")
			}
			if req, err = s.parse(ctx, tx, site, c, to, q); err != nil {
				return err
			}
		}
		sess, err := s.UI.Session(r, tx)
		if err != nil {
			return err
		}
		if sess != nil {
			ctx = audit.WithOrigin(ctx, "user:"+sess.UserID.String(), audit.IP(ctx), audit.Agent(ctx))
		}
		if sess == nil || r.PostForm.Get("user") != sess.UserID.String() {
			answer = "" // the page was shown to someone else
		}
		out, err = s.decide(ctx, tx, site, c, &req, id, sess, answer)
		return err
	})
	var e *Error
	switch {
	case errors.As(err, &e) && redirect:
		respond(w, r, site, req, url.Values{"error": {e.Code}, "error_description": {e.Desc}})
	case errors.As(err, &e):
		s.UI.Problem(w, r, site, http.StatusBadRequest, e.Desc)
	case err != nil:
		s.sendError(w, r, site, err)
	case out.login != nil:
		s.UI.SignIn(w, r, site, *out.login)
	case out.consent != nil:
		s.UI.Consent(w, r, site, *out.consent)
	default:
		respond(w, r, site, req, url.Values{"code": {out.code}})
	}
}

// decide finds the next step: sign in, consent, or a code.
func (s *Server) decide(ctx context.Context, tx *db.Tx, site Site, c Client, req *request, id string, sess *session.Session, answer string) (outcome, error) {
	if req.Started.IsZero() {
		// The database's clock, because session times come from it too.
		if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&req.Started); err != nil {
			return outcome{}, err
		}
		if id != "" {
			if _, err := tx.Exec(ctx, `UPDATE pushed_requests SET params = $3, expires_at = now() + interval '30 minutes' WHERE tenant_id = $1 AND hash = $2`, tx.Tenant, secret.Hash(id), req); err != nil {
				return outcome{}, err
			}
		}
	}
	silent := slices.Contains(req.Prompt, "none")
	wait := func() (err error) {
		if id == "" {
			id, err = saveRequest(ctx, tx, c.ID, *req, 30*time.Minute)
		}
		return err
	}
	fresh := sess != nil && !sess.AuthTime.Before(req.Started)
	again := sess != nil && !fresh && (slices.ContainsFunc(req.Prompt, func(p string) bool { return p == "login" || p == "select_account" || p == "create" }) ||
		req.MaxAge != nil && time.Since(sess.AuthTime) > time.Duration(*req.MaxAge)*time.Second)
	other := sess != nil && req.Subject != "" && req.Subject != sess.UserID.String()
	if sess == nil || again || other || sess.AAL < req.AAL {
		if silent {
			return outcome{}, fail("login_required", "The person has to sign in.")
		}
		if other && fresh {
			return outcome{}, fail("login_required", "Another person has signed in.")
		}
		if err := wait(); err != nil {
			return outcome{}, err
		}
		f := authn.Flow{Kind: "login", ReturnTo: site.Base + "/oauth/authorize?rid=" + id, App: c.AppName, Client: c.ID, MinAAL: req.AAL, Hint: req.Hint, Languages: req.Languages, Create: slices.Contains(req.Prompt, "create"), Fresh: req.MaxAge != nil || slices.Contains(req.Prompt, "login")}
		if sess != nil {
			f.Session = sess.ID
			if !again && !other { // only the level is missing
				f.User, f.Fixed = sess.UserID, true
			}
		}
		return outcome{login: &f}, nil
	}

	if err := s.assigned(ctx, tx, c, req.Audience, *sess); err != nil {
		return outcome{}, err
	}
	ask, err := s.needsConsent(ctx, tx, site, c, *req, *sess)
	if err != nil {
		return outcome{}, err
	}
	switch {
	case !ask:
	case answer == "deny":
		if _, err := tx.Exec(ctx, `UPDATE pushed_requests SET consumed_at = now() WHERE tenant_id = $1 AND hash = $2`, tx.Tenant, secret.Hash(id)); err != nil {
			return outcome{}, err
		}
		return outcome{}, fail("access_denied", "The person refused.")
	case answer == "allow" && id != "":
		if err := saveConsent(ctx, tx, c, *sess, consentTo(site, c, *req)); err != nil {
			return outcome{}, err
		}
	case silent:
		return outcome{}, fail("consent_required", "The person has to agree first.")
	default:
		if err := wait(); err != nil {
			return outcome{}, err
		}
		in, err := nameOf(ctx, tx, c, req.Audience)
		if err != nil {
			return outcome{}, err
		}
		u, _ := url.Parse(req.Redirect)
		page := &Consent{ID: id, Client: c, In: in, Session: *sess, Scopes: req.Scopes, Host: u.Scheme + "://" + u.Host}
		if published(c.ID) {
			d, _ := url.Parse(c.ID)
			page.From = d.Host
		}
		return outcome{consent: page}, nil
	}

	if id != "" {
		done, err := tx.Exec(ctx, `UPDATE pushed_requests SET consumed_at = now() WHERE tenant_id = $1 AND hash = $2 AND consumed_at IS NULL`, tx.Tenant, secret.Hash(id))
		if err != nil {
			return outcome{}, err
		}
		if done.RowsAffected() == 0 {
			return outcome{}, fail("invalid_request", "This request was already answered.")
		}
	}
	g, err := s.grantFor(ctx, tx, c, *sess, req.Scopes, req.Audience, site.Issuer())
	if err != nil {
		return outcome{}, err
	}
	code, err := newCode(ctx, tx, g, *req)
	return outcome{code: code}, err
}

func newCode(ctx context.Context, tx *db.Tx, g grant, req request) (string, error) {
	code := secret.Token()
	_, err := tx.Exec(ctx, `INSERT INTO auth_codes (tenant_id, hash, grant_id, redirect_uri, challenge, nonce, dpop_jkt, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7, now() + interval '60 seconds')`,
		tx.Tenant, secret.Hash(code), g.ID, req.Redirect, req.Challenge, req.Nonce, req.JKT)
	return code, err
}

// Want checks what a client asks for that signs people in on its own pages. The parameters are those of
// the authorization endpoint, without the ones that send a browser somewhere.
func (s *Server) Want(ctx context.Context, tx *db.Tx, site Site, c Client, q url.Values) (want json.RawMessage, aal int, err error) {
	q.Set("response_type", "code")
	if q.Get("code_challenge") == "" {
		return nil, 0, fail("invalid_request", "PKCE is required: code_challenge is missing.")
	}
	q.Set("code_challenge_method", "S256")
	r, err := s.parse(ctx, tx, site, c, "", q)
	if err != nil {
		return nil, 0, err
	}
	want, err = json.Marshal(r)
	return want, r.AAL, err
}

// OwnState begins the state of a provider's answer that belongs to a sign-in on a client's own pages.
const OwnState = "app."

// Away remembers where the answer of a provider goes, by its short name, and returns the state for it.
func Away(ctx context.Context, tx *db.Tx, c Client, provider, to string) (string, error) {
	if !redirectAllowed(c.Settings.RedirectURIs, to) {
		return "", fail("invalid_request", "return_to is not a redirect address of the client.")
	}
	token, err := authn.Issue(ctx, tx, "provider", uuid.Nil, map[string]string{"to": to, "provider": provider}, 15*time.Minute)
	return OwnState + token, err
}

// ReturnTo gives the address back, once. An answer that came to the address of another provider is not passed on: the
// first one could have sent the browser there, to be given a code that is not for it (RFC 9700 §4.4).
func ReturnTo(ctx context.Context, tx *db.Tx, state, provider string) (string, error) {
	t, err := authn.Redeem(ctx, tx, state)
	if err != nil {
		return "", err
	}
	var d struct{ To, Provider string }
	if t.Purpose != "provider" || json.Unmarshal(t.Data, &d) != nil || d.Provider != provider {
		return "", fail("invalid_request", "This sign-in has expired.")
	}
	return d.To, nil
}

// Answer gives the authorization code for a finished sign-in on the client's own pages. If the person may not
// use the application, the session ends with it, and refused says why.
func (s *Server) Answer(ctx context.Context, tx *db.Tx, site Site, c Client, want json.RawMessage, sess session.Session) (code string, refused, err error) {
	var r request
	if json.Unmarshal(want, &r) != nil { // it was begun for something else, such as connecting an account
		return "", nil, authn.ErrFlow
	}
	if err := s.assigned(ctx, tx, c, r.Audience, sess); err != nil {
		if errors.As(err, new(*Error)) {
			return "", err, session.End(ctx, tx, "not_assigned", sess.ID)
		}
		return "", nil, err
	}
	g, err := s.grantFor(ctx, tx, c, sess, r.Scopes, r.Audience, site.Issuer())
	if err != nil {
		return "", nil, err
	}
	code, err = newCode(ctx, tx, g, r)
	return code, nil, err
}

// grantFor records that the person of a session authorized a client.
func (s *Server) grantFor(ctx context.Context, tx *db.Tx, c Client, sess session.Session, scopes []string, aud, iss string) (grant, error) {
	if err := session.Hold(ctx, tx, sess.ID); errors.Is(err, db.ErrNotFound) {
		return grant{}, fail("login_required", "The person has to sign in.")
	} else if err != nil {
		return grant{}, err
	}
	g, err := s.newGrant(ctx, tx, c, grant{UserID: sess.UserID, SessionID: ptr(sess.ID), Scopes: scopes, Audience: []string{aud}, Offline: slices.Contains(scopes, ScopeOffline), AuthTime: sess.AuthTime, AAL: sess.AAL, AMR: sess.AMR, Data: grantData{Iss: iss}})
	if err != nil {
		return g, err
	}
	return g, audit.Record(ctx, tx, audit.Event{Type: "client.authorized", Target: "client:" + c.ID, Data: map[string]any{"grant": g.ID, "scopes": scopes, "audience": aud}})
}

// concerned are the applications whose rules count for a token: the client's own, and the one it is for.
func concerned(ctx context.Context, tx *db.Tx, c Client, aud string) (map[uuid.UUID]authz.AppSettings, error) {
	out := map[uuid.UUID]authz.AppSettings{c.AppID: c.AppSettings}
	if aud == c.Audience {
		return out, nil
	}
	apps, err := db.All[struct {
		ID       uuid.UUID
		Settings authz.AppSettings
	}](ctx, tx, `SELECT id, settings FROM applications WHERE tenant_id = $1 AND audience = $2`, tx.Tenant, aud)
	for _, a := range apps {
		out[a.ID] = a.Settings
	}
	return out, err
}

// level is the assurance level that a token needs.
func level(ctx context.Context, tx *db.Tx, c Client, aud string) (int, error) {
	apps, err := concerned(ctx, tx, c, aud)
	need := c.Settings.MinAAL
	for _, a := range apps {
		need = max(need, a.MinAAL)
	}
	return need, err
}

// still refuses a token for somebody who may no longer use the application, or who signed in less strongly
// than it now asks for. Otherwise a refresh token would outlast that decision for months.
func (s *Server) still(ctx context.Context, tx *db.Tx, c Client, g grant, aud string) error {
	if err := s.assigned(ctx, tx, c, aud, g.session()); err != nil {
		return lost(err)
	}
	if need, err := level(ctx, tx, c, aud); err != nil {
		return err
	} else if g.AAL < need {
		return fail("invalid_grant", "The application now needs a second factor. The person has to sign in again.")
	}
	return nil
}

// lost says at the token endpoint what assigned says to a browser.
func lost(err error) error {
	var e *Error
	if errors.As(err, &e) {
		return fail("invalid_grant", e.Desc)
	}
	return err
}

// assigned refuses people who may not use the application of the client, or the one that the token is for.
func (s *Server) assigned(ctx context.Context, tx *db.Tx, c Client, aud string, sess session.Session) error {
	apps, err := concerned(ctx, tx, c, aud)
	if err != nil {
		return err
	}
	var asked []authz.Request
	for id, a := range apps {
		if a.RequireAssignment {
			asked = append(asked, authz.Request{Principal: sess.UserID.String(), Action: "use", Resource: authz.Resource{Ref: authz.Ref{Type: "application", ID: id.String()}},
				Session: authz.Session{AAL: sess.AAL, AMR: sess.AMR, AuthAt: sess.AuthTime, Risk: sess.Risk, Client: c.ID, Present: true}})
		}
	}
	if len(asked) == 0 {
		return nil
	}
	d, err := s.Authz.CheckTx(ctx, tx, asked, authz.Options{})
	if err != nil {
		return err
	}
	if slices.ContainsFunc(d, func(x authz.Decision) bool { return !x.Allowed }) {
		if err := audit.Record(ctx, tx, audit.Event{Type: "client.access_refused", Target: "client:" + c.ID, Outcome: "refused", Data: map[string]any{"why": "not_assigned"}}); err != nil {
			return err
		}
		return fail("access_denied", "This account has no access to the application.")
	}
	return nil
}

// nameOf says which application an audience is: one that is registered here, or the organization's account itself.
func nameOf(ctx context.Context, tx *db.Tx, c Client, aud string) (string, error) {
	if aud == c.Audience {
		return c.AppName, nil
	}
	name, err := db.Column[string](ctx, tx, `SELECT coalesce((SELECT name FROM applications WHERE tenant_id = $1 AND audience = $2), (SELECT name FROM tenants WHERE id = $1))`, tx.Tenant, aud)
	if err != nil || len(name) == 0 {
		return "", err
	}
	return name[0], nil
}

// consentTo is what a person allows, as it is remembered: scopes at another application than the client's own
// carry its address, because the same word can mean more there.
func consentTo(site Site, c Client, req request) []string {
	if req.Audience == c.Audience || req.Audience == site.API() {
		return req.Scopes
	}
	out := make([]string, len(req.Scopes))
	for i, x := range req.Scopes {
		out[i] = x + " " + req.Audience
	}
	return out
}

func (s *Server) needsConsent(ctx context.Context, tx *db.Tx, site Site, c Client, req request, sess session.Session) (bool, error) {
	if slices.Contains(req.Prompt, "consent") {
		return true, nil
	}
	if c.Settings.Trusted {
		return false, nil
	}
	if published(c.ID) {
		return true, nil // nobody here knows it, and its document may have changed
	}
	// Any program on the device can claim a loopback address or private scheme of a public client,
	// so an earlier consent says nothing about who asks now (RFC 8252 §8.6).
	if u, err := url.Parse(req.Redirect); c.public() && (err != nil || u.Scheme != "https") {
		return true, nil
	}
	given, err := db.Column[string](ctx, tx, `SELECT unnest(scopes) FROM consents WHERE tenant_id = $1 AND user_id = $2 AND client_id = $3`, tx.Tenant, sess.UserID, c.ID)
	return slices.ContainsFunc(consentTo(site, c, req), func(x string) bool { return !slices.Contains(given, x) }), err
}

func saveConsent(ctx context.Context, tx *db.Tx, c Client, sess session.Session, scopes []string) error {
	if _, err := tx.Exec(ctx, `INSERT INTO consents AS c (tenant_id, user_id, client_id, scopes) VALUES ($1,$2,$3,$4)
		ON CONFLICT (tenant_id, user_id, client_id) DO UPDATE SET granted_at = now(), scopes = ARRAY(SELECT DISTINCT unnest(c.scopes || EXCLUDED.scopes))`, tx.Tenant, sess.UserID, c.ID, scopes); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "consent.given", Target: "client:" + c.ID, Data: map[string]any{"scopes": scopes}})
}

// Consented is a client a person has allowed to act for them.
type Consented struct {
	ClientID  string    `json:"client_id"`
	Name      string    `json:"name"`
	Scopes    []string  `json:"scopes"`
	GrantedAt time.Time `json:"granted_at"`
}

func Consents(ctx context.Context, tx *db.Tx, user uuid.UUID) ([]Consented, error) {
	return db.All[Consented](ctx, tx, `SELECT k.client_id, c.settings->>'client_name' AS name, k.scopes, k.granted_at FROM consents k JOIN clients c ON c.tenant_id = k.tenant_id AND c.id = k.client_id
		WHERE k.tenant_id = $1 AND k.user_id = $2 ORDER BY k.granted_at DESC`, tx.Tenant, user)
}

// WithdrawConsent forgets a consent and ends everything the client holds for the person.
func WithdrawConsent(ctx context.Context, tx *db.Tx, user uuid.UUID, client string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM consents WHERE tenant_id = $1 AND user_id = $2 AND client_id = $3`, tx.Tenant, user, client); err != nil {
		return err
	}
	if _, err := session.TakeBack(ctx, tx, "g.user_id = $2 AND g.client_id = $3", user, client); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "consent.withdrawn", Target: "client:" + client})
}

const submitScript = `document.forms[0].submit()`

var submitPolicy = func() string {
	h := sha256.Sum256([]byte(submitScript))
	return "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
}()

var postPage = template.Must(template.New("").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Continue</title><body><form method="post" action="{{.To}}">
{{range $k, $v := .Values}}<input type="hidden" name="{{$k}}" value="{{index $v 0}}">{{end}}<noscript><button>Continue</button></noscript></form><script>` + submitScript + `</script></body></html>`))

// respond sends the browser back to the client, naming the issuer against mix-up attacks (RFC 9207).
func respond(w http.ResponseWriter, r *http.Request, site Site, req request, v url.Values) {
	v.Set("iss", site.Issuer())
	if req.State != "" {
		v.Set("state", req.State)
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	if req.Mode == "form_post" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", submitPolicy)
		// The address was registered by an administrator and passed checkRedirect.
		postPage.Execute(w, map[string]any{"To": template.URL(req.Redirect), "Values": v})
		return
	}
	sep := "?"
	if strings.Contains(req.Redirect, "?") {
		sep = "&"
	}
	w.Header().Set("Location", req.Redirect+sep+v.Encode())
	w.WriteHeader(http.StatusSeeOther)
}

func verifyChallenge(challenge, verifier string) bool {
	h := sha256.Sum256([]byte(verifier))
	return verifierRE.MatchString(verifier) && subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(h[:])), []byte(challenge)) == 1
}

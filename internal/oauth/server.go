package oauth

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/safehttp"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

// Site is the tenant a request came in for, and its address.
type Site struct {
	authn.Site
	Tenant tenant.Tenant
	MTLS   string // the same tenant where clients can present a certificate, if that is another address
}

// Issuer identifies the tenant in every token.
func (s Site) Issuer() string { return s.Base }

// API is the audience of the management and decision API.
func (s Site) API() string { return s.Base + "/api" }

// UI is what the protocol needs from the pages.
type UI interface {
	// Session returns the browser's session, or nil.
	Session(r *http.Request, tx *db.Tx) (*session.Session, error)
	// SignIn stores the flow and sends the browser to the sign-in page.
	SignIn(w http.ResponseWriter, r *http.Request, site Site, f authn.Flow)
	Consent(w http.ResponseWriter, r *http.Request, site Site, c Consent)
	SignOut(w http.ResponseWriter, r *http.Request, site Site, o SignOut)
	Problem(w http.ResponseWriter, r *http.Request, site Site, status int, text string)
	// Posted reports whether a form came from a page of this browser.
	Posted(r *http.Request) bool
	Forget(w http.ResponseWriter, site Site) // removes the session cookie
}

type Server struct {
	DB        *db.DB
	Keys      *keys.Service
	Authn     *authn.Service
	Authz     *authz.Engine
	Net       *safehttp.Client
	UI        UI
	ClientCAs *x509.CertPool // for tls_client_auth

	Record func(ip string) bool // whether one more refused client from an address is worth a place in the audit log; nil: always

	attempts attempts // to read the documents of published clients
}

// send writes a JSON answer that must not be cached.
func send(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// open lets browser applications on other origins call an endpoint. No cookie is read there.
func open(w http.ResponseWriter, r *http.Request) (preflight bool) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	if r.Method != http.MethodOptions {
		h.Set("Access-Control-Expose-Headers", "WWW-Authenticate, DPoP-Nonce")
		return false
	}
	h.Set("Access-Control-Allow-Methods", "GET, POST")
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, DPoP")
	h.Set("Access-Control-Max-Age", "3600")
	w.WriteHeader(http.StatusNoContent)
	return true
}

func (s *Server) sendError(w http.ResponseWriter, r *http.Request, site Site, err error) {
	var e *Error
	if db.BadText(err) {
		err = &Error{Code: "invalid_request", Desc: "A parameter contains characters that are not allowed.", Status: http.StatusBadRequest}
	}
	if errors.As(err, &e) {
		if e.Code == "invalid_client" && r.Header.Get("Authorization") != "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="`+site.Issuer()+`"`)
		}
		send(w, e.Status, map[string]string{"error": e.Code, "error_description": e.Desc})
		return
	}
	slog.Log(r.Context(), db.Severity(r.Context()), "oauth request failed", "path", r.URL.Path, "error", err)
	send(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable", "error_description": "Please try again."})
}

// form reads a POST body of the expected type. A parameter given twice is an error (RFC 6749 §3.1).
func form(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := r.ParseForm(); err != nil {
		return fail("invalid_request", "The form cannot be read.")
	}
	for k, v := range r.Form {
		if len(v) > 1 && k != "resource" && k != "audience" {
			return fail("invalid_request", "The parameter "+printable(k)+" is given twice.")
		}
	}
	return nil
}

// do runs fn in one transaction. An *Error is an answer, not a failure: the transaction commits, so
// what the request used up stays used up. Any other error rolls back.
func (s *Server) do(ctx context.Context, site Site, fn func(tx *db.Tx) error) error {
	var answer *Error
	err := s.DB.InTenant(ctx, site.Tenant.ID, func(tx *db.Tx) error {
		answer = nil
		if err := fn(tx); !errors.As(err, &answer) {
			return err
		}
		return nil
	})
	if err == nil && answer != nil {
		return answer
	}
	return err
}

// post serves an endpoint that clients call directly.
func (s *Server) post(w http.ResponseWriter, r *http.Request, site Site, fn func(ctx context.Context, tx *db.Tx, c Client) (any, error)) {
	if open(w, r) {
		return
	}
	if err := form(w, r); err != nil {
		s.sendError(w, r, site, err)
		return
	}
	id := r.PostForm.Get("client_id")
	if id == "" {
		id = unverifiedSubject(r.PostForm.Get("client_assertion"))
	}
	if err := s.Learn(r.Context(), site, id); err != nil {
		s.sendError(w, r, site, err)
		return
	}
	var keys map[string]jose.JSONWebKeySet
	if assertion := r.PostForm.Get("client_assertion"); assertion != "" {
		var err error
		if keys, err = s.fetchKeys(r.Context(), site, id, assertion); err != nil {
			s.sendError(w, r, site, err)
			return
		}
	}
	var out any
	err := s.do(r.Context(), site, func(tx *db.Tx) error {
		c, err := s.authenticate(r.Context(), tx, r, site, keys)
		if err == nil {
			out, err = fn(audit.WithOrigin(r.Context(), "client:"+c.ID, audit.IP(r.Context()), audit.Agent(r.Context())), tx, c)
		}
		return err
	})
	if err != nil {
		s.sendError(w, r, site, err)
		return
	}
	send(w, http.StatusOK, out)
}

// Metadata describes the server (OpenID Discovery, RFC 8414).
func (s *Server) Metadata(w http.ResponseWriter, r *http.Request, site Site) {
	if open(w, r) {
		return
	}
	b := site.Base
	var takes bool // clients that describe themselves
	if err := s.DB.InTenant(r.Context(), site.Tenant.ID, func(tx *db.Tx) error {
		apps, err := opened(r.Context(), tx)
		takes = len(apps) > 0
		return err
	}); err != nil {
		s.sendError(w, r, site, err)
		return
	}
	auth := allAuth
	algs := []string{"ES256", "ES384", "EdDSA", "RS256", "PS256"}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	m := map[string]any{
		"issuer": b, "authorization_endpoint": b + "/oauth/authorize", "token_endpoint": b + "/oauth/token", "jwks_uri": b + "/oauth/jwks", "userinfo_endpoint": b + "/oauth/userinfo",
		"introspection_endpoint": b + "/oauth/introspect", "revocation_endpoint": b + "/oauth/revoke", "device_authorization_endpoint": b + "/oauth/device",
		"pushed_authorization_request_endpoint": b + "/oauth/par", "end_session_endpoint": b + "/oauth/logout",
		"response_types_supported": []string{"code"}, "response_modes_supported": []string{"query", "form_post"}, "grant_types_supported": allGrants,
		"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256", "ES256", "EdDSA"},
		"token_endpoint_auth_methods_supported": auth, "token_endpoint_auth_signing_alg_values_supported": algs,
		"introspection_endpoint_auth_methods_supported": auth, "revocation_endpoint_auth_methods_supported": auth,
		"code_challenge_methods_supported": []string{"S256"}, "authorization_response_iss_parameter_supported": true, "dpop_signing_alg_values_supported": algs,
		"tls_client_certificate_bound_access_tokens": true, "scopes_supported": []string{"openid", "profile", "email", "phone", "groups", "roles", "offline_access"},
		"claims_supported":     []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "sid", "name", "preferred_username", "locale", "updated_at", "email", "email_verified", "phone_number", "phone_number_verified", "groups", "roles"},
		"ui_locales_supported": i18n.Offered(site.Tenant.Settings.Languages.Offered), "acr_values_supported": []string{"aal1", "aal2"}, "prompt_values_supported": []string{"none", "login", "consent", "select_account", "create"},
		"client_id_metadata_document_supported": takes, "claims_parameter_supported": false, "request_parameter_supported": false, "request_uri_parameter_supported": false,
		"backchannel_logout_supported": true, "backchannel_logout_session_supported": true, "frontchannel_logout_supported": true, "frontchannel_logout_session_supported": true,
	}
	if site.MTLS != "" {
		alias := map[string]any{}
		for _, k := range []string{"token_endpoint", "introspection_endpoint", "revocation_endpoint", "device_authorization_endpoint", "pushed_authorization_request_endpoint", "userinfo_endpoint"} {
			alias[k] = site.MTLS + strings.TrimPrefix(m[k].(string), b)
		}
		m["mtls_endpoint_aliases"] = alias // RFC 8705 §5
	}
	json.NewEncoder(w).Encode(m)
}

// JWKS publishes the verification keys.
func (s *Server) JWKS(w http.ResponseWriter, r *http.Request, site Site) {
	if open(w, r) {
		return
	}
	var set any
	if err := s.DB.InTenant(r.Context(), site.Tenant.ID, func(tx *db.Tx) (err error) { set, err = s.Keys.JWKS(r.Context(), tx); return err }); err != nil {
		s.sendError(w, r, site, err)
		return
	}
	w.Header().Set("Content-Type", "application/jwk-set+json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	json.NewEncoder(w).Encode(set)
}

// audienceFor picks the one application a token is for: by default the client's own.
func audienceFor(site Site, c Client, asked []string, scopes []string) (string, error) {
	if len(asked) == 0 {
		if slices.ContainsFunc(scopes, forAPI) {
			return site.API(), nil
		}
		return c.Audience, nil
	}
	if len(asked) > 1 {
		return "", fail("invalid_target", "Ask for one resource at a time.")
	}
	a := asked[0]
	if a == c.Audience || slices.Contains(c.Settings.Resources, a) || a == site.API() && apiClient(c) {
		return a, nil
	}
	return "", fail("invalid_target", "The client may not ask for this resource.")
}

func apiClient(c Client) bool {
	return slices.ContainsFunc(c.Settings.Scopes, forAPI)
}

func forAPI(scope string) bool {
	return scope == ScopeAdmin || scope == ScopeAccount || scope == ScopeManage || scope == ScopeLogin || scope == ScopeCheck || scope == ScopeWrite || scope == ScopeSync
}

func ptr(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

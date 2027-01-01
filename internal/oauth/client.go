// Package oauth is the OAuth 2.0 and OpenID Connect server.
//
// Every credential that works once is used up by one conditional UPDATE in the same transaction
// that issues what it buys, so neither parallel requests nor several servers can use it twice.
package oauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/safehttp"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Settings of a client. Names follow RFC 7591 where it has them.
type Settings struct {
	Name             string              `json:"client_name"`
	LogoURI          string              `json:"logo_uri,omitempty"`
	URI              string              `json:"client_uri,omitempty"`         // its home page: where the account page leads back to
	LoginURI         string              `json:"initiate_login_uri,omitempty"` // where it begins a sign-in: people go on there after registering or recovering
	Auth             string              `json:"token_endpoint_auth_method"`   // none, client_secret_basic, client_secret_post, private_key_jwt, tls_client_auth, self_signed_tls_client_auth
	LoginOrigins     []string            `json:"login_origins,omitempty"`      // of its own sign-in and account pages: where its passkeys are asked for
	LinkURI          string              `json:"link_uri,omitempty"`           // its page for links in mail, which get ?token=
	RedirectURIs     []string            `json:"redirect_uris,omitempty"`
	PostLogoutURIs   []string            `json:"post_logout_redirect_uris,omitempty"`
	BackchannelURI   string              `json:"backchannel_logout_uri,omitempty"`
	FrontchannelURI  string              `json:"frontchannel_logout_uri,omitempty"`
	Grants           []string            `json:"grant_types"`
	Scopes           []string            `json:"scopes"`
	JWKS             *jose.JSONWebKeySet `json:"jwks,omitempty"`
	JWKSURI          string              `json:"jwks_uri,omitempty"`
	TLSSubject       string              `json:"tls_client_auth_subject_dn,omitempty"`
	TLSSAN           string              `json:"tls_client_auth_san,omitempty"` // a DNS name or URI such as spiffe://...
	BoundTokens      string              `json:"bound_tokens,omitempty"`        // "", dpop or mtls: refuse unbound tokens
	Workloads        []Workload          `json:"workloads,omitempty"`
	Trusted          bool                `json:"trusted,omitempty"` // the tenant's own application: no consent page
	OpaqueTokens     bool                `json:"opaque_tokens,omitempty"`
	IDTokenAlg       string              `json:"id_token_signed_response_alg,omitempty"`
	AccessTokenAlg   string              `json:"access_token_signing_alg,omitempty"`
	RequirePAR       bool                `json:"require_pushed_authorization_requests,omitempty"`
	PKCEOptional     bool                `json:"pkce_optional,omitempty"`   // for old confidential clients that cannot do PKCE
	KeepRefresh      bool                `json:"keep_refresh,omitempty"`    // confidential clients: do not rotate refresh tokens
	RolesInTokens    bool                `json:"roles_in_tokens,omitempty"` // snapshot of role names; may be stale
	ClaimsInIDToken  bool                `json:"claims_in_id_token,omitempty"`
	Claims           map[string]string   `json:"claims,omitempty"`                 // claim -> attribute of the person, for the scope profile
	ClaimsInAccess   bool                `json:"claims_in_access_token,omitempty"` // a snapshot; may be stale
	MinAAL           int                 `json:"min_aal,omitempty"`
	AccessMinutes    int                 `json:"access_token_minutes,omitempty"`
	RefreshIdleHours int                 `json:"refresh_idle_hours,omitempty"`
	RefreshMaxDays   int                 `json:"refresh_max_days,omitempty"`
	Resources        []string            `json:"resources,omitempty"`        // audiences besides the client's own application
	DocumentUntil    *time.Time          `json:"document_until,omitempty"`   // of a client that describes itself: when its document is read again
	DocumentRefused  string              `json:"document_refused,omitempty"` // why what it says now is not accepted
}

// Workload lets a process prove itself with a token from another issuer instead of a secret, for
// example a SPIFFE JWT-SVID, a Kubernetes service account or a CI job.
type Workload struct {
	Issuer   string            `json:"issuer,omitempty"` // empty for JWT-SVIDs without iss
	JWKSURI  string            `json:"jwks_uri"`
	Audience string            `json:"audience"` // must be in the token's aud
	Subject  string            `json:"subject"`
	Claims   map[string]string `json:"claims,omitempty"` // further exact matches
}

const (
	grantCode     = "authorization_code"
	grantRefresh  = "refresh_token"
	grantClient   = "client_credentials"
	grantDevice   = "urn:ietf:params:oauth:grant-type:device_code"
	grantExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
)

var allGrants = []string{grantCode, grantRefresh, grantClient, grantDevice, grantExchange}
var allAuth = []string{"none", "client_secret_basic", "client_secret_post", "private_key_jwt", "tls_client_auth", "self_signed_tls_client_auth"}

// Scopes with a meaning in Wardreeve. Others belong to applications and are passed through.
const (
	ScopeOpenID  = "openid"
	ScopeOffline = "offline_access"
	ScopeAdmin   = "admin"          // use the management API with the user's own permissions
	ScopeAccount = "account"        // see the person's own account, and end its sessions; nothing that changes how they sign in
	ScopeManage  = "account.manage" // change how the person signs in, from the application's own account pages
	ScopeLogin   = "login"          // for the client itself: sign people in on its own pages
	ScopeCheck   = "authz.check"    // ask for decisions about the application's objects
	ScopeWrite   = "authz.write"    // change the application's relationships
	ScopeSync    = "authz.sync"     // for an agent that decides beside the application: copy what decisions need
)

var scopeRE = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]{1,100}$`)

type Client struct {
	ID         string     `json:"client_id"`
	AppID      uuid.UUID  `json:"app_id"`
	UserID     *uuid.UUID `json:"service_account_id,omitempty"`
	Settings   Settings   `json:"settings"`
	Secrets    []Secret   `json:"secrets"`
	Enabled    bool       `json:"enabled"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"` // exact to the hour; empty: not since it is recorded

	AppSlug     string            `json:"app"`
	AppName     string            `json:"app_name"`
	Audience    string            `json:"audience"`
	AppSettings authz.AppSettings `json:"-"`
}

// Secret is a hashed client secret. Two can overlap during rotation.
type Secret struct {
	Hash      []byte     `json:"hash,omitempty"`
	Hint      string     `json:"hint"` // last four characters
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

const clientSQL = `SELECT c.id, c.app_id, c.user_id, c.settings, c.secrets, c.enabled, c.created_at, c.last_used_at, a.slug AS app_slug, a.name AS app_name, a.audience, a.settings AS app_settings
	FROM clients c JOIN applications a ON a.tenant_id = c.tenant_id AND a.id = c.app_id WHERE c.tenant_id = $1 `

func GetClient(ctx context.Context, tx *db.Tx, id string) (Client, error) {
	c, err := db.One[Client](ctx, tx, clientSQL+`AND c.id = $2`, tx.Tenant, id)
	if published(c.ID) {
		c.Audience, c.AppSettings = "", authz.AppSettings{} // it has none until it says which (see at)
	}
	return c, err
}

func Clients(ctx context.Context, tx *db.Tx, app uuid.UUID) ([]Client, error) {
	return db.All[Client](ctx, tx, clientSQL+`AND c.app_id = $2 ORDER BY c.created_at`, tx.Tenant, app)
}

func (c Client) public() bool { return c.Settings.Auth == "none" }

// FirstParty reports whether the client may handle what people sign in with: the tenant runs it, and it can keep a secret.
func (c Client) FirstParty() bool { return c.Enabled && c.Settings.Trusted && !c.public() }

// PasskeyOrigins lets browsers use the tenant's passkeys on applications of other domains (WebAuthn, related
// origins). It is served only on a host of the tenant's own: on a shared one it would speak for the other tenants.
func (s *Server) PasskeyOrigins(w http.ResponseWriter, r *http.Request, site Site) {
	var out struct {
		Origins []string `json:"origins"`
	}
	if err := s.DB.InTenant(r.Context(), site.Tenant.ID, func(tx *db.Tx) (err error) {
		out.Origins, err = db.Column[string](r.Context(), tx, `SELECT DISTINCT o FROM clients c, jsonb_array_elements_text(c.settings->'login_origins') o WHERE c.tenant_id = $1 AND c.enabled ORDER BY 1`, tx.Tenant)
		return err
	}); err != nil {
		s.sendError(w, r, site, err)
		return
	}
	if out.Origins == nil {
		out.Origins = []string{}
	}
	send(w, http.StatusOK, out)
}

// Site is where the client's own pages ask for passkeys.
func (c Client) Site(at Site) authn.Site {
	st := at.Site
	st.Origins = c.Settings.LoginOrigins
	if st.Origins == nil {
		st.Origins = []string{}
	}
	return st
}

func (c Client) may(grant string) bool { return slices.Contains(c.Settings.Grants, grant) }

func invalid(f string, a ...any) error { return authz.Invalid{Msg: fmt.Sprintf(f, a...)} }

// check validates settings and fills defaults.
func (s *Settings) check(net *safehttp.Client) error {
	if s.Name = strings.TrimSpace(s.Name); s.Name == "" || len(s.Name) > 100 {
		return invalid("a client needs a name of at most 100 bytes")
	}
	if s.Auth == "" {
		s.Auth = "client_secret_basic"
	}
	if !slices.Contains(allAuth, s.Auth) {
		return invalid("token_endpoint_auth_method must be one of %s", strings.Join(allAuth, ", "))
	}
	if len(s.Grants) == 0 {
		s.Grants = []string{grantCode, grantRefresh}
	}
	for _, g := range s.Grants {
		if !slices.Contains(allGrants, g) {
			return invalid("grant type %q is not supported; the implicit and password grants are not offered", g)
		}
		if s.Auth == "none" && (g == grantClient || g == grantExchange) {
			return invalid("%s needs client authentication", g)
		}
	}
	if len(s.Scopes) == 0 {
		s.Scopes = []string{ScopeOpenID, "profile", "email"}
	}
	for _, x := range s.Scopes {
		if !scopeRE.MatchString(x) {
			return invalid("scope %q is not valid", x)
		}
	}
	if slices.Contains(s.Grants, grantCode) && len(s.RedirectURIs) == 0 {
		return invalid("the authorization code grant needs a redirect URI")
	}
	if err := s.checkAddresses(net); err != nil {
		return err
	}
	if err := s.checkOwn(); err != nil {
		return err
	}
	if err := s.checkKeys(net); err != nil {
		return err
	}
	if s.PKCEOptional && s.Auth == "none" {
		return invalid("public clients always need PKCE")
	}
	if s.KeepRefresh && s.Auth == "none" {
		return invalid("refresh tokens of public clients are always rotated")
	}
	if s.BoundTokens != "" && s.BoundTokens != "dpop" && s.BoundTokens != "mtls" {
		return invalid("bound_tokens is dpop or mtls")
	}
	for _, a := range []*string{&s.IDTokenAlg, &s.AccessTokenAlg} {
		if *a == "" {
			*a = map[bool]string{true: "RS256", false: "ES256"}[a == &s.IDTokenAlg] // RS256 is what every OpenID client must support
		}
		if *a != "ES256" && *a != "RS256" && *a != "EdDSA" {
			return invalid("signing algorithms are ES256, RS256 and EdDSA")
		}
	}
	if len(s.Claims) > 30 {
		return invalid("a client can have at most 30 claims")
	}
	for claim, attribute := range s.Claims {
		if !claimRE.MatchString(claim) || ownClaim(claim) {
			return invalid("claims: %q is not a name for a claim, or has a meaning already", claim)
		}
		if attribute == "" || len(attribute) > 100 {
			return invalid("claims: %q needs the name of an attribute", claim)
		}
	}
	for name, r := range map[string][4]int{"min_aal": {s.MinAAL, 0, 2}, "access_token_minutes": {s.AccessMinutes, 0, 1440}, "refresh_idle_hours": {s.RefreshIdleHours, 0, 24 * 365}, "refresh_max_days": {s.RefreshMaxDays, 0, 3650}} {
		if r[0] < r[1] || r[0] > r[2] {
			return invalid("%s must be between %d and %d", name, r[1], r[2])
		}
	}
	return nil
}

// checkAddresses looks at where people are sent and what the server calls.
func (s *Settings) checkAddresses(net *safehttp.Client) error {
	for _, u := range slices.Concat(s.RedirectURIs, s.PostLogoutURIs) {
		if err := checkRedirect(u); err != nil {
			return err
		}
	}
	for _, u := range []string{s.BackchannelURI, s.JWKSURI} {
		if u != "" {
			if err := net.CheckURL(u); err != nil {
				return authz.Invalid{Msg: err.Error()}
			}
		}
	}
	for _, u := range []string{s.LogoURI, s.FrontchannelURI, s.URI, s.LoginURI} {
		if u != "" && secure(u) == nil {
			return invalid("%q must be an https address", u)
		}
	}
	return nil
}

// checkOwn looks at what only the organization's own applications may have: pages for signing in, and for the account.
func (s *Settings) checkOwn() error {
	own := slices.Contains(s.Scopes, ScopeLogin)
	if own || slices.Contains(s.Scopes, ScopeManage) {
		if s.Auth == "none" || !s.Trusted {
			return invalid("the scopes login and account.manage are for the organization's own applications: they need trusted, and a client that can keep a secret")
		}
	} else if len(s.LoginOrigins) > 0 {
		return invalid("login_origins needs the scope login or account.manage")
	}
	if own && (!slices.Contains(s.Grants, grantClient) || !slices.Contains(s.Grants, grantCode)) {
		return invalid("the scope login needs the grant types client_credentials and authorization_code")
	}
	if s.LinkURI != "" {
		if !own {
			return invalid("link_uri needs the scope login")
		}
		if p := secure(s.LinkURI); p == nil || p.Fragment != "" || p.Query().Has("token") {
			return invalid("%q must be an https address without a fragment", s.LinkURI)
		}
	}
	for _, o := range s.LoginOrigins {
		if p := secure(o); p == nil || o != p.Scheme+"://"+strings.ToLower(p.Host) {
			return invalid("login_origins: %q is not an origin such as https://app.example.com", o)
		}
	}
	return nil
}

// checkKeys looks at how the client proves who it is.
func (s *Settings) checkKeys(net *safehttp.Client) error {
	switch s.Auth {
	case "private_key_jwt":
		if (s.JWKS == nil || len(s.JWKS.Keys) == 0) && s.JWKSURI == "" && len(s.Workloads) == 0 {
			return invalid("private_key_jwt needs jwks, jwks_uri or workloads")
		}
	case "tls_client_auth":
		if (s.TLSSubject == "") == (s.TLSSAN == "") {
			return invalid("tls_client_auth needs either tls_client_auth_subject_dn or tls_client_auth_san")
		}
	case "self_signed_tls_client_auth":
		if s.JWKS == nil || len(s.JWKS.Keys) == 0 {
			return invalid("self_signed_tls_client_auth needs jwks with x5c certificates")
		}
	}
	if s.JWKS != nil {
		for _, k := range s.JWKS.Keys {
			if !k.Valid() || !k.IsPublic() {
				return invalid("jwks must hold public keys only")
			}
		}
	}
	for _, w := range s.Workloads {
		if err := net.CheckURL(w.JWKSURI); err != nil || w.Audience == "" || w.Subject == "" || strings.Contains(w.Subject, "*") {
			return invalid("a workload needs a jwks_uri, an audience and an exact subject")
		}
	}
	return nil
}

// secure reads an address with https, or http on the own machine. It returns nil for any other.
func secure(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" && !loopback(u) || u.Host == "" {
		return nil
	}
	return u
}

var claimRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_:/.-]{0,199}$`)

func loopback(u *url.URL) bool {
	a, err := netip.ParseAddr(u.Hostname())
	return u.Scheme == "http" && (err == nil && a.IsLoopback() || u.Hostname() == "localhost")
}

// checkRedirect accepts https addresses, http on the own machine, and private schemes of apps.
func checkRedirect(s string) error {
	u, err := url.Parse(s)
	if err != nil || strings.ContainsAny(s, "#*\\ \t\r\n") || u.User != nil || strings.Contains(u.EscapedPath(), "/../") || strings.Contains(strings.ToLower(s), "%2e%2e") {
		return invalid("redirect address %q is not valid", s)
	}
	switch {
	case u.Scheme == "https" && u.Host != "", loopback(u):
		return nil
	case strings.Contains(u.Scheme, ".") && u.Host == "": // com.example.app:/callback, RFC 8252 §7.1
		return nil
	}
	return invalid("redirect address %q must use https, http on localhost, or an app's own scheme such as com.example.app:/callback", s)
}

// redirectAllowed compares exactly; only the port of an http loopback IP address may differ (OA-02).
func redirectAllowed(list []string, got string) bool {
	if slices.Contains(list, got) {
		return true
	}
	g, err := url.Parse(got)
	if err != nil || g.Scheme != "http" {
		return false
	}
	if a, err := netip.ParseAddr(g.Hostname()); err != nil || !a.IsLoopback() {
		return false
	}
	for _, s := range list {
		r, err := url.Parse(s)
		if err == nil && r.Scheme == "http" && r.Hostname() == g.Hostname() && got == strings.Replace(s, r.Host, g.Host, 1) {
			return true
		}
	}
	return false
}

// mayChange keeps someone who runs one application from reaching further through its clients: into
// the management API with other people's sign-ins, into other applications, or into what the
// client's service account may do.
func (s *Server) mayChange(ctx context.Context, tx *db.Tx, app uuid.UUID, old Client, set Settings) error {
	// Whoever controls a client with one of these can act as an administrator, or gets to see passwords.
	if slices.ContainsFunc(slices.Concat(set.Scopes, old.Settings.Scopes), func(x string) bool { return x == ScopeAdmin || x == ScopeLogin || x == ScopeManage }) {
		if err := s.Authz.MayOwn(ctx, tx); err != nil {
			return err
		}
	}
	// With this scope an application sees where people are signed in, and can end that. So whoever could send
	// its sign-ins elsewhere, or make a new secret for it, needs the same right as who gives it the scope.
	if slices.Contains(set.Scopes, ScopeAccount) || slices.Contains(old.Settings.Scopes, ScopeAccount) {
		if err := s.Authz.MayGive(ctx, tx, []string{"tenant:users.read", "tenant:users.write"}, authz.Ref{Type: "tenant", ID: tx.Tenant.String()}, nil); err != nil {
			return err
		}
	}
	// Its tokens show attributes to people who may run an application, but not see everybody.
	for claim, attribute := range set.Claims {
		if old.Settings.Claims[claim] != attribute {
			if err := s.Authz.MayGive(ctx, tx, []string{"tenant:users.read"}, authz.Ref{Type: "tenant", ID: tx.Tenant.String()}, nil); err != nil {
				return err
			}
			break
		}
	}
	if old.UserID != nil {
		if err := s.Authz.MayControl(ctx, tx, *old.UserID); err != nil {
			return err
		}
	}
	// These scopes let the client itself ask about, or change, its application's relationships.
	for scope, permission := range map[string]string{ScopeCheck: "application:decisions.check", ScopeWrite: "application:relations.write"} {
		if slices.Contains(set.Scopes, scope) && !slices.Contains(old.Settings.Scopes, scope) {
			if err := s.Authz.MayGive(ctx, tx, []string{permission}, authz.Ref{Type: "application", ID: app.String()}, nil); err != nil {
				return err
			}
		}
	}
	if slices.Contains(set.Scopes, ScopeSync) && !slices.Contains(old.Settings.Scopes, ScopeSync) {
		if err := s.Authz.MayGive(ctx, tx, []string{"tenant:users.read", "tenant:groups.read", "tenant:access.read", "application:relations.read"}, authz.Ref{Type: "tenant", ID: tx.Tenant.String()}, nil); err != nil {
			return err
		}
	}
	for _, aud := range set.Resources {
		if slices.Contains(old.Settings.Resources, aud) {
			continue
		}
		scope := authz.Ref{Type: "tenant", ID: tx.Tenant.String()}
		ids, err := db.Column[uuid.UUID](ctx, tx, `SELECT id FROM applications WHERE tenant_id = $1 AND audience = $2`, tx.Tenant, aud)
		if err != nil {
			return err
		}
		if len(ids) > 0 {
			scope = authz.Ref{Type: "application", ID: ids[0].String()}
		}
		if err := s.Authz.MayGive(ctx, tx, []string{"application:clients.write"}, scope, nil); err != nil {
			return err
		}
	}
	return nil
}

func (s Settings) secret() bool { return strings.HasPrefix(s.Auth, "client_secret") }

// Proof is what of the settings decides who can act as the client.
func (s Settings) Proof() Settings {
	return Settings{Auth: s.Auth, JWKS: s.JWKS, JWKSURI: s.JWKSURI, TLSSubject: s.TLSSubject, TLSSAN: s.TLSSAN, Workloads: s.Workloads}
}

// SaveClient creates a client when id is empty, else updates it. A new confidential client gets a
// secret, returned once. Clients that act on their own get a service account.
func (s *Server) SaveClient(ctx context.Context, tx *db.Tx, id string, app uuid.UUID, set Settings, enabled bool) (Client, string, error) {
	if published(id) {
		// Its document says what it is. Here it can only be switched off and on.
		if c, err := GetClient(ctx, tx, id); err != nil {
			return c, "", err
		} else if !Same(c.Settings, set) {
			return c, "", invalid("this client describes itself at its address; here it can only be switched off and on")
		}
	} else if err := set.check(s.Net); err != nil {
		return Client{}, "", err
	}
	event, plain := "client.updated", ""
	var old Client
	if id != "" {
		var err error
		if old, err = GetClient(ctx, tx, id); err != nil {
			return old, "", err
		}
	}
	if err := s.mayChange(ctx, tx, app, old, set); err != nil {
		return old, "", err
	}
	if id == "" {
		event, id = "client.created", uuid.NewString()
		secrets := []Secret{}
		if set.secret() {
			var x Secret
			plain, x = newSecret()
			secrets = append(secrets, x)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO clients (tenant_id, id, app_id, settings, secrets) VALUES ($1,$2,$3,$4,$5)`, tx.Tenant, id, app, set, secrets); err != nil {
			return Client{}, "", err
		}
	} else {
		// Secrets that did not count for a while may have leaked and been forgotten: they never count again.
		keep := set.secret() && old.Settings.secret()
		c, err := tx.Exec(ctx, `UPDATE clients SET settings = $3, enabled = $4, secrets = CASE WHEN $6 THEN secrets ELSE '[]' END WHERE tenant_id = $1 AND id = $2 AND app_id = $5`, tx.Tenant, id, set, enabled, app, keep)
		if err != nil {
			return Client{}, "", err
		}
		if c.RowsAffected() == 0 {
			return Client{}, "", db.ErrNotFound
		}
		if !enabled {
			if _, err := tx.Exec(ctx, `UPDATE grants SET revoked_at = now() WHERE tenant_id = $1 AND client_id = $2 AND revoked_at IS NULL`, tx.Tenant, id); err != nil {
				return Client{}, "", err
			}
		}
	}
	c, err := GetClient(ctx, tx, id)
	if err != nil {
		return c, "", err
	}
	if c.UserID == nil && slices.Contains(set.Grants, grantClient) {
		u, err := s.Authn.Dir.CreateUser(ctx, tx, directory.User{Kind: "service", Username: "client-" + id, Name: set.Name})
		if err != nil {
			return c, "", err
		}
		if _, err := tx.Exec(ctx, `UPDATE clients SET user_id = $3 WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id, u.ID); err != nil {
			return c, "", err
		}
		c.UserID = &u.ID
	}
	data := map[string]any{"name": set.Name, "enabled": enabled, "grants": set.Grants, "auth": set.Auth, "redirect_uris": set.RedirectURIs,
		"scopes": set.Scopes, "trusted": set.Trusted, "resources": set.Resources, "claims": set.Claims}
	for _, w := range set.Workloads {
		who, _ := data["workloads"].([]string)
		data["workloads"] = append(who, w.Subject)
	}
	return c, plain, audit.Record(ctx, tx, audit.Event{Type: event, Target: "client:" + id, Data: data})
}

func newSecret() (string, Secret) {
	p := "ags_" + secret.Token()
	return p, Secret{Hash: secret.Hash(p), Hint: p[len(p)-4:], CreatedAt: time.Now().UTC()}
}

// RotateSecret adds a new secret. Old ones end after overlap.
func (s *Server) RotateSecret(ctx context.Context, tx *db.Tx, id string, overlap time.Duration) (string, error) {
	c, err := GetClient(ctx, tx, id)
	if err != nil {
		return "", err
	}
	if !c.Settings.secret() {
		return "", invalid("this client does not use a secret")
	}
	if err := s.mayChange(ctx, tx, c.AppID, c, c.Settings); err != nil {
		return "", err
	}
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT secrets FROM clients WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tx.Tenant, id).Scan(&raw); errors.Is(err, pgx.ErrNoRows) {
		return "", db.ErrNotFound
	} else if err != nil {
		return "", err
	}
	var list []Secret
	if err := json.Unmarshal(raw, &list); err != nil {
		return "", err
	}
	end := time.Now().Add(overlap)
	list = slices.DeleteFunc(list, func(x Secret) bool { return overlap <= 0 || x.ExpiresAt != nil && x.ExpiresAt.Before(time.Now()) })
	for i := range list {
		if list[i].ExpiresAt == nil || list[i].ExpiresAt.After(end) {
			list[i].ExpiresAt = &end
		}
	}
	plain, x := newSecret()
	if _, err := tx.Exec(ctx, `UPDATE clients SET secrets = $3 WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id, append(list, x)); err != nil {
		return "", err
	}
	return plain, audit.Record(ctx, tx, audit.Event{Type: "client.secret_rotated", Target: "client:" + id, Data: map[string]any{"overlap_minutes": int(overlap.Minutes())}})
}

// DeleteClient removes a client with its grants and service account.
func (s *Server) DeleteClient(ctx context.Context, tx *db.Tx, id string) error {
	c, err := GetClient(ctx, tx, id)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM clients WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id); err != nil {
		return err
	}
	if c.UserID != nil {
		if err := s.Authn.Dir.DeleteUser(ctx, tx, *c.UserID); err != nil {
			return err
		}
	}
	return audit.Record(ctx, tx, audit.Event{Type: "client.deleted", Target: "client:" + id})
}

// DeleteApp removes an application with its clients and their service accounts.
func (s *Server) DeleteApp(ctx context.Context, tx *db.Tx, app uuid.UUID) error {
	cs, err := Clients(ctx, tx, app)
	if err != nil {
		return err
	}
	for _, c := range cs {
		if err := s.DeleteClient(ctx, tx, c.ID); err != nil {
			return err
		}
	}
	return s.Authz.DeleteApp(ctx, tx, app)
}

func (c Client) secretMatches(got string) bool {
	h, ok := secret.Hash(got), false
	for _, s := range c.Secrets {
		if s.ExpiresAt != nil && s.ExpiresAt.Before(time.Now()) {
			continue
		}
		ok = subtle.ConstantTimeCompare(h, s.Hash) == 1 || ok
	}
	return ok
}

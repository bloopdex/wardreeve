package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/google/uuid"
)

// Claims of an access token (RFC 9068).
type Claims struct {
	Issuer   string         `json:"iss"`
	Subject  string         `json:"sub"`
	Audience string         `json:"aud"`
	Client   string         `json:"client_id"`
	Scope    string         `json:"scope"`
	Expires  int64          `json:"exp"`
	Issued   int64          `json:"iat"`
	ID       string         `json:"jti"`
	Grant    string         `json:"gid,omitempty"` // Wardreeve's own record of the authorization
	Session  string         `json:"sid,omitempty"`
	AuthTime int64          `json:"auth_time,omitempty"`
	ACR      string         `json:"acr,omitempty"`
	AMR      []string       `json:"amr,omitempty"`
	Roles    []string       `json:"roles,omitempty"`
	Confirm  *confirmation  `json:"cnf,omitempty"`
	Actor    map[string]any `json:"act,omitempty"`
	More     map[string]any `json:"-"` // attributes of the person that the client wants in its tokens
}

type plainClaims Claims

// all is everything a token says.
func (c Claims) all() map[string]any {
	raw, _ := json.Marshal(plainClaims(c))
	out := map[string]any{}
	json.Unmarshal(raw, &out)
	for k, v := range c.More {
		if !ownClaim(k) {
			out[k] = v
		}
	}
	return out
}

func (c Claims) MarshalJSON() ([]byte, error) { return json.Marshal(c.all()) }

func (c *Claims) UnmarshalJSON(b []byte) error {
	*c = Claims{}
	if err := json.Unmarshal(b, (*plainClaims)(c)); err != nil {
		return err
	}
	if err := json.Unmarshal(b, &c.More); err != nil {
		return err
	}
	maps.DeleteFunc(c.More, func(k string, _ any) bool { return ownClaim(k) })
	return nil
}

// ownClaim reports whether a claim has a meaning already, in any spelling: Go, and others, read "ACR" as "acr".
func ownClaim(claim string) bool {
	return slices.ContainsFunc(ownClaims, func(k string) bool { return strings.EqualFold(k, claim) })
}

// ownClaims have a meaning for whoever reads a token of Wardreeve. A client cannot give them another.
var ownClaims = []string{"iss", "sub", "aud", "exp", "iat", "nbf", "jti", "client_id", "scope", "gid", "sid", "auth_time", "acr", "amr", "azp", "nonce", "at_hash", "c_hash", "s_hash", "cnf", "act", "may_act", "events", "active", "token_type",
	"username", "name", "preferred_username", "locale", "updated_at", "email", "email_verified", "phone_number", "phone_number_verified", "groups", "roles", "toe", "txn"}

// AAL is the assurance level of the sign-in behind the token.
func (c Claims) AAL() int {
	if c.ACR == acr(2) {
		return 2
	}
	return 1
}

type confirmation struct {
	JKT  string `json:"jkt,omitempty"`
	Cert string `json:"x5t#S256,omitempty"`
}

const defaultMinutes = 5 // life of an access token

const (
	typAccess = "at+jwt"
	typID     = "JWT"
	typLogout = "logout+jwt"
)

func acr(aal int) string {
	if aal >= 2 {
		return "aal2"
	}
	return "aal1"
}

// grant is one authorization given to one client.
type grant struct {
	ID        uuid.UUID
	ClientID  string
	UserID    uuid.UUID
	SessionID *uuid.UUID
	Scopes    []string
	Audience  []string
	Offline   bool
	AuthTime  time.Time
	AAL       int
	AMR       []string
	Data      grantData
	ExpiresAt time.Time
}

type grantData struct {
	JKT  string `json:"jkt,omitempty"`  // refresh tokens of public clients are bound to this key
	Cert string `json:"cert,omitempty"` // or to this certificate
	Iss  string `json:"iss,omitempty"`  // under which address the client got its tokens, for the sign-out message
}

// session is the sign-in behind a grant, as policies see it.
func (g grant) session() session.Session {
	return session.Session{UserID: g.UserID, AAL: g.AAL, AMR: g.AMR, AuthTime: g.AuthTime}
}

const grantColumns = `g.id, g.client_id, g.user_id, g.session_id, g.scopes, g.audience, g.offline, g.auth_time, g.aal, g.amr, g.data, g.expires_at`

// validGrant is the condition under which a grant counts: nobody revoked it, the user is active,
// and its session still runs unless it is an offline grant.
const validGrant = `g.revoked_at IS NULL AND g.expires_at > now() AND EXISTS (SELECT 1 FROM users u WHERE u.tenant_id = g.tenant_id AND u.id = g.user_id AND ` + db.Live + `)
	AND EXISTS (SELECT 1 FROM clients c WHERE c.tenant_id = g.tenant_id AND c.id = g.client_id AND c.enabled)
	AND (g.offline OR g.session_id IS NULL OR EXISTS (SELECT 1 FROM sessions s WHERE s.tenant_id = g.tenant_id AND s.id = g.session_id AND s.revoked_at IS NULL AND ` + session.Running + `))`

func getGrant(ctx context.Context, tx *db.Tx, id uuid.UUID) (grant, error) {
	g, err := db.One[grant](ctx, tx, `SELECT `+grantColumns+` FROM grants g WHERE g.tenant_id = $1 AND g.id = $2 AND `+validGrant, tx.Tenant, id)
	if errors.Is(err, db.ErrNotFound) {
		err = fail("invalid_grant", "The authorization has ended.")
	}
	return g, err
}

func (s *Server) newGrant(ctx context.Context, tx *db.Tx, c Client, g grant) (grant, error) {
	days := 90
	if c.Settings.RefreshMaxDays > 0 {
		days = c.Settings.RefreshMaxDays
	}
	if g.Scopes == nil {
		g.Scopes = []string{}
	}
	if g.AMR == nil {
		g.AMR = []string{}
	}
	return db.One[grant](ctx, tx, `INSERT INTO grants AS g (tenant_id, client_id, user_id, session_id, scopes, audience, offline, auth_time, aal, amr, data, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11, now() + make_interval(days => $12)) RETURNING `+grantColumns,
		tx.Tenant, c.ID, g.UserID, g.SessionID, g.Scopes, g.Audience, g.Offline, g.AuthTime, g.AAL, g.AMR, g.Data, days)
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	IssuedType   string `json:"issued_token_type,omitempty"`
}

// binding is the key a token is tied to, from the request that obtains it.
type binding struct{ jkt, cert string }

func (s *Server) binding(ctx context.Context, tx *db.Tx, r *http.Request, site Site, c Client) (binding, error) {
	jkt, err := checkDPoP(ctx, tx, r, site.Base+strings.TrimPrefix(r.URL.Path, "/t/"+site.Tenant.Slug), "")
	if err != nil {
		return binding{}, err
	}
	b := binding{jkt: jkt}
	if c.Settings.BoundTokens == "mtls" || strings.HasSuffix(c.Settings.Auth, "tls_client_auth") {
		b.cert = certThumb(clientCert(ctx))
	}
	if c.Settings.BoundTokens == "dpop" && b.jkt == "" {
		return b, fail("invalid_dpop_proof", "This client must send a DPoP proof.")
	}
	if c.Settings.BoundTokens == "mtls" && b.cert == "" {
		return b, fail("invalid_request", "This client must connect with its certificate.")
	}
	return b, nil
}

// access makes an access token. g is nil for a client acting on its own.
func (s *Server) access(ctx context.Context, tx *db.Tx, site Site, c Client, g *grant, sub string, scopes []string, aud string, b binding, act map[string]any) (tokenResponse, error) {
	minutes := defaultMinutes
	if c.Settings.AccessMinutes > 0 {
		minutes = c.Settings.AccessMinutes
	}
	now := time.Now()
	cl := Claims{Issuer: site.Issuer(), Subject: sub, Audience: aud, Client: c.ID, Scope: strings.Join(scopes, " "), Issued: now.Unix(), Expires: now.Add(time.Duration(minutes) * time.Minute).Unix(), ID: uuid.NewString(), Actor: act}
	if g != nil {
		cl.Grant, cl.AuthTime, cl.ACR, cl.AMR = g.ID.String(), g.AuthTime.Unix(), acr(g.AAL), g.AMR
		if g.SessionID != nil {
			cl.Session = g.SessionID.String()
		}
	}
	if b != (binding{}) {
		cl.Confirm = &confirmation{b.jkt, b.cert}
	}
	if c.Settings.RolesInTokens {
		var err error
		if cl.Roles, err = rolesFor(ctx, tx, sub, c.AppID); err != nil {
			return tokenResponse{}, err
		}
	}
	if g != nil && c.Settings.ClaimsInAccess && slices.Contains(scopes, "profile") {
		u, err := directory.GetUser(ctx, tx, g.UserID)
		if err != nil {
			return tokenResponse{}, err
		}
		cl.More = map[string]any{}
		c.attributes(u, cl.More)
	}
	out := tokenResponse{TokenType: "Bearer", ExpiresIn: minutes * 60, Scope: cl.Scope}
	if b.jkt != "" {
		out.TokenType = "DPoP"
	}
	var err error
	if c.Settings.OpaqueTokens {
		out.AccessToken = "aga_" + secret.Token()
		var gid *uuid.UUID
		if g != nil {
			gid = &g.ID
		}
		_, err = tx.Exec(ctx, `INSERT INTO access_tokens (tenant_id, hash, grant_id, client_id, claims, expires_at) VALUES ($1,$2,$3,$4,$5,$6)`,
			tx.Tenant, secret.Hash(out.AccessToken), gid, c.ID, cl, time.Unix(cl.Expires, 0))
	} else {
		out.AccessToken, err = s.Keys.Sign(ctx, tx, c.Settings.AccessTokenAlg, typAccess, cl)
	}
	return out, err
}

// rolesFor names the roles a user holds on the tenant or the application.
func rolesFor(ctx context.Context, tx *db.Tx, user string, app uuid.UUID) ([]string, error) {
	gs, err := authz.Grants(ctx, tx, authz.Node{Ref: authz.Ref{Type: "user", ID: user}})
	out := []string{}
	for _, g := range gs {
		if g.Scope.Type == "tenant" || g.Scope.Type == "application" && g.Scope.ID == app.String() {
			if !slices.Contains(out, g.Role) {
				out = append(out, g.Role)
			}
		}
	}
	slices.Sort(out)
	return out, err
}

func (s *Server) refreshToken(ctx context.Context, tx *db.Tx, c Client, g grant) (string, error) {
	hours := 24 * 30
	if c.Settings.RefreshIdleHours > 0 {
		hours = c.Settings.RefreshIdleHours
	}
	end := time.Now().Add(time.Duration(hours) * time.Hour)
	if end.After(g.ExpiresAt) {
		end = g.ExpiresAt
	}
	t := "agr_" + secret.Token()
	_, err := tx.Exec(ctx, `INSERT INTO refresh_tokens (tenant_id, hash, grant_id, expires_at) VALUES ($1,$2,$3,$4)`, tx.Tenant, secret.Hash(t), g.ID, end)
	return t, err
}

func (s *Server) idToken(ctx context.Context, tx *db.Tx, site Site, c Client, g grant, scopes []string, nonce, accessToken string) (string, error) {
	now := time.Now()
	cl := map[string]any{}
	if c.Settings.ClaimsInIDToken {
		var err error
		if cl, err = s.userClaims(ctx, tx, g.UserID, scopes, c); err != nil {
			return "", err
		}
	}
	cl["iss"], cl["sub"], cl["aud"], cl["azp"] = site.Issuer(), g.UserID.String(), c.ID, c.ID
	cl["iat"], cl["exp"], cl["auth_time"], cl["acr"], cl["amr"] = now.Unix(), now.Add(10*time.Minute).Unix(), g.AuthTime.Unix(), acr(g.AAL), g.AMR
	if g.SessionID != nil {
		cl["sid"] = g.SessionID.String()
	}
	if nonce != "" {
		cl["nonce"] = nonce
	}
	if accessToken != "" && c.Settings.IDTokenAlg != "EdDSA" {
		h := sha256.Sum256([]byte(accessToken))
		cl["at_hash"] = base64.RawURLEncoding.EncodeToString(h[:16])
	}
	return s.Keys.Sign(ctx, tx, c.Settings.IDTokenAlg, typID, cl)
}

// userClaims returns what the scopes allow to know about a user.
func (s *Server) userClaims(ctx context.Context, tx *db.Tx, id uuid.UUID, scopes []string, c Client) (map[string]any, error) {
	u, err := directory.GetUser(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"sub": u.ID.String()}
	if slices.Contains(scopes, "profile") {
		out["preferred_username"], out["updated_at"] = u.Username, u.UpdatedAt.Unix()
		out["name"] = u.Name
		if u.Name == "" {
			out["name"] = u.Username
		}
		if u.Language != "" {
			out["locale"] = u.Language
		}
		c.attributes(u, out)
	}
	if slices.Contains(scopes, "email") && u.Email != nil {
		out["email"], out["email_verified"] = *u.Email, u.EmailVerified
	}
	if slices.Contains(scopes, "phone") && u.Phone != nil {
		out["phone_number"], out["phone_number_verified"] = *u.Phone, u.PhoneVerified
	}
	if slices.Contains(scopes, "groups") {
		gs, err := db.Column[string](ctx, tx, `WITH RECURSIVE m(id) AS (
			SELECT object_id FROM tuples WHERE tenant_id = $1 AND object_type = 'group' AND subject_type = 'user' AND subject_id = $2 AND (expires_at IS NULL OR expires_at > now())
			UNION SELECT t.object_id FROM m JOIN tuples t ON t.tenant_id = $1 AND t.object_type = 'group' AND t.subject_type = 'group' AND t.subject_id = m.id AND t.subject_rel = 'member' AND (t.expires_at IS NULL OR t.expires_at > now()))
			SELECT g.name FROM m JOIN groups g ON g.tenant_id = $1 AND g.id = m.id::uuid ORDER BY 1 LIMIT 500`, tx.Tenant, id.String())
		if err != nil {
			return nil, err
		}
		out["groups"] = gs
	}
	if slices.Contains(scopes, "roles") {
		if out["roles"], err = rolesFor(ctx, tx, id.String(), c.AppID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// attributes adds what the client wants to learn of the person's attributes.
func (c Client) attributes(u directory.User, to map[string]any) {
	for claim, name := range c.Settings.Claims {
		if v, ok := u.Attributes[name]; ok && v != nil {
			to[claim] = v
		}
	}
}

// Learns names the attributes that a client gets with these scopes, for the page that asks the person.
func (c Client) Learns(scopes []string) []string {
	if !slices.Contains(scopes, "profile") {
		return nil
	}
	return slices.Compact(slices.Sorted(maps.Values(c.Settings.Claims)))
}

// ErrToken is the answer to every access token that is not good.
var ErrToken = &Error{Code: "invalid_token", Desc: "The access token is not valid.", Status: http.StatusUnauthorized}

// Inspect checks an access token of this tenant against the database: signature or hash, expiry,
// revocation, and that its grant, user and client still count.
func (s *Server) Inspect(ctx context.Context, tx *db.Tx, site Site, token string) (Claims, error) {
	var c Claims
	if strings.HasPrefix(token, "aga_") {
		raw, err := db.Column[[]byte](ctx, tx, `SELECT claims FROM access_tokens WHERE tenant_id = $1 AND hash = $2 AND expires_at > now() AND revoked_at IS NULL`, tx.Tenant, secret.Hash(token))
		if err != nil {
			return c, err
		}
		if len(raw) == 0 || json.Unmarshal(raw[0], &c) != nil {
			return c, ErrToken
		}
	} else {
		if len(token) > 16<<10 {
			return c, ErrToken
		}
		if err := s.Keys.Verify(ctx, tx, token, typAccess, &c); errors.Is(err, keys.ErrInvalid) {
			return c, ErrToken
		} else if err != nil { // the token may be right
			return c, err
		}
		var revoked bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM seen_ids WHERE tenant_id = $1 AND kind = 'revoked' AND hash = $2)`, tx.Tenant, secret.Hash(c.ID)).Scan(&revoked); err != nil {
			return c, err
		}
		if revoked {
			return c, ErrToken
		}
	}
	if c.Issuer != site.Issuer() || time.Now().Unix() >= c.Expires {
		return c, ErrToken
	}
	var ok bool
	var err error
	if c.Grant != "" { // after a token exchange c.Client is not the client of the grant; both must be enabled
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM grants g WHERE g.tenant_id = $1 AND g.id = $2::uuid AND `+validGrant+`) AND EXISTS (SELECT 1 FROM clients WHERE tenant_id = $1 AND id = $3 AND enabled)`, tx.Tenant, c.Grant, c.Client).Scan(&ok)
	} else {
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM clients c JOIN users u ON u.tenant_id = c.tenant_id AND u.id = c.user_id
			WHERE c.tenant_id = $1 AND c.id = $2 AND c.enabled AND `+db.Live+` AND u.id::text = $3)`, tx.Tenant, c.Client, c.Subject).Scan(&ok)
	}
	if err != nil {
		return c, err
	}
	if !ok {
		return c, ErrToken
	}
	return c, nil
}

// Bearer authenticates a request to one of Wardreeve's own endpoints, including the binding of the
// token to a key or certificate. address is the endpoint's public URL.
func (s *Server) Bearer(ctx context.Context, tx *db.Tx, r *http.Request, site Site, address string) (Claims, error) {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	isDPoP := strings.EqualFold(scheme, "DPoP")
	if !isDPoP && !strings.EqualFold(scheme, "Bearer") || token == "" {
		return Claims{}, ErrToken
	}
	c, err := s.Inspect(ctx, tx, site, token)
	if err != nil {
		return c, err
	}
	if c.Confirm != nil && c.Confirm.JKT != "" {
		if !isDPoP {
			return c, ErrToken // a bound token shown without its key may be stolen
		}
		jkt, err := checkDPoP(ctx, tx, r, address, token)
		if err != nil {
			return c, err
		}
		if jkt != c.Confirm.JKT {
			return c, ErrToken
		}
	} else if isDPoP {
		return c, ErrToken
	}
	if c.Confirm != nil && c.Confirm.Cert != "" && certThumb(clientCert(ctx)) != c.Confirm.Cert {
		return c, ErrToken
	}
	return c, nil
}

// Challenge writes the WWW-Authenticate header for a refused token.
func Challenge(w http.ResponseWriter, err error) {
	var e *Error
	if errors.As(err, &e) && e.Status == http.StatusUnauthorized {
		w.Header().Add("WWW-Authenticate", `Bearer error="`+e.Code+`", error_description="`+e.Desc+`"`)
		w.Header().Add("WWW-Authenticate", `DPoP algs="ES256 EdDSA RS256 PS256"`)
	}
}

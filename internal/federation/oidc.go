package federation

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

type metadata struct {
	Issuer    string   `json:"issuer"`
	Authorize string   `json:"authorization_endpoint"`
	Token     string   `json:"token_endpoint"`
	JWKS      string   `json:"jwks_uri"`
	UserInfo  string   `json:"userinfo_endpoint"`
	Auth      []string `json:"token_endpoint_auth_methods_supported"`
}

type cache struct {
	mu sync.Mutex
	m  map[string]cached
}

type cached struct {
	metadata
	until time.Time
}

// discover reads the provider's metadata, at most once an hour.
func (s *Service) discover(ctx context.Context, issuer string) (metadata, error) {
	s.discovered.mu.Lock()
	c, ok := s.discovered.m[issuer]
	s.discovered.mu.Unlock()
	if ok && time.Now().Before(c.until) {
		return c.metadata, nil
	}
	var m metadata
	if err := s.Net.JSON(ctx, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", &m); err != nil {
		return m, err
	}
	if m.Issuer != issuer {
		return m, fmt.Errorf("the provider calls itself %q, not %q", m.Issuer, issuer)
	}
	for _, u := range []string{m.Authorize, m.Token, m.JWKS} {
		if err := s.Net.CheckURL(u); err != nil {
			return m, err
		}
	}
	if b, _ := json.Marshal(m); len(b) > 10<<10 { // it is kept in memory
		return m, errors.New("the description of the provider is too long")
	}
	s.discovered.mu.Lock()
	defer s.discovered.mu.Unlock()
	if s.discovered.m == nil || len(s.discovered.m) > 2000 {
		s.discovered.m = map[string]cached{}
	}
	s.discovered.m[issuer] = cached{m, time.Now().Add(time.Hour)}
	return m, nil
}

func (s *Service) endpoints(ctx context.Context, c Connection) (metadata, error) {
	if c.Kind == "oidc" {
		return s.discover(ctx, c.Settings.Issuer)
	}
	base := strings.TrimRight(c.Settings.Issuer, "/")
	m := metadata{Authorize: base + "/login/oauth/authorize", Token: base + "/login/oauth/access_token", UserInfo: base + "/api/v3/user", Auth: []string{"client_secret_post"}}
	if base == "https://github.com" {
		m.UserInfo = "https://api.github.com/user"
	}
	return m, nil
}

// upstream is what a flow remembers while the person is at the provider.
type upstream struct {
	Connection uuid.UUID `json:"connection"`
	State      string    `json:"state"`
	Nonce      string    `json:"nonce"`
	Verifier   string    `json:"verifier"`
	Asked      time.Time `json:"asked"`
}

// CallbackURL is the address to register at the provider. Each connection has its own, so an
// answer from one provider cannot be passed off as another's.
func CallbackURL(site authn.Site, slug string) string { return site.Base + "/login/callback/" + slug }

func find(ctx context.Context, tx *db.Tx, slug string) (Connection, error) {
	c, err := db.One[Connection](ctx, tx, `SELECT `+columns+` FROM connections WHERE tenant_id = $1 AND slug = $2 AND enabled AND kind <> 'ldap'`, tx.Tenant, slug)
	if errors.Is(err, db.ErrNotFound) {
		err = invalid("This way to sign in is not available.")
	}
	return c, err
}

// Start returns the provider's address to send the browser to. state comes back with the answer; if empty, a random one is made.
func (s *Service) Start(ctx context.Context, t uuid.UUID, flow, slug string, site authn.Site, state string) (string, error) {
	var c Connection
	err := s.DB.InTenant(ctx, t, func(tx *db.Tx) (err error) { c, err = find(ctx, tx, slug); return err })
	if err != nil {
		return "", err
	}
	m, err := s.endpoints(ctx, c)
	if err != nil {
		return "", s.trouble(ctx, t, c, "discovery", err)
	}
	if state == "" {
		state = secret.Token()
	}
	u := upstream{c.ID, state, secret.Token(), secret.Token(), time.Now()}
	hint, again := "", false
	if err := s.Authn.With(ctx, t, flow, func(tx *db.Tx, f *authn.Flow) error {
		if f.Kind != "login" && f.Kind != "link" {
			return authn.ErrFlow
		}
		hint, again = f.Hint, f.Again()
		f.Upstream, _ = json.Marshal(u)
		return nil
	}); err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(u.Verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {c.Settings.ClientID}, "redirect_uri": {CallbackURL(site, c.Slug)}, "scope": {strings.Join(c.Settings.Scopes, " ")}, "state": {u.State},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(h[:])}, "code_challenge_method": {"S256"}}
	if c.Kind == "github" {
		q.Set("scope", "read:user user:email")
	} else {
		q.Set("nonce", u.Nonce)
		if again { // with an open session there, the provider would otherwise answer without asking anybody anything
			q.Set("max_age", "0")
		}
	}
	if strings.Contains(hint, "@") {
		q.Set("login_hint", hint)
	}
	sep := "?"
	if strings.Contains(m.Authorize, "?") {
		sep = "&"
	}
	return m.Authorize + sep + q.Encode(), nil
}

// trouble records why a provider could not be used, and returns something fit for the person.
func (s *Service) trouble(ctx context.Context, t uuid.UUID, c Connection, step string, why error) error {
	if err := s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
		return audit.Record(ctx, tx, audit.Event{Type: "identity.failed", Actor: "connection:" + c.ID.String(), Target: "connection:" + c.ID.String(), Outcome: "refused", Data: map[string]any{"step": step, "why": why.Error()}})
	}); err != nil {
		return err
	}
	return invalid("Signing in with %s did not work. Please try again.", c.Name)
}

// Callback handles the provider's answer. For a flow of kind link it connects the identity to the
// signed-in person and reports linked. slug names the connection that the answer came to. It is empty if an application
// hands the answer over: then oauth.ReturnTo compared it before the application got anything.
func (s *Service) Callback(ctx context.Context, t uuid.UUID, flow, slug string, q url.Values, site authn.Site) (linked bool, err error) {
	var c Connection
	var u upstream
	var password string
	again := false
	err = s.Authn.With(ctx, t, flow, func(tx *db.Tx, f *authn.Flow) (err error) {
		if f.Upstream == nil || json.Unmarshal(f.Upstream, &u) != nil {
			return authn.ErrFlow
		}
		if slug == "" {
			c, err = Get(ctx, tx, u.Connection)
		} else {
			c, err = find(ctx, tx, slug)
		}
		if err != nil {
			return err
		}
		if !c.Enabled || u.Connection != c.ID || subtle.ConstantTimeCompare([]byte(u.State), []byte(q.Get("state"))) != 1 {
			return authn.ErrFlow
		}
		f.Upstream, again = nil, f.Again() // each answer counts once
		password, err = s.secret(ctx, tx, c.ID)
		return err
	})
	if err != nil {
		return false, err
	}
	if e := q.Get("error"); e != "" || q.Get("code") == "" {
		if e == "access_denied" {
			return false, invalid("Signing in with %s was cancelled.", c.Name)
		}
		return false, s.trouble(ctx, t, c, "authorization", errors.New(clip(e+" "+q.Get("error_description"))))
	}
	m, err := s.endpoints(ctx, c)
	if err != nil {
		return false, s.trouble(ctx, t, c, "discovery", err)
	}
	if iss := q.Get("iss"); iss != "" && c.Kind == "oidc" && iss != c.Settings.Issuer {
		return false, s.trouble(ctx, t, c, "authorization", errors.New("the answer names another issuer"))
	}
	id, err := s.exchange(ctx, c, m, u, password, q.Get("code"), CallbackURL(site, c.Slug))
	if err != nil {
		return false, s.trouble(ctx, t, c, "token", err)
	}
	var since *time.Time // a provider that says nothing is believed to have asked; its clock may be a little behind
	if at := time.Unix(id.AuthTime, 0); id.AuthTime > 0 && at.Before(u.Asked.Add(-time.Minute)) {
		since = &at
	}
	if since != nil && again {
		return false, s.trouble(ctx, t, c, "token", errors.New("the person was to sign in again, and the provider did not ask them to (max_age)"))
	}
	return linked, s.Authn.With(ctx, t, flow, func(tx *db.Tx, f *authn.Flow) error {
		linkTo := uuid.Nil
		if linked = f.Kind == "link"; linked {
			linkTo = f.User
		}
		id.confirm = func(tx *db.Tx, u directory.User) error {
			return s.Authn.ChangeEmail(ctx, tx, site, u, f.Client, id.Email)
		}
		user, err := s.resolve(ctx, tx, c, id, linkTo)
		if err != nil {
			return err
		}
		if linked {
			if err := session.Hold(ctx, tx, f.Session); !errors.Is(err, db.ErrNotFound) {
				return err
			}
			return authn.ErrFlow // the person has ended it meanwhile
		}
		f.UpstreamSession = id.Session
		return s.Authn.Federated(ctx, tx, f, user, c.ID, level(c, id), since)
	})
}

func level(c Connection, id Identity) int {
	if c.Settings.MFA == "always" || c.Settings.MFA == "claim" && id.MFA {
		return 2
	}
	return 1
}

func clip(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.ToValidUTF8(s, "?")
}

func (s *Service) exchange(ctx context.Context, c Connection, m metadata, u upstream, password, code, callback string) (Identity, error) {
	v := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {u.Verifier}, "client_id": {c.Settings.ClientID}}
	status, _, body, err := s.ask(ctx, c, m, password, v)
	if err != nil {
		return Identity{}, err
	}
	var tok struct {
		Access string `json:"access_token"`
		ID     string `json:"id_token"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || status != http.StatusOK || tok.Error != "" || tok.Access == "" {
		return Identity{}, fmt.Errorf("the token endpoint answered with status %d %s", status, clip(tok.Error))
	}
	if c.Kind == "github" {
		return s.github(ctx, c, m, tok.Access)
	}
	claims, err := s.verify(ctx, c, m, tok.ID, u.Nonce)
	if err != nil {
		return Identity{}, err
	}
	if claims["email"] == nil && m.UserInfo != "" {
		var more map[string]any
		if err := s.get(ctx, m.UserInfo, tok.Access, &more); err != nil {
			return Identity{}, err
		}
		if more["sub"] != claims["sub"] { // OpenID Connect Core §5.3.2
			return Identity{}, errors.New("the user information is about someone else")
		}
		for k, v := range more {
			if claims[k] == nil {
				claims[k] = v
			}
		}
	}
	return fromClaims(c, claims), nil
}

func (s *Service) get(ctx context.Context, address, token string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	status, _, body, err := s.Net.Do(req)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("%s answered with status %d", address, status)
	}
	return json.Unmarshal(body, v)
}

var algs = []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA}

// verify checks an ID token (OpenID Connect Core §3.1.3.7).
func (s *Service) verify(ctx context.Context, c Connection, m metadata, token, nonce string) (map[string]any, error) {
	claims, _, err := s.signed(ctx, c, m, token)
	if err == nil && claims["nonce"] != nonce {
		err = errors.New("the token belongs to another sign-in")
	}
	return claims, err
}

// signed checks what every token of a provider needs: who signed it, for whom, and that it is still good. It returns
// the claims and the type that the token gives itself.
func (s *Service) signed(ctx context.Context, c Connection, m metadata, token string) (map[string]any, string, error) {
	jws, err := jose.ParseSignedCompact(token, algs)
	if err != nil {
		return nil, "", errors.New("the token is missing, malformed or not signed with a public key algorithm")
	}
	kid := jws.Signatures[0].Header.KeyID
	set, err := s.Net.Keys(ctx, m.JWKS, kid)
	if err != nil {
		return nil, "", err
	}
	var raw []byte
	for _, k := range set.Keys {
		if kid != "" && k.KeyID != kid || k.Use == "enc" || !k.IsPublic() {
			continue
		}
		if raw, err = jws.Verify(k); err == nil {
			break
		}
	}
	if raw == nil {
		return nil, "", errors.New("the signature of the token does not verify")
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, "", err
	}
	aud := texts(claims["aud"])
	azp, _ := claims["azp"].(string)
	exp, _ := claims["exp"].(float64)
	iat, _ := claims["iat"].(float64)
	now := float64(time.Now().Unix())
	switch {
	case claims["iss"] != c.Settings.Issuer:
		return nil, "", errors.New("the token has another issuer")
	case !slices.Contains(aud, c.Settings.ClientID) || azp != "" && azp != c.Settings.ClientID || len(aud) > 1 && azp == "":
		return nil, "", errors.New("the token is for another client")
	case exp < now-60:
		return nil, "", errors.New("the token has expired")
	case iat > now+300:
		return nil, "", errors.New("the token is from the future")
	}
	typ, _ := jws.Signatures[0].Protected.ExtraHeaders["typ"].(string)
	return claims, typ, nil
}

// texts reads a claim that is a string or a list of strings.
func texts(v any) (out []string) {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func fromClaims(c Connection, m map[string]any) Identity {
	str := func(k string) string { s, _ := m[k].(string); return s }
	id := Identity{Subject: str("sub"), Session: str("sid"), Username: str("preferred_username"), Email: str("email"), Name: str("name"), Language: i18n.Match(str("locale"), nil), Attributes: map[string]any{}}
	switch v := m["email_verified"].(type) {
	case bool:
		id.EmailVerified = v
	case string: // some providers send text
		id.EmailVerified, _ = strconv.ParseBool(v)
	}
	if at, ok := m["auth_time"].(float64); ok {
		id.AuthTime = int64(at)
	}
	claim := c.Settings.GroupClaim
	if claim == "" {
		claim = "groups"
	}
	id.Groups = texts(m[claim])
	id.MFA = slices.Contains(texts(m["amr"]), "mfa")
	for name, from := range c.Settings.Attributes {
		if v, ok := m[from]; ok && v != nil {
			id.Attributes[name] = v
		}
	}
	return id
}

func (s *Service) github(ctx context.Context, c Connection, m metadata, token string) (Identity, error) {
	var u struct {
		ID          int64
		Login, Name string
	}
	if err := s.get(ctx, m.UserInfo, token, &u); err != nil {
		return Identity{}, err
	}
	if u.ID == 0 {
		return Identity{}, errors.New("no account ID")
	}
	var mails []struct {
		Email             string
		Primary, Verified bool
	}
	if err := s.get(ctx, m.UserInfo+"/emails", token, &mails); err != nil {
		return Identity{}, err
	}
	id := Identity{Subject: strconv.FormatInt(u.ID, 10), Username: u.Login, Name: u.Name, Attributes: map[string]any{}}
	for _, e := range mails {
		if e.Primary {
			id.Email, id.EmailVerified = e.Email, e.Verified
		}
	}
	return id, nil
}

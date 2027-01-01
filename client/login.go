package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// LoginOptions say how a person signs in to a web application. Only Redirect is needed.
type LoginOptions struct {
	Redirect string        // the application's address for the answer, as registered
	Scope    string        // default "openid profile email"
	Strong   bool          // with two factors
	Fresh    bool          // sign in again even if there is a session
	MaxAge   time.Duration // sign in again if the last time is longer ago
	Silent   bool          // fail with login_required instead of showing a page
	Hint     string        // a username or email address to fill in
	Create   bool          // show the registration first, if the tenant allows it
	Language string        // of the pages, such as "fr". What the person chose themselves comes first
}

// Login is a sign-in on its way. Keep it for this one browser, for example as an encrypted cookie,
// and give it to Finish. Whoever can change it can sign a person in to someone else's account.
type Login struct {
	State    string    `json:"state"`
	Nonce    string    `json:"nonce"`
	Verifier string    `json:"verifier"`
	Redirect string    `json:"redirect"`
	Strong   bool      `json:"strong,omitempty"`
	After    time.Time `json:"after,omitzero"` // the sign-in must be newer
}

// String leaves out the secrets, which do not belong in a log.
func (Login) String() string { return "Login[]" }

// Identity is the person who signed in.
type Identity struct {
	Issuer        string   `json:"iss"`
	Subject       string   `json:"sub"` // the user's ID; the only stable name
	Session       string   `json:"sid"`
	AuthTime      int64    `json:"auth_time"`
	ACR           string   `json:"acr"` // aal1 or aal2
	AMR           []string `json:"amr"`
	Username      string   `json:"preferred_username"`
	Name          string   `json:"name"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	Phone         string   `json:"phone_number"`
	Groups        []string `json:"groups"`
	Roles         []string `json:"roles"`
}

func random() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func challenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// Begin returns the address to send the browser to, and what to keep until it comes back.
func (c *Client) Begin(o LoginOptions) (string, Login) {
	l := Login{State: random(), Nonce: random(), Verifier: random(), Redirect: o.Redirect, Strong: o.Strong}
	if o.Scope == "" {
		o.Scope = "openid profile email"
	}
	q := url.Values{"response_type": {"code"}, "client_id": {c.o.ClientID}, "redirect_uri": {o.Redirect}, "scope": {o.Scope}, "state": {l.State}, "nonce": {l.Nonce},
		"code_challenge": {challenge(l.Verifier)}, "code_challenge_method": {"S256"}}
	if o.Strong {
		q.Set("acr_values", "aal2")
	}
	if o.Fresh {
		q.Set("prompt", "login")
		l.After = time.Now()
	} else if o.MaxAge > 0 {
		q.Set("max_age", strconv.Itoa(int(o.MaxAge.Seconds())))
		l.After = time.Now().Add(-o.MaxAge)
	}
	switch {
	case o.Silent:
		q.Set("prompt", "none")
	case o.Create:
		q.Set("prompt", "create")
	}
	if o.Hint != "" {
		q.Set("login_hint", o.Hint)
	}
	if o.Language != "" {
		q.Set("ui_locales", o.Language)
	}
	return c.issuer + "/oauth/authorize?" + q.Encode(), l
}

// Finish takes the query that the browser brought back and returns the person. Every error means
// that nobody is signed in; an *OAuthError has the reason that the server gave.
func (c *Client) Finish(ctx context.Context, l Login, q url.Values) (id Identity, t Tokens, err error) {
	if l.State == "" || l.Nonce == "" || subtle.ConstantTimeCompare([]byte(l.State), []byte(q.Get("state"))) != 1 {
		return id, t, errors.New("wardreeve: the answer does not belong to this sign-in")
	}
	if iss := q.Get("iss"); iss != c.issuer {
		return id, t, errors.New("wardreeve: the answer comes from another server")
	}
	if e := q.Get("error"); e != "" {
		return id, t, &OAuthError{Status: http.StatusBadRequest, Code: e, Detail: q.Get("error_description")}
	}
	if t, err = c.Grant(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {l.Redirect}, "code_verifier": {l.Verifier}}); err != nil {
		return id, Tokens{}, err
	}
	if id, err = c.person(ctx, t, l.Nonce, l.Strong, l.After); err != nil {
		return id, Tokens{}, err
	}
	return id, t, nil
}

// person checks the ID token of a sign-in and reads who it is.
func (c *Client) person(ctx context.Context, t Tokens, nonce string, strong bool, after time.Time) (Identity, error) {
	var cl struct {
		Identity
		Nonce string `json:"nonce"`
	}
	if err := c.signed(ctx, t.IDToken, "jwt", &cl); err != nil {
		return Identity{}, err
	}
	switch {
	case cl.Nonce != nonce:
		return Identity{}, errors.New("wardreeve: the ID token belongs to another sign-in")
	case strong && cl.ACR != "aal2":
		return Identity{}, errors.New("wardreeve: the person did not use two factors")
	case time.Unix(cl.AuthTime, 0).Before(after.Add(-30 * time.Second)):
		return Identity{}, errors.New("wardreeve: the person did not sign in again")
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, c.issuer+"/oauth/userinfo", nil)
	if err != nil {
		return Identity{}, err
	}
	r.Header.Set("Authorization", "Bearer "+t.AccessToken)
	status, _, raw, err := c.roundTrip(r)
	id := cl.Identity
	if err != nil {
		return Identity{}, err
	}
	if status != http.StatusOK || json.Unmarshal(raw, &id) != nil || id.Subject != cl.Subject { // OpenID Connect Core §5.3.2
		return Identity{}, errors.New("wardreeve: the user information cannot be had")
	}
	return id, nil
}

// SignOutURL returns the address that ends the person's session and then leads back. With the ID token
// of the sign-in, Wardreeve does not ask again whether they want that.
func (c *Client) SignOutURL(back string, idToken ...string) string {
	q := url.Values{"client_id": {c.o.ClientID}, "post_logout_redirect_uri": {back}}
	if len(idToken) > 0 && idToken[0] != "" {
		q.Set("id_token_hint", idToken[0])
	}
	return c.issuer + "/oauth/logout?" + q.Encode()
}

// AccountURL returns Wardreeve's own page where people manage passkeys, password, second factors and
// sessions, for applications without one; see Account. It leads back to the home page that is registered for the client (client_uri).
func (c *Client) AccountURL() string {
	return c.issuer + "/account/?" + url.Values{"from": {c.o.ClientID}}.Encode()
}

// SignedOut reads the message of a back-channel logout (the form field logout_token). End the
// session with this ID, or every session of the subject if it is empty.
func (c *Client) SignedOut(ctx context.Context, token string) (session, subject string, err error) {
	var cl struct {
		Subject string                     `json:"sub"`
		Session string                     `json:"sid"`
		Nonce   any                        `json:"nonce"`
		Events  map[string]json.RawMessage `json:"events"`
	}
	if err := c.signed(ctx, token, "logout+jwt", &cl); err != nil {
		return "", "", err
	}
	if _, ok := cl.Events["http://schemas.openid.net/event/backchannel-logout"]; !ok || cl.Nonce != nil || cl.Subject == "" && cl.Session == "" {
		return "", "", errMessage
	}
	return cl.Session, cl.Subject, nil
}

var errMessage = errors.New("wardreeve: the ID or logout token is not valid")

// Signed checks a message that the server signed for this client, not for an API, and reads its
// claims. It is for messages that have no method of their own here.
func (c *Client) Signed(ctx context.Context, token, typ string, claims any) error {
	return c.signed(ctx, token, typ, claims)
}

func (c *Client) signed(ctx context.Context, token, typ string, out any) error {
	raw, err := c.open(ctx, token, typ)
	if errors.Is(err, ErrToken) {
		err = errMessage
	}
	if err != nil {
		return err
	}
	var cl struct {
		Issuer   string   `json:"iss"`
		Audience audience `json:"aud"`
		Expires  int64    `json:"exp"`
		Issued   int64    `json:"iat"`
	}
	now := time.Now().Unix()
	if json.Unmarshal(raw, &cl) != nil || cl.Issuer != c.issuer || !slices.Equal(cl.Audience, audience{c.o.ClientID}) || now > cl.Expires+skew || cl.Issued > now+skew || json.Unmarshal(raw, out) != nil {
		return errMessage
	}
	return nil
}

// audience is one string or a list of them.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*a = audience{s}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(a))
}

const skew = 30 // seconds that clocks may differ

// open checks type and signature and returns the claims.
func (c *Client) open(ctx context.Context, token, want string) ([]byte, error) {
	j, err := jose.ParseSignedCompact(token, algorithms)
	if err != nil || len(token) > 16<<10 {
		return nil, ErrToken
	}
	h := j.Signatures[0].Protected
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); strings.TrimPrefix(strings.ToLower(typ), "application/") != want {
		return nil, ErrToken
	}
	key, err := c.keys.find(ctx, h.KeyID)
	if err != nil {
		return nil, err
	}
	if key == nil || key.Algorithm != h.Algorithm {
		return nil, ErrToken
	}
	raw, err := j.Verify(key)
	if err != nil {
		return nil, ErrToken
	}
	return raw, nil
}

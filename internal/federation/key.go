package federation

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

// byKey: Wardreeve proves itself to the provider with a signature (private_key_jwt, OpenID Connect Core §9) instead of
// a secret. The key is made here, one for each connection, and never leaves: what one provider gets is worth nothing
// at another, and nothing that is signed with it can be taken for a token of the tenant.
const byKey = "key"

// KeysURL is where the provider reads the public key.
func KeysURL(site authn.Site, slug string) string { return CallbackURL(site, slug) + "/keys" }

// newKey is RSA, because RS256 is what every provider with this method takes.
func newKey() (string, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	j := jose.JSONWebKey{Key: k, Algorithm: string(jose.RS256), Use: "sig"}
	print, err := j.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	j.KeyID = base64.RawURLEncoding.EncodeToString(print)
	b, err := json.Marshal(j)
	return string(b), err
}

// PublicKeys is what the address of KeysURL answers, also while the connection is disabled, so that it can be tried.
func (s *Service) PublicKeys(ctx context.Context, tx *db.Tx, slug string) (set jose.JSONWebKeySet, err error) {
	c, err := db.One[Connection](ctx, tx, `SELECT `+columns+` FROM connections WHERE tenant_id = $1 AND slug = $2`, tx.Tenant, slug)
	if err != nil {
		return set, err
	}
	if c.Settings.Auth != byKey {
		return set, db.ErrNotFound
	}
	k, err := s.secret(ctx, tx, c.ID)
	if err != nil {
		return set, err
	}
	var j jose.JSONWebKey
	if err := json.Unmarshal([]byte(k), &j); err != nil {
		return set, err
	}
	set.Keys = []jose.JSONWebKey{j.Public()}
	return set, nil
}

func assertion(key, client, audience, typ string) (string, error) {
	var j jose.JSONWebKey
	if err := json.Unmarshal([]byte(key), &j); err != nil {
		return "", err
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: j}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	b, _ := json.Marshal(map[string]any{"iss": client, "sub": client, "aud": audience, "jti": uuid.NewString(), "iat": now, "nbf": now, "exp": now + 60})
	o, err := s.Sign(b)
	if err != nil {
		return "", err
	}
	return o.CompactSerialize()
}

// ask sends something to the token endpoint. The audience of an assertion is the issuer (RFC 10070). Providers from
// before that may insist on the address of the token endpoint: whoever refuses the first is asked with the second. That
// gives away nothing, since the key is for this provider alone, and a client that is refused has used up no code.
func (s *Service) ask(ctx context.Context, c Connection, m metadata, password string, v url.Values) (status int, code string, body []byte, err error) {
	for _, audience := range []string{m.Issuer, m.Token} {
		if c.Settings.Auth == byKey {
			typ := "client-authentication+jwt"
			if audience != m.Issuer {
				typ = "JWT"
			}
			a, err := assertion(password, c.Settings.ClientID, audience, typ)
			if err != nil {
				return 0, "", nil, err
			}
			v.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
			v.Set("client_assertion", a)
		}
		var req *http.Request
		if req, err = tokenRequest(ctx, c, m, password, v); err != nil {
			return 0, "", nil, err
		}
		if status, _, body, err = s.Net.Do(req); err != nil {
			return 0, "", nil, err
		}
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(body, &e) // whatever else it says is for the caller
		if code = e.Error; c.Settings.Auth != byKey || code != "invalid_client" {
			break
		}
	}
	return status, code, body, nil
}

// credential decides what is stored: nil keeps what there is.
func credential(old, c Connection, plain *string) (*string, error) {
	switch {
	case c.Settings.Auth == byKey && plain != nil && *plain != "":
		return nil, invalid("A connection with a key has no secret. An empty one makes a new key.")
	case c.Settings.Auth == byKey && (plain != nil || old.Settings.Auth != byKey || !old.HasSecret):
		k, err := newKey()
		return &k, err
	case c.Settings.Auth == "" && old.Settings.Auth == byKey && plain == nil:
		return nil, invalid("Enter the secret: until now this connection used a key.")
	case plain == nil && old.HasSecret && c.Settings.Auth == "" && c.secretGoes() != old.secretGoes():
		return nil, errOtherPlace
	}
	return plain, nil
}

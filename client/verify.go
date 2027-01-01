package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Claims are what an access token says about the person and the application that brought it.
type Claims struct {
	Issuer   string   `json:"iss"`
	Subject  string   `json:"sub"` // the user's or service's ID; the only stable name
	Audience string   `json:"aud"`
	Client   string   `json:"client_id"`
	Scope    string   `json:"scope"`
	Expires  int64    `json:"exp"`
	Issued   int64    `json:"iat"`
	Session  string   `json:"sid,omitempty"`
	AuthTime int64    `json:"auth_time,omitempty"`
	ACR      string   `json:"acr,omitempty"`
	AMR      []string `json:"amr,omitempty"`
	Roles    []string `json:"roles,omitempty"` // if the client is set up so; may be some minutes old
	Confirm  *struct {
		JKT  string `json:"jkt,omitempty"`
		Cert string `json:"x5t#S256,omitempty"`
	} `json:"cnf,omitempty"`
}

// Has reports whether the token carries a scope.
func (c Claims) Has(scope string) bool { return slices.Contains(strings.Fields(c.Scope), scope) }

// ErrToken means that a token is not good, for whatever reason.
var ErrToken = errors.New("wardreeve: the access token is not valid")

var algorithms = []jose.SignatureAlgorithm{jose.ES256, jose.RS256, jose.EdDSA}

// Verify checks an access token (RFC 9068) without asking the server: signature, issuer, audience
// and expiry. A token stays good until it expires, five minutes by default, even if the session has
// ended since; Check knows at once. Tokens bound to a key or certificate are refused here, because
// this method cannot see the proof.
func (c *Client) Verify(ctx context.Context, token string) (Claims, error) {
	var cl Claims
	if c.o.Audience == "" {
		return cl, errors.New("wardreeve: Options.Audience is needed to verify tokens")
	}
	raw, err := c.open(ctx, token, "at+jwt") // an ID token is not an access token
	if err != nil {
		return cl, err
	}
	now := time.Now().Unix()
	if json.Unmarshal(raw, &cl) != nil || cl.Issuer != c.issuer || cl.Audience != c.o.Audience || cl.Subject == "" || now > cl.Expires+skew || cl.Issued > now+skew || cl.Confirm != nil {
		return Claims{}, ErrToken
	}
	return cl, nil
}

// keySet remembers the server's keys. An unknown key ID fetches them again, at most every 30
// seconds, so that invented IDs cannot be used to keep the application busy.
type keySet struct {
	fetch func(context.Context) (*jose.JSONWebKeySet, error)

	asking shared[struct{}]

	mu   sync.Mutex
	set  *jose.JSONWebKeySet
	at   time.Time // last success
	last time.Time // last attempt
}

func (k *keySet) find(ctx context.Context, id string) (*jose.JSONWebKey, error) {
	// known also says whether it has to do, because the keys are fresh or were asked for just now.
	known := func() (key *jose.JSONWebKey, age time.Duration, enough bool) {
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.set != nil {
			if ks := k.set.Key(id); len(ks) > 0 {
				key = &ks[0]
			}
		}
		age = time.Since(k.at)
		return key, age, key != nil && age <= 10*time.Minute || k.set != nil && time.Since(k.last) < 30*time.Second // a withdrawn key stops working
	}
	key, age, enough := known()
	var failure error
	if !enough {
		_, failure = k.asking.do(ctx, func(ctx context.Context) (struct{}, error) {
			if _, _, enough := known(); enough { // somebody asked just before
				return struct{}{}, nil
			}
			began := time.Now()
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			set, err := k.fetch(ctx)
			k.mu.Lock()
			defer k.mu.Unlock()
			k.last = began // only now: until then, who does not find a key waits for this answer
			if err == nil {
				k.set, k.at = set, began
			}
			return struct{}{}, err
		})
		key, age, _ = known()
	}
	switch { // while the server is away, the known keys do for an hour
	case failure != nil && (key == nil || age > time.Hour):
		return nil, fmt.Errorf("wardreeve: the signing keys cannot be fetched: %w", failure)
	case key != nil && age > time.Hour:
		return nil, errors.New("wardreeve: the signing keys could not be fetched for an hour")
	}
	return key, nil
}

func (c *Client) fetchKeys(ctx context.Context) (*jose.JSONWebKeySet, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, c.issuer+"/oauth/jwks", nil)
	if err != nil {
		return nil, err
	}
	status, _, raw, err := c.roundTrip(r)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("status %d", status)
	}
	set := new(jose.JSONWebKeySet)
	return set, json.Unmarshal(raw, set)
}

// ---------------------------------------------------------------- net/http

type caller struct {
	token  string
	claims Claims
}

type callerKey struct{}

// Token returns the access token of the request that Authenticate let through.
func Token(ctx context.Context) string {
	c, _ := ctx.Value(callerKey{}).(caller)
	return c.token
}

// From returns the claims of the request that Authenticate let through.
func From(ctx context.Context) (Claims, bool) {
	c, ok := ctx.Value(callerKey{}).(caller)
	return c.claims, ok
}

// Describe returns what an API says about itself, so that programs which know only its address, such as
// assistants that use an MCP server, find the way to sign in (RFC 9728). Serve the description as JSON, to
// everybody, at the address, whose path is all that matters behind a proxy. The audience must be the https
// address of the API, exactly as its users write it. scopes are what they may ask for.
func (c *Client) Describe(scopes ...string) (address string, description map[string]any, err error) {
	u, err := url.Parse(c.o.Audience)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" || u.Fragment != "" {
		return "", nil, fmt.Errorf("wardreeve: the audience %q is not the address of an API", c.o.Audience)
	}
	description = map[string]any{"resource": c.o.Audience, "authorization_servers": []string{c.issuer}, "bearer_methods_supported": []string{"header"}}
	if len(scopes) > 0 {
		description["scopes_supported"] = scopes
	}
	address = u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource" + strings.TrimSuffix(u.EscapedPath(), "/")
	if u.RawQuery != "" {
		address += "?" + u.RawQuery
	}
	return address, description, nil
}

func (c *Client) described() string {
	if address, _, err := c.Describe(); c.o.Described && err == nil {
		return `resource_metadata="` + address + `"`
	}
	return ""
}

// Authenticate lets requests through that bring a good access token, and answers others with 401.
func (c *Client) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || token == "" {
			w.Header().Set("WWW-Authenticate", strings.TrimSuffix("Bearer "+c.described(), " "))
			http.Error(w, "An access token is needed.", http.StatusUnauthorized)
			return
		}
		cl, err := c.Verify(r.Context(), token)
		if errors.Is(err, ErrToken) {
			w.Header().Set("WWW-Authenticate", strings.TrimSuffix(`Bearer error="invalid_token", `+c.described(), ", "))
			http.Error(w, "The access token is not valid.", http.StatusUnauthorized)
			return
		} else if err != nil {
			http.Error(w, "Access tokens cannot be checked right now.", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, caller{token, cl})))
	})
}

// Authorize lets a request through if the person may do action on the resource that of finds in it.
// It belongs inside Authenticate. supports names the obligations that next carries out; it finds
// them with DecisionFrom.
func (c *Client) Authorize(action string, of func(*http.Request) (Resource, error), next http.Handler, supports ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, err := of(r)
		if err != nil {
			http.Error(w, "There is no such object.", http.StatusNotFound)
			return
		}
		d, err := c.Check(r.Context(), Question{Token: Token(r.Context()), Action: action, Resource: res, Supports: supports})
		if err != nil {
			http.Error(w, "Access cannot be decided right now.", http.StatusServiceUnavailable)
			return
		}
		if !d.Allowed {
			for _, o := range d.Required { // RFC 9470: the application can ask the person to sign in again
				if o.Kind == "require_aal" {
					w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication", acr_values="aal2"`)
				} else if o.Kind == "reauthenticate" && len(o.Args) == 1 {
					w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication", max_age="`+o.Args[0]+`"`)
				}
			}
			status := http.StatusForbidden
			if w.Header().Get("WWW-Authenticate") != "" {
				status = http.StatusUnauthorized
			}
			msg := d.Message
			if msg == "" {
				msg = "You may not do this."
			}
			http.Error(w, msg, status)
			return
		}
		d.Obligations = slices.Concat(DecisionFrom(r.Context()).Obligations, d.Obligations)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), decisionKey{}, d)))
	})
}

type decisionKey struct{}

// DecisionFrom returns the permit under which Authorize let a request through. If one Authorize lies inside another, it
// is the inner one's, with the obligations of both.
func DecisionFrom(ctx context.Context) Decision {
	d, _ := ctx.Value(decisionKey{}).(Decision)
	return d
}

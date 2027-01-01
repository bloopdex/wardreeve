package oauth

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/go-jose/go-jose/v4"
)

// Error is an OAuth error response.
type Error struct {
	Code   string
	Desc   string
	Status int
}

func (e *Error) Error() string { return e.Code + ": " + e.Desc }

func fail(code, desc string) *Error {
	status := http.StatusBadRequest
	if code == "invalid_client" {
		status = http.StatusUnauthorized
	}
	return &Error{Code: code, Desc: desc, Status: status}
}

const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

var asymmetric = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.EdDSA, jose.RS256, jose.PS256}

type certKey struct{}

// WithClientCert attaches the certificate that the TLS layer, or a trusted proxy, has received.
func WithClientCert(ctx context.Context, c *x509.Certificate) context.Context {
	return context.WithValue(ctx, certKey{}, c)
}

func clientCert(ctx context.Context) *x509.Certificate {
	c, _ := ctx.Value(certKey{}).(*x509.Certificate)
	return c
}

// authenticate finds out which client sent the form. The method must be the registered one, and
// only one may be used.
func (s *Server) authenticate(ctx context.Context, tx *db.Tx, r *http.Request, site Site, fetched map[string]jose.JSONWebKeySet) (Client, error) {
	id, method, cred := r.PostForm.Get("client_id"), "none", ""
	methods := 0
	if user, pw, ok := r.BasicAuth(); ok {
		u, err1 := url.QueryUnescape(user) // RFC 6749 §2.3.1
		p, err2 := url.QueryUnescape(pw)
		if err1 != nil || err2 != nil || id != "" && id != u {
			return Client{}, fail("invalid_client", "The client credentials are malformed.")
		}
		id, cred, method = u, p, "client_secret_basic"
		methods++
	} else if r.Header.Get("Authorization") != "" {
		return Client{}, fail("invalid_client", "Only Basic authentication is supported here.")
	}
	if v := r.PostForm.Get("client_secret"); v != "" {
		cred, method = v, "client_secret_post"
		methods++
	}
	assertion := r.PostForm.Get("client_assertion")
	if assertion != "" {
		if r.PostForm.Get("client_assertion_type") != assertionType {
			return Client{}, fail("invalid_client", "The client_assertion_type is not supported.")
		}
		method = "private_key_jwt"
		methods++
		if id == "" {
			id = unverifiedSubject(assertion)
		}
	}
	if methods > 1 {
		return Client{}, fail("invalid_request", "Use one method of client authentication.")
	}
	refused := func(why string) (Client, error) {
		if s.Record != nil && !s.Record(audit.IP(ctx)) { // nobody fills the log, which cannot be emptied
			slog.WarnContext(ctx, "client refused, and not recorded because there were many", "tenant", tx.Tenant, "client", printable(id), "ip", audit.IP(ctx), "why", why)
			return Client{}, fail("invalid_client", "Client authentication failed.")
		}
		if err := audit.Record(ctx, tx, audit.Event{Type: "client.authentication_failed", Actor: "client:unproven", Target: "client:" + printable(id), Outcome: "refused", Data: map[string]any{"why": why}}); err != nil {
			return Client{}, err
		}
		return Client{}, fail("invalid_client", "Client authentication failed.")
	}
	if id == "" {
		return Client{}, fail("invalid_client", "No client was named.")
	}
	c, err := GetClient(ctx, tx, id)
	if errors.Is(err, db.ErrNotFound) {
		return refused("unknown")
	} else if err != nil {
		return c, err
	}
	if !c.Enabled {
		return refused("disabled")
	}
	if method == "none" && strings.HasSuffix(c.Settings.Auth, "tls_client_auth") && clientCert(ctx) != nil {
		method = c.Settings.Auth
	}
	if method != c.Settings.Auth {
		return refused("method")
	}
	ok := false
	switch method {
	case "none":
		ok = true
	case "client_secret_basic", "client_secret_post":
		ok = c.secretMatches(cred)
	case "private_key_jwt":
		if why, err := s.checkAssertion(ctx, tx, c, site, assertion, fetched); err != nil {
			return Client{}, err
		} else if why != "" {
			return refused("assertion: " + why)
		}
		ok = true
	case "tls_client_auth":
		ok = s.certMatches(c, clientCert(ctx))
	case "self_signed_tls_client_auth":
		for _, k := range c.Settings.JWKS.Keys {
			ok = ok || len(k.Certificates) > 0 && k.Certificates[0].Equal(clientCert(ctx))
		}
	}
	if !ok {
		return refused("credentials")
	}
	if c.LastUsedAt == nil || time.Since(*c.LastUsedAt) > time.Hour { // of many at once one writes it, and nobody waits
		tx.Note(ctx, `UPDATE clients SET last_used_at = now() WHERE tenant_id = $1 AND id = (SELECT id FROM clients WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE SKIP LOCKED)`, tx.Tenant, c.ID)
	}
	return c, nil
}

func printable(s string) string { return printableUpTo(100, s) }

func printableUpTo(n int, s string) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' {
			return '?'
		}
		return r
	}, s)
}

func (s *Server) certMatches(c Client, cert *x509.Certificate) bool {
	if cert == nil || s.ClientCAs == nil {
		return false
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: s.ClientCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return false
	}
	if c.Settings.TLSSubject != "" {
		return cert.Subject.String() == c.Settings.TLSSubject
	}
	if slices.Contains(cert.DNSNames, c.Settings.TLSSAN) {
		return true
	}
	return slices.ContainsFunc(cert.URIs, func(u *url.URL) bool { return u.String() == c.Settings.TLSSAN })
}

func unverifiedSubject(token string) string {
	p := strings.Split(token, ".")
	if len(p) != 3 {
		return ""
	}
	raw, _ := base64.RawURLEncoding.DecodeString(p[1])
	var c struct{ Sub string }
	json.Unmarshal(raw, &c)
	return c.Sub
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(a))
}

type assertionClaims struct {
	Iss string   `json:"iss"`
	Sub string   `json:"sub"`
	Aud audience `json:"aud"`
	Exp int64    `json:"exp"`
	Nbf int64    `json:"nbf"`
	Iat int64    `json:"iat"`
	Jti string   `json:"jti"`
}

const skew = 30 * time.Second

func (a assertionClaims) timely(longest time.Duration) error {
	now := time.Now()
	switch {
	case a.Exp == 0 || time.Unix(a.Exp, 0).Add(skew).Before(now):
		return errors.New("expired")
	case a.Nbf != 0 && time.Unix(a.Nbf, 0).After(now.Add(skew)), a.Iat != 0 && time.Unix(a.Iat, 0).After(now.Add(skew)):
		return errors.New("not valid yet")
	case time.Unix(a.Exp, 0).After(now.Add(longest + skew)):
		return errors.New("valid for too long")
	}
	return nil
}

// fetchKeys reads the keys that an assertion may need before there is a transaction: somebody else's server can take ten
// seconds, and a connection to the database would wait for it.
func (s *Server) fetchKeys(ctx context.Context, site Site, id, assertion string) (map[string]jose.JSONWebKeySet, error) {
	jws, err := jose.ParseSignedCompact(assertion, asymmetric)
	if err != nil || len(jws.Signatures) != 1 {
		return nil, nil // checkAssertion says so
	}
	var c Client
	err = s.DB.InTenant(ctx, site.Tenant.ID, func(tx *db.Tx) (err error) {
		c, err = GetClient(ctx, tx, id)
		return err
	})
	if errors.Is(err, db.ErrNotFound) || err == nil && (!c.Enabled || c.Settings.Auth != "private_key_jwt") {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	// The issuer is not proven yet. It only says whose server to ask, so that one that is down does not hold up the others.
	var claims assertionClaims
	json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &claims)
	var from, others []string
	for _, w := range append([]Workload{{Issuer: c.ID, JWKSURI: c.Settings.JWKSURI}}, c.Settings.Workloads...) {
		if w.Issuer == claims.Iss {
			from = append(from, w.JWKSURI)
		}
		others = append(others, w.JWKSURI)
	}
	if from == nil { // somebody entered the wrong issuer: the log can only say so about a token with a right signature
		from = others
	}
	got := map[string]jose.JSONWebKeySet{}
	for _, uri := range from {
		if uri == "" || ctx.Err() != nil {
			continue
		}
		if set, err := s.Net.Keys(ctx, uri, jws.Signatures[0].Header.KeyID); err == nil {
			got[uri] = set
		}
	}
	return got, nil
}

// checkAssertion accepts the client's own signed JWT, or a token of a trusted workload issuer. Of any other it says why.
func (s *Server) checkAssertion(ctx context.Context, tx *db.Tx, c Client, site Site, token string, fetched map[string]jose.JSONWebKeySet) (why string, err error) {
	jws, err := jose.ParseSignedCompact(token, asymmetric)
	if err != nil || len(jws.Signatures) != 1 {
		return "not a signed token", nil
	}
	kid := jws.Signatures[0].Header.KeyID
	verify := func(set *jose.JSONWebKeySet, uri string) ([]byte, error) {
		if uri != "" {
			got, ok := fetched[uri]
			if !ok {
				return nil, errors.New("key set not available")
			}
			set = &got
		}
		if set == nil {
			return nil, errors.New("no keys")
		}
		for _, k := range set.Keys {
			if kid != "" && k.KeyID != kid || k.Use == "enc" || !k.IsPublic() {
				continue
			}
			if p, err := jws.Verify(k); err == nil {
				return p, nil
			}
		}
		return nil, errors.New("signature")
	}
	var claims assertionClaims
	if c.Settings.JWKS != nil || c.Settings.JWKSURI != "" {
		if raw, err := verify(c.Settings.JWKS, c.Settings.JWKSURI); err == nil {
			if json.Unmarshal(raw, &claims) != nil || claims.Iss != c.ID || claims.Sub != c.ID {
				return "issuer or subject", nil
			}
			// Only the issuer as audience: any other value could come from an attacker's server (M8).
			if len(claims.Aud) != 1 || claims.Aud[0] != site.Issuer() {
				return "audience must be the issuer", nil
			}
			if err := claims.timely(10 * time.Minute); err != nil {
				return err.Error(), nil
			}
			if claims.Jti == "" {
				return "jti is missing", nil
			}
			if fresh, err := once(ctx, tx, "assertion", c.ID+" "+claims.Jti, time.Unix(claims.Exp, 0)); err != nil {
				return "", err
			} else if !fresh {
				return "used before", nil
			}
			return "", nil
		} else if len(c.Settings.Workloads) == 0 {
			return err.Error(), nil
		}
	}
	why = "no trusted workload matches"
	for _, w := range c.Settings.Workloads {
		raw, err := verify(nil, w.JWKSURI)
		if err != nil {
			continue
		}
		var all map[string]any
		if json.Unmarshal(raw, &claims) != nil || json.Unmarshal(raw, &all) != nil {
			continue
		}
		if claims.Iss != w.Issuer || claims.Sub != w.Subject || !slices.Contains(claims.Aud, w.Audience) {
			// The signature is right, so this is no invention of a stranger, and names what may have to be entered.
			why = fmt.Sprintf("a token of %q with the subject %q for %q matches no trusted workload", printableUpTo(300, claims.Iss), printableUpTo(300, claims.Sub), printableUpTo(300, strings.Join(claims.Aud, " ")))
			continue
		}
		matches := true
		for k, v := range w.Claims {
			got, _ := all[k].(string)
			if got != v {
				matches, why = false, fmt.Sprintf("the subject %q is trusted, but not with %s %q", printableUpTo(300, claims.Sub), k, printableUpTo(300, got))
			}
		}
		if !matches {
			continue
		}
		// These tokens may be presented more than once while valid; that is how platforms issue them.
		if err := claims.timely(25 * time.Hour); err != nil {
			return err.Error(), nil
		}
		return "", nil
	}
	return why, nil
}

// once remembers an identifier until it expires and reports whether it was new. Parallel uses
// meet in the primary key.
func once(ctx context.Context, tx *db.Tx, kind, id string, until time.Time) (bool, error) {
	c, err := tx.Exec(ctx, `INSERT INTO seen_ids (tenant_id, kind, hash, expires_at) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, tx.Tenant, kind, secret.Hash(id), until.Add(2*skew))
	return err == nil && c.RowsAffected() == 1, err
}

// ---------------------------------------------------------------- DPoP (RFC 9449)

type dpopClaims struct {
	Jti string `json:"jti"`
	Htm string `json:"htm"`
	Htu string `json:"htu"`
	Iat int64  `json:"iat"`
	Ath string `json:"ath"`
}

// checkDPoP verifies the proof header, if any, and returns the thumbprint of its key.
func checkDPoP(ctx context.Context, tx *db.Tx, r *http.Request, address, accessToken string) (string, error) {
	h := r.Header.Values("DPoP")
	if len(h) == 0 {
		return "", nil
	}
	bad := func(why string) (string, error) { return "", fail("invalid_dpop_proof", why) }
	if len(h) > 1 {
		return bad("More than one DPoP proof.")
	}
	jws, err := jose.ParseSignedCompact(h[0], asymmetric)
	if err != nil || len(jws.Signatures) != 1 {
		return bad("The proof is not a signed JWT.")
	}
	head := jws.Signatures[0].Protected
	if typ, _ := head.ExtraHeaders[jose.HeaderType].(string); typ != "dpop+jwt" || head.JSONWebKey == nil || !head.JSONWebKey.IsPublic() || !head.JSONWebKey.Valid() {
		return bad("The proof has the wrong type or no public key.")
	}
	raw, err := jws.Verify(head.JSONWebKey)
	var c dpopClaims
	if err != nil || json.Unmarshal(raw, &c) != nil {
		return bad("The signature is not valid.")
	}
	if c.Htm != r.Method || !sameURL(c.Htu, address) {
		return bad("The proof is for another request.")
	}
	at := time.Unix(c.Iat, 0)
	if c.Jti == "" || at.Before(time.Now().Add(-time.Minute)) || at.After(time.Now().Add(skew)) {
		return bad("The proof is too old, from the future or has no jti.")
	}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		if subtle.ConstantTimeCompare([]byte(c.Ath), []byte(base64.RawURLEncoding.EncodeToString(sum[:]))) != 1 {
			return bad("The proof is for another access token.")
		}
	}
	thumb, err := head.JSONWebKey.Thumbprint(crypto.SHA256)
	if err != nil {
		return bad("The key is not usable.")
	}
	jkt := base64.RawURLEncoding.EncodeToString(thumb)
	fresh, err := once(ctx, tx, "dpop", jkt+" "+c.Jti, at.Add(2*time.Minute))
	if err != nil {
		return "", err
	}
	if !fresh {
		return bad("The proof was used before.")
	}
	return jkt, nil
}

func sameURL(a, b string) bool {
	x, err1 := url.Parse(a)
	y, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && strings.EqualFold(x.Scheme, y.Scheme) && strings.EqualFold(x.Host, y.Host) && x.EscapedPath() == y.EscapedPath()
}

// certThumb is the x5t#S256 value of RFC 8705.
func certThumb(c *x509.Certificate) string {
	if c == nil {
		return ""
	}
	h := sha256.Sum256(c.Raw)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

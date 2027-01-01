// Package keys holds each tenant's signing keys and their lifecycle: next, active, retired, revoked.
package keys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/go-jose/go-jose/v4"
)

const (
	RotateAfter  = 90 * 24 * time.Hour
	PublishAhead = 24 * time.Hour     // a key is in the JWKS this long before it signs
	KeepRetired  = 7 * 24 * time.Hour // longer than any token's life and any JWKS cache
)

// Algorithms that Wardreeve signs with. OpenID Connect obliges providers to offer RS256.
var Algorithms = []string{"ES256", "RS256", "EdDSA"}

type Service struct {
	Box   *secret.Box
	cache sync.Map // tenant+kid -> crypto.Signer; a key ID never gets another key
}

type row struct {
	ID          string          `db:"id"`
	Alg         string          `db:"alg"`
	State       string          `db:"state"`
	Public      jose.JSONWebKey `db:"public"`
	Private     []byte          `db:"private"`
	CreatedAt   time.Time       `db:"created_at"`
	ActivatedAt *time.Time      `db:"activated_at"`
	RetiredAt   *time.Time      `db:"retired_at"`
}

// Info is the administrative view of a key.
type Info struct {
	ID          string     `json:"id" db:"id"`
	Alg         string     `json:"alg" db:"alg"`
	State       string     `json:"state" db:"state"`
	CreatedAt   time.Time  `json:"created_at" db:"created_at"`
	ActivatedAt *time.Time `json:"activated_at,omitempty" db:"activated_at"`
	RetiredAt   *time.Time `json:"retired_at,omitempty" db:"retired_at"`
}

func generate(alg string) (crypto.Signer, error) {
	switch alg {
	case "ES256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "RS256":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "EdDSA":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	}
	return nil, fmt.Errorf("unsupported signing algorithm %q", alg)
}

func (s *Service) create(ctx context.Context, tx *db.Tx, alg, state string) error {
	k, err := generate(alg)
	if err != nil {
		return err
	}
	pub := jose.JSONWebKey{Key: k.Public(), Algorithm: alg, Use: "sig"}
	tp, err := pub.Thumbprint(crypto.SHA256)
	if err != nil {
		return err
	}
	pub.KeyID = fmt.Sprintf("%x", tp[:12])
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	sealed, err := s.Box.Seal(ctx, "signing-key", tx.Tenant, pub.KeyID, der)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO signing_keys (tenant_id, id, alg, state, public, private, activated_at)
		VALUES ($1,$2,$3,$4,$5,$6, CASE WHEN $4 = 'active' THEN now() END)`, tx.Tenant, pub.KeyID, alg, state, pub, sealed)
	return err
}

// Init creates the first active and next key for every algorithm.
func (s *Service) Init(ctx context.Context, tx *db.Tx) error {
	for _, alg := range Algorithms {
		for _, state := range []string{"active", "next"} {
			if err := s.create(ctx, tx, alg, state); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) unwrap(ctx context.Context, tx *db.Tx, k row) (crypto.Signer, error) {
	id := tx.Tenant.String() + k.ID
	if c, ok := s.cache.Load(id); ok {
		return c.(crypto.Signer), nil
	}
	der, err := s.Box.Open(ctx, "signing-key", tx.Tenant, k.ID, k.Private)
	if err != nil {
		return nil, err
	}
	p, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	signer, ok := p.(crypto.Signer)
	if !ok {
		return nil, errors.New("stored key cannot sign")
	}
	s.cache.Store(id, signer)
	return signer, nil
}

// Sign returns a compact JWS over claims with the tenant's active key for alg.
func (s *Service) Sign(ctx context.Context, tx *db.Tx, alg, typ string, claims any) (string, error) {
	k, err := db.One[row](ctx, tx, `SELECT id, alg, state, public, private, created_at, activated_at, retired_at
		FROM signing_keys WHERE tenant_id = $1 AND alg = $2 AND state = 'active'`, tx.Tenant, alg)
	if err != nil {
		return "", fmt.Errorf("active %s key: %w", alg, err)
	}
	key, err := s.unwrap(ctx, tx, k)
	if err != nil {
		return "", err
	}
	opts := (&jose.SignerOptions{}).WithHeader("kid", k.ID)
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(alg), Key: key}, opts)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return jws.CompactSerialize()
}

// ErrInvalid means a token was not signed by this tenant, or not as the expected type.
var ErrInvalid = errors.New("token signature is not valid")

// Verify checks a compact JWS made by Sign. An error that is not ErrInvalid says nothing about the token. The key ID is looked up inside the tenant only.
func (s *Service) Verify(ctx context.Context, tx *db.Tx, token, typ string, claims any) error {
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256, jose.RS256, jose.EdDSA})
	if err != nil || len(jws.Signatures) != 1 {
		return ErrInvalid
	}
	h := jws.Signatures[0].Protected
	if got, _ := h.ExtraHeaders[jose.HeaderType].(string); got != typ {
		return ErrInvalid
	}
	k, err := db.One[row](ctx, tx, `SELECT id, alg, state, public, private, created_at, activated_at, retired_at
		FROM signing_keys WHERE tenant_id = $1 AND id = $2 AND state <> 'revoked'`, tx.Tenant, h.KeyID)
	if errors.Is(err, db.ErrNotFound) {
		return ErrInvalid
	} else if err != nil {
		return err
	}
	if h.Algorithm != k.Alg {
		return ErrInvalid
	}
	payload, err := jws.Verify(k.Public)
	if err != nil {
		return ErrInvalid
	}
	if json.Unmarshal(payload, claims) != nil {
		return ErrInvalid
	}
	return nil
}

// JWKS returns the public keys that verifiers need now or soon.
func (s *Service) JWKS(ctx context.Context, tx *db.Tx) (jose.JSONWebKeySet, error) {
	ks, err := db.Column[jose.JSONWebKey](ctx, tx, `SELECT public FROM signing_keys WHERE tenant_id = $1 AND state <> 'revoked' ORDER BY created_at DESC, id`, tx.Tenant)
	return jose.JSONWebKeySet{Keys: ks}, err
}

func (s *Service) List(ctx context.Context, tx *db.Tx) ([]Info, error) {
	return db.All[Info](ctx, tx, `SELECT id, alg, state, created_at, activated_at, retired_at FROM signing_keys WHERE tenant_id = $1 ORDER BY alg, created_at DESC, id`, tx.Tenant)
}

// Rotate retires the active key of alg and activates the published next one.
func (s *Service) Rotate(ctx context.Context, tx *db.Tx, alg string) error {
	if !slices.Contains(Algorithms, alg) {
		return fmt.Errorf("unsupported signing algorithm %q", alg)
	}
	return s.replaceActive(ctx, tx, alg, "retired")
}

// Revoke withdraws a key at once: tokens signed with it stop verifying. For a leaked key.
func (s *Service) Revoke(ctx context.Context, tx *db.Tx, id string) error {
	k, err := db.One[row](ctx, tx, `SELECT id, alg, state, public, private, created_at, activated_at, retired_at FROM signing_keys WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tx.Tenant, id)
	if err != nil {
		return err
	}
	s.cache.Delete(tx.Tenant.String() + id)
	if k.State == "active" {
		return s.replaceActive(ctx, tx, k.Alg, "revoked")
	}
	if _, err := tx.Exec(ctx, `UPDATE signing_keys SET state = 'revoked', private = NULL, retired_at = now() WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id); err != nil {
		return err
	}
	if k.State == "next" {
		if err := s.create(ctx, tx, k.Alg, "next"); err != nil {
			return err
		}
	}
	return audit.Record(ctx, tx, audit.Event{Type: "key.revoked", Target: "key:" + id})
}

func (s *Service) replaceActive(ctx context.Context, tx *db.Tx, alg, to string) error {
	// Lock all keys of the algorithm so that two instances cannot rotate at the same time.
	if _, err := db.Column[string](ctx, tx, `SELECT id FROM signing_keys WHERE tenant_id = $1 AND alg = $2 FOR UPDATE`, tx.Tenant, alg); err != nil {
		return err
	}
	var old string
	if err := tx.QueryRow(ctx, `UPDATE signing_keys SET state = $3, private = NULL, retired_at = now()
		WHERE tenant_id = $1 AND alg = $2 AND state = 'active' RETURNING id`, tx.Tenant, alg, to).Scan(&old); err != nil {
		return err
	}
	s.cache.Delete(tx.Tenant.String() + old)
	var now string
	if err := tx.QueryRow(ctx, `UPDATE signing_keys SET state = 'active', activated_at = now() WHERE tenant_id = $1 AND id =
		(SELECT id FROM signing_keys WHERE tenant_id = $1 AND alg = $2 AND state = 'next' ORDER BY created_at LIMIT 1) RETURNING id`, tx.Tenant, alg).Scan(&now); err != nil {
		return err
	}
	if err := s.create(ctx, tx, alg, "next"); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "key.rotated", Target: "key:" + now, Data: map[string]any{"alg": alg, "previous": old, "previous_state": to}})
}

// Maintain rotates keys that are due and deletes keys nobody needs any more.
func (s *Service) Maintain(ctx context.Context, tx *db.Tx) error {
	due, err := db.Column[string](ctx, tx, `SELECT a.alg FROM signing_keys a JOIN signing_keys n ON n.tenant_id = a.tenant_id AND n.alg = a.alg AND n.state = 'next'
		WHERE a.tenant_id = $1 AND a.state = 'active' AND a.activated_at < now() - $2::interval AND n.created_at < now() - $3::interval`, tx.Tenant, RotateAfter, PublishAhead)
	if err != nil {
		return err
	}
	for _, alg := range due {
		if err := s.Rotate(ctx, tx, alg); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `DELETE FROM signing_keys WHERE tenant_id = $1 AND state IN ('retired','revoked') AND retired_at < now() - $2::interval`, tx.Tenant, KeepRetired)
	return err
}

// Tenant-independent check that a public key's algorithm is one we accept from others.
func AcceptedAlgs() []jose.SignatureAlgorithm {
	return []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.PS256, jose.RS256, jose.EdDSA}
}

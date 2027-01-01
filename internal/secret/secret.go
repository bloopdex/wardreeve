// Package secret encrypts values at rest and makes and hashes random tokens.
package secret

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

// Box encrypts under a key that is held outside the database.
// Ciphertext format 1 (frozen by a test): 0x01, 4-byte master key ID, 12-byte nonce, AES-256-GCM.
// The data key is HKDF-SHA256(master, info = "box/1/" + purpose + "/" + tenant); the record ID is authenticated.
type Box struct{ masters []master }

type master struct {
	id  [4]byte
	key []byte
}

// NewBox takes base64 keys of 32 bytes. The first encrypts; all decrypt, so a master key can be replaced.
func NewBox(keys ...string) (*Box, error) {
	b := &Box{}
	for _, k := range keys {
		if k = strings.TrimSpace(k); k == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(raw) != 32 {
			return nil, errors.New("a master key must be 32 bytes in base64; create one with `wardreeve genkey`")
		}
		sum := sha256.Sum256(append([]byte("box/1/id/"), raw...))
		b.masters = append(b.masters, master{[4]byte(sum[:4]), raw})
	}
	if len(b.masters) == 0 {
		return nil, errors.New("no master key; create one with `wardreeve genkey`")
	}
	return b, nil
}

func (m master) aead(purpose string, tenant uuid.UUID) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, m.key, nil, "box/1/"+purpose+"/"+tenant.String(), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts plain, bound to its purpose, tenant and record ID.
func (b *Box) Seal(_ context.Context, purpose string, tenant uuid.UUID, id string, plain []byte) ([]byte, error) {
	m := b.masters[0]
	aead, err := m.aead(purpose, tenant)
	if err != nil {
		return nil, err
	}
	out := append(append([]byte{1}, m.id[:]...), random(aead.NonceSize())...)
	return aead.Seal(out, out[5:], plain, []byte(id)), nil
}

// Open reverses Seal and fails if any of the bound values differ.
func (b *Box) Open(_ context.Context, purpose string, tenant uuid.UUID, id string, sealed []byte) ([]byte, error) {
	if len(sealed) < 5+12+16 || sealed[0] != 1 {
		return nil, errors.New("encrypted value has an unknown format")
	}
	for _, m := range b.masters {
		if m.id == [4]byte(sealed[1:5]) {
			aead, err := m.aead(purpose, tenant)
			if err != nil {
				return nil, err
			}
			plain, err := aead.Open(nil, sealed[5:17], sealed[17:], []byte(id))
			if err != nil {
				return nil, fmt.Errorf("decrypt %s: value was altered or belongs elsewhere", purpose)
			}
			return plain, nil
		}
	}
	return nil, fmt.Errorf("decrypt %s: master key %x is not configured", purpose, sealed[1:5])
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b) // never fails (Go 1.24+)
	return b
}

// Token returns a new 256-bit random token.
func Token() string { return base64.RawURLEncoding.EncodeToString(random(32)) }

// Hash is how tokens with full entropy are stored. Never use it for passwords or short codes.
func Hash(token string) []byte { h := sha256.Sum256([]byte(token)); return h[:] }

// Digits returns a uniform numeric code of n digits.
func Digits(n int) string { return pick(n, "0123456789") }

// UserCode returns an RFC 8628 code: 8 letters without vowels, shown as XXXX-XXXX (about 34 bits).
func UserCode() string { return pick(8, "BCDFGHJKLMNPQRSTVWXZ") }

// RecoveryCode has about 74 bits; NIST SP 800-63B-4 asks for 64.
func RecoveryCode() string {
	s := pick(15, "abcdefghjkmnpqrstuvwxyz23456789")
	return s[:5] + "-" + s[5:10] + "-" + s[10:]
}

func pick(n int, alphabet string) string {
	out := make([]byte, 0, n)
	limit := 256 - 256%len(alphabet)
	for len(out) < n {
		for _, b := range random(n) {
			if int(b) < limit && len(out) < n {
				out = append(out, alphabet[int(b)%len(alphabet)])
			}
		}
	}
	return string(out)
}

// Reseal encrypts a sealed value under the first master key if it is under another one.
func (b *Box) Reseal(ctx context.Context, purpose string, tenant uuid.UUID, id string, sealed []byte) (out []byte, changed bool, err error) {
	plain, err := b.Open(ctx, purpose, tenant, id, sealed)
	if err != nil || [4]byte(sealed[1:5]) == b.masters[0].id {
		return sealed, false, err
	}
	out, err = b.Seal(ctx, purpose, tenant, id, plain)
	return out, true, err
}

// NewKey makes a master key.
func NewKey() string { return base64.StdEncoding.EncodeToString(random(32)) }

package testkit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"

	"github.com/fxamacker/cbor/v2"
)

// Authenticator is a passkey device in software, for tests.
type Authenticator struct {
	Origin, RPID string
	UV, Synced   bool
	Count        uint32
	id           []byte
	key          *ecdsa.PrivateKey
	user         []byte
}

var b64 = base64.RawURLEncoding

func (a *Authenticator) data(attested []byte) []byte {
	h := sha256.Sum256([]byte(a.RPID))
	flags := byte(1)
	if a.UV {
		flags |= 4
	}
	if a.Synced {
		flags |= 8 | 16
	}
	if attested != nil {
		flags |= 64
	}
	out := append(h[:], flags)
	out = binary.BigEndian.AppendUint32(out, a.Count)
	return append(out, attested...)
}

func (a *Authenticator) client(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.Origin, "crossOrigin": false})
	return b
}

func options(v any) (challenge string, user []byte) {
	raw, _ := json.Marshal(v)
	var o struct {
		PublicKey struct {
			Challenge string
			User      struct{ ID string }
		}
	}
	json.Unmarshal(raw, &o)
	user, _ = b64.DecodeString(o.PublicKey.User.ID)
	return o.PublicKey.Challenge, user
}

// Register answers creation options.
func (a *Authenticator) Register(opts any) []byte {
	challenge, user := options(opts)
	a.user = user
	a.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a.id = make([]byte, 32)
	rand.Read(a.id)
	point, _ := a.key.PublicKey.Bytes()
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:]})
	att := append(make([]byte, 16), 0, byte(len(a.id)))
	att = append(append(att, a.id...), cose...)
	obj, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.data(att)})
	out, _ := json.Marshal(map[string]any{"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(a.client("webauthn.create", challenge)), "attestationObject": b64.EncodeToString(obj)}})
	return out
}

// Of makes the passkey say that it belongs to another account.
func (a *Authenticator) Of(user []byte) { a.user = user }

// Sign answers request options.
func (a *Authenticator) Sign(opts any) []byte {
	challenge, _ := options(opts)
	data, client := a.data(nil), a.client("webauthn.get", challenge)
	ch := sha256.Sum256(client)
	h := sha256.Sum256(append(append([]byte{}, data...), ch[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, a.key, h[:])
	out, _ := json.Marshal(map[string]any{"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(client), "authenticatorData": b64.EncodeToString(data), "signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(a.user)}})
	return out
}

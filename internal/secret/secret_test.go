package secret

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/google/uuid"
)

var (
	ctx  = context.Background()
	key1 = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	key2 = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	t1   = uuid.MustParse("019470a0-0000-7000-8000-000000000001")
	t2   = uuid.MustParse("019470a0-0000-7000-8000-000000000002")
)

func TestBoxBinding(t *testing.T) {
	b, _ := NewBox(key1)
	s, err := b.Seal(ctx, "totp", t1, "id", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := b.Open(ctx, "totp", t1, "id", s); err != nil || string(p) != "secret" {
		t.Fatal(string(p), err)
	}
	for name, try := range map[string]func() ([]byte, error){
		"purpose": func() ([]byte, error) { return b.Open(ctx, "key", t1, "id", s) },
		"tenant":  func() ([]byte, error) { return b.Open(ctx, "totp", t2, "id", s) },
		"record":  func() ([]byte, error) { return b.Open(ctx, "totp", t1, "other", s) },
		"altered": func() ([]byte, error) {
			x := append([]byte{}, s...)
			x[len(x)-1] ^= 1
			return b.Open(ctx, "totp", t1, "id", x)
		},
		"short":   func() ([]byte, error) { return b.Open(ctx, "totp", t1, "id", s[:20]) },
		"nothing": func() ([]byte, error) { return b.Open(ctx, "totp", t1, "id", nil) },
		"format":  func() ([]byte, error) { return b.Open(ctx, "totp", t1, "id", append([]byte{2}, s[1:]...)) },
	} {
		if _, err := try(); err == nil {
			t.Errorf("wrong %s accepted", name)
		}
	}
	for name, k := range map[string][]string{"short": {base64.StdEncoding.EncodeToString([]byte("only sixteen byt"))}, "unreadable": {"x"}, "missing": nil, "empty": {" "}} {
		if _, err := NewBox(k...); err == nil {
			t.Errorf("a master key that is %s was accepted", name)
		}
	}
	// Replacing the master key: the new one encrypts, the old one still decrypts, and must be configured.
	both, _ := NewBox(key2, key1)
	if p, err := both.Open(ctx, "totp", t1, "id", s); err != nil || string(p) != "secret" {
		t.Error("old master key no longer decrypts", err)
	}
	only, _ := NewBox(key2)
	if _, err := only.Open(ctx, "totp", t1, "id", s); err == nil {
		t.Error("decrypted without the key")
	}
}

// The stored format must never change silently: existing installations could no longer read their keys.
func TestFormatIsFrozen(t *testing.T) {
	b, _ := NewBox(key1)
	sealed, _ := hex.DecodeString(frozen)
	p, err := b.Open(ctx, "signing-key", t1, "kid", sealed)
	if err != nil || string(p) != "known answer" {
		s, _ := b.Seal(ctx, "signing-key", t1, "kid", []byte("known answer"))
		t.Fatalf("%q %v; a fresh value would be %x", p, err, s)
	}
}

const frozen = "01768578898740e4994bcadb317fad3645ddfd83bf55740b86408360149709d9229712de6a2696a0fc24d2ce52"

func TestCodes(t *testing.T) {
	if len(Digits(6)) != 6 || len(UserCode()) != 8 || len(RecoveryCode()) != 17 || len(Token()) != 43 {
		t.Fatal("wrong length")
	}
	seen := map[byte]int{}
	for _, c := range []byte(pick(100000, "0123456789")) {
		seen[c]++
	}
	for d, n := range seen {
		if n < 9500 || n > 10500 {
			t.Errorf("digit %c appears %d times in 100000", d, n)
		}
	}
}

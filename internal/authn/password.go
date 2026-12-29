// Package authn proves who someone is: passwords, passkeys, one-time codes, recovery, and the
// sign-in flow that combines them.
package authn

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/bloopdex/wardreeve/internal/authz"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/unicode/norm"
)

// Argon2id cost: above the OWASP minimum of 19 MiB and two passes (AN-01).
const (
	argonMemory = 32 << 10 // KiB
	argonPasses = 3
	argonLanes  = 1
)

// Hasher limits how many hashes run at once. Each needs 32 MiB, so an unlimited burst of sign-ins
// would exhaust memory.
type Hasher struct{ slots chan struct{} }

func NewHasher(parallel int) *Hasher { return &Hasher{make(chan struct{}, max(1, parallel))} }

// ErrBusy means that no hashing slot became free in time.
var ErrBusy = errors.New("too many sign-ins at the moment")

func (h *Hasher) run(ctx context.Context, fn func()) error {
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
		fn()
		return nil
	case <-ctx.Done():
		return ErrBusy
	}
}

func prepared(password string) []byte { return []byte(norm.NFKC.String(password)) }

// Hash makes a PHC string.
func (h *Hasher) Hash(ctx context.Context, password string) (out string, err error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	err = h.run(ctx, func() {
		key := argon2.IDKey(prepared(password), salt, argonPasses, argonMemory, argonLanes, 32)
		out = fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMemory, argonPasses, argonLanes, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
	})
	return out, err
}

// Verify compares a password with a stored hash: Argon2id, or bcrypt from an imported account.
// upgrade reports that the hash should be replaced by a current one.
func (h *Hasher) Verify(ctx context.Context, hash, password string) (ok, upgrade bool, err error) {
	if strings.HasPrefix(hash, "$2") {
		err = h.run(ctx, func() { ok = bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil })
		return ok, true, err
	}
	m, t, p, salt, key, err := parseHash(hash)
	if err != nil {
		return false, false, err
	}
	err = h.run(ctx, func() {
		got := argon2.IDKey(prepared(password), salt, t, m, p, uint32(len(key)))
		ok = subtle.ConstantTimeCompare(got, key) == 1
	})
	return ok, m < argonMemory || t < argonPasses, err
}

func parseHash(s string) (m, t uint32, p uint8, salt, key []byte, err error) {
	f := strings.Split(s, "$")
	if len(f) != 6 || f[1] != "argon2id" || f[2] != "v=19" {
		return 0, 0, 0, nil, nil, errors.New("the password hash has an unknown format")
	}
	if _, err = fmt.Sscanf(f[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return
	}
	if m < 8 || m > 1<<20 || t < 1 || t > 20 || p < 1 || p > 16 {
		return 0, 0, 0, nil, nil, errors.New("the password hash has unreasonable parameters")
	}
	if salt, err = base64.RawStdEncoding.DecodeString(f[4]); err != nil {
		return
	}
	if key, err = base64.RawStdEncoding.DecodeString(f[5]); err == nil && (len(key) < 16 || len(salt) < 8) {
		err = errors.New("the password hash is too short")
	}
	return
}

// CheckHash tells whether an imported hash can be used.
func CheckHash(hash string) error {
	if strings.HasPrefix(hash, "$2") {
		if c, err := bcrypt.Cost([]byte(hash)); err != nil || c < 10 || c > 16 {
			return authz.Invalid{Msg: "bcrypt hashes need a cost between 10 and 16"}
		}
		return nil
	}
	if _, _, _, _, _, err := parseHash(hash); err != nil {
		return authz.Invalid{Msg: err.Error()}
	}
	return nil
}

//go:embed common.txt.gz
var commonGz []byte

// common holds frequently used passwords of eight or more characters, in lower case.
var common = sync.OnceValue(func() map[string]struct{} {
	r, err := gzip.NewReader(bytes.NewReader(commonGz))
	if err != nil {
		panic(err) // the file is part of the program
	}
	m := map[string]struct{}{}
	for s := bufio.NewScanner(r); s.Scan(); {
		m[s.Text()] = struct{}{}
	}
	return m
})

const maxPassword = 1024 // bytes; more only costs time

// CheckPassword applies NIST SP 800-63B-4: length and a blocklist, no rules about character kinds
// (AN-02). words are names that must not make up the password.
func CheckPassword(password string, minimum int, words ...string) error {
	pw := norm.NFKC.String(password)
	if n := utf8.RuneCountInString(pw); n < minimum {
		return authz.Invalid{Msg: fmt.Sprintf("The password needs at least %d characters. A few random words work well.", minimum)}
	}
	if len(password) > maxPassword {
		return authz.Invalid{Msg: "The password is too long."}
	}
	low := strings.ToLower(pw)
	if _, bad := common()[low]; bad {
		return authz.Invalid{Msg: "This password is on lists that attackers try first. Choose another one."}
	}
	distinct := map[rune]bool{}
	for _, r := range low {
		distinct[r] = true
	}
	if len(distinct) < 5 {
		return authz.Invalid{Msg: "The password repeats too few characters. Choose another one."}
	}
	for _, w := range words {
		w = strings.ToLower(norm.NFKC.String(strings.TrimSpace(w)))
		if utf8.RuneCountInString(w) >= 4 && strings.Contains(low, w) && utf8.RuneCountInString(low)-utf8.RuneCountInString(w) < 8 {
			return authz.Invalid{Msg: "The password contains your name or the name of this service. Choose another one."}
		}
	}
	return nil
}

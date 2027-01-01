// Package authn proves who someone is: passwords, passkeys, one-time codes, recovery, and the
// sign-in flow that combines them.
package authn

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/sync/semaphore"
	"golang.org/x/text/unicode/norm"
)

// Argon2id cost: above the OWASP minimum of 19 MiB and two passes (AN-01).
const (
	argonMemory = 32 << 10 // KiB
	argonPasses = 3
	argonLanes  = 1
)

// Hasher limits how many hashes run at once. Each needs 32 MiB, so an unlimited burst of sign-ins
// would exhaust memory. A hash from another system that needs more takes the place of several.
// One tenant gets at most three quarters of the places, so that the others go on while somebody floods it.
type Hasher struct {
	room  *semaphore.Weighted
	share int64
	of    sync.Map // tenant -> *semaphore.Weighted
}

func NewHasher(parallel int) *Hasher {
	n := int64(max(1, parallel))
	return &Hasher{room: semaphore.NewWeighted(n), share: max(1, n-max(1, n/4))}
}

// ErrBusy means that no hashing slot became free in time.
var ErrBusy = errors.New("too many sign-ins at the moment")

// run waits for room for so many KiB.
func (h *Hasher) run(ctx context.Context, tenant uuid.UUID, memory uint32, fn func()) error {
	places := max(1, min(h.share, int64(memory+argonMemory-1)/argonMemory))
	mine, ok := h.of.Load(tenant)
	if !ok {
		mine, _ = h.of.LoadOrStore(tenant, semaphore.NewWeighted(h.share))
	}
	for _, room := range []*semaphore.Weighted{mine.(*semaphore.Weighted), h.room} {
		if room.Acquire(ctx, places) != nil {
			return ErrBusy
		}
		defer room.Release(places)
	}
	fn()
	return nil
}

func prepared(password string) []byte { return []byte(norm.NFKC.String(password)) }

// Hash makes a PHC string.
func (h *Hasher) Hash(ctx context.Context, tenant uuid.UUID, password string) (out string, err error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	err = h.run(ctx, tenant, argonMemory, func() {
		key := argon2.IDKey(prepared(password), salt, argonPasses, argonMemory, argonLanes, 32)
		out = fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMemory, argonPasses, argonLanes, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
	})
	return out, err
}

// Verify compares a password with a stored hash: Argon2id, or another kind from an imported account.
// upgrade reports that the hash should be replaced by a current one.
func (h *Hasher) Verify(ctx context.Context, tenant uuid.UUID, hash, password string) (ok, upgrade bool, err error) {
	k, err := parseHash(hash)
	if err != nil {
		return false, false, err
	}
	err = h.run(ctx, tenant, k.memory, func() { ok = k.matches(password) })
	return ok, k.weaker, err
}

// stored is a password hash that was taken apart.
type stored struct {
	memory  uint32 // KiB that comparing needs
	weaker  bool   // than what Wardreeve makes
	matches func(password string) bool
}

// The most that comparing one password may cost. Whoever moves accounts here chooses the parameters of the
// hashes, and with them the work of every sign-in to come, so there is an end: about a second.
const (
	maxHashMemory = 128 << 10 // KiB
	maxHashWork   = 1 << 20   // KiB times passes
	maxPBKDF2     = 2_000_000
)

var errHashFormat = errors.New("the password hash has an unknown format; Argon2id, bcrypt, scrypt and PBKDF2 are known")
var errHashCost = errors.New("the password hash has unreasonable parameters")

func parseHash(s string) (stored, error) {
	if len(s) > 512 {
		return stored{}, errHashFormat
	}
	if strings.HasPrefix(s, "$2") {
		if c, err := bcrypt.Cost([]byte(s)); err != nil {
			return stored{}, errHashFormat
		} else if c < 10 || c > 14 {
			return stored{}, errors.New("bcrypt hashes need a cost between 10 and 14")
		}
		// What others hashed was the password as it was typed.
		return stored{4, true, func(pw string) bool { return bcrypt.CompareHashAndPassword([]byte(s), []byte(pw)) == nil }}, nil
	}
	f := strings.Split(s, "$")
	if len(f) < 5 || f[0] != "" {
		return stored{}, errHashFormat
	}
	salt, err := unpadded(f[len(f)-2])
	key, err2 := unpadded(f[len(f)-1])
	if err != nil || err2 != nil {
		return stored{}, errHashFormat
	}
	if len(key) < 16 || len(salt) < 8 {
		return stored{}, errors.New("the password hash is too short")
	}
	same := func(derive func(password []byte) ([]byte, error), exact bool) func(string) bool {
		return func(pw string) bool {
			p := prepared(pw)
			if exact {
				p = []byte(pw)
			}
			got, err := derive(p)
			return err == nil && subtle.ConstantTimeCompare(got, key) == 1
		}
	}
	switch kind := f[1]; {
	case kind == "argon2id" && len(f) == 6 && f[2] == "v=19":
		var m, t uint32
		var p uint8
		if n, err := fmt.Sscanf(f[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || n != 3 {
			return stored{}, errHashFormat
		}
		if m < 8 || m > maxHashMemory || t < 1 || t > 20 || uint64(m)*uint64(t) > maxHashWork || p < 1 || p > 16 {
			return stored{}, errHashCost
		}
		return stored{m, m < argonMemory || t < argonPasses, func(pw string) bool {
			derive := func(p2 []byte) bool {
				return subtle.ConstantTimeCompare(argon2.IDKey(p2, salt, t, m, p, uint32(len(key))), key) == 1
			}
			// Ours is made from the normal form of the password. Another system may have taken it as it was typed.
			return derive(prepared(pw)) || pw != string(prepared(pw)) && derive([]byte(pw))
		}}, nil
	case kind == "scrypt" && len(f) == 5:
		var ln, r, p int
		if n, err := fmt.Sscanf(f[2], "ln=%d,r=%d,p=%d", &ln, &r, &p); err != nil || n != 3 {
			return stored{}, errHashFormat
		}
		if ln < 14 || ln > 20 || r < 1 || r > 32 || p < 1 || p > 16 || 1<<ln*r/8 > maxHashMemory || 1<<ln*r/8*p > maxHashWork/2 {
			return stored{}, errHashCost
		}
		return stored{uint32(1<<ln*r) / 8, true, same(func(pw []byte) ([]byte, error) { return scrypt.Key(pw, salt, 1<<ln, r, p, len(key)) }, true)}, nil
	case (kind == "pbkdf2-sha256" || kind == "pbkdf2-sha512") && len(f) == 5:
		n, err := strconv.Atoi(strings.TrimPrefix(f[2], "i="))
		if err != nil {
			return stored{}, errHashFormat
		}
		if n < 10_000 || n > maxPBKDF2 || len(key) > 64 {
			return stored{}, errHashCost
		}
		h := func() hash.Hash { return sha256.New() }
		if kind == "pbkdf2-sha512" {
			h = func() hash.Hash { return sha512.New() }
		}
		return stored{4, true, same(func(pw []byte) ([]byte, error) { return pbkdf2.Key(h, string(pw), salt, n, len(key)) }, true)}, nil
	}
	return stored{}, errHashFormat
}

// unpadded reads base64 as PHC strings have it, and also with the padding or the dots that some systems write.
func unpadded(s string) ([]byte, error) {
	return base64.RawStdEncoding.DecodeString(strings.ReplaceAll(strings.TrimRight(s, "="), ".", "+"))
}

// CheckHash tells whether an imported hash can be used.
func CheckHash(hash string) error {
	if _, err := parseHash(hash); err != nil {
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

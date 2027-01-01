package authn

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/mail"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testkit.DropTemplate()
	os.Exit(code)
}

const goodPassword = "correct horse battery staple"

type fixture struct {
	*testing.T
	*Service
	t    uuid.UUID
	ctx  context.Context
	site Site
}

func setup(t *testing.T, change func(*tenant.Settings)) *fixture {
	d := testkit.Open(t)
	box, err := secret.NewBox("dGVzdHRlc3R0ZXN0dGVzdHRlc3R0ZXN0dGVzdHRlc3Q=")
	if err != nil {
		t.Fatal(err)
	}
	ctx := authz.AsSystem(audit.WithOrigin(context.Background(), "", "192.0.2.7", "Test Browser"))
	ten, err := tenant.Create(ctx, d, &keys.Service{Box: box}, "acme", "Acme", nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t, &Service{DB: d, Box: box, Dir: &directory.Directory{Authz: authz.NewEngine(d)}, Hash: NewHasher(4)}, ten.ID, ctx, Site{Origin: "https://id.test", Base: "https://id.test/t/acme", Host: "id.test", Name: "Acme"}}
	if change != nil {
		change(&ten.Settings)
		f.do(func(tx *db.Tx) error { return tenant.Update(ctx, tx, "Acme", ten.Settings) })
	}
	return f
}

func (f *fixture) do(fn func(*db.Tx) error) {
	f.Helper()
	if err := f.DB.InTenant(f.ctx, f.t, fn); err != nil {
		f.Fatal(err)
	}
}

func (f *fixture) user(name, password string) (u directory.User) {
	f.Helper()
	email := name + "@example.com"
	f.do(func(tx *db.Tx) (err error) {
		if u, err = f.Dir.CreateUser(f.ctx, tx, directory.User{Username: name, Email: &email, EmailVerified: true}); err == nil && password != "" {
			err = f.SetPassword(f.ctx, tx, u, password, false)
		}
		return err
	})
	return u
}

func (f *fixture) begin(fl Flow) (token string) {
	f.Helper()
	if fl.Kind == "" {
		fl.Kind = "login"
	}
	f.do(func(tx *db.Tx) (err error) { token, err = f.Begin(f.ctx, tx, fl); return err })
	return token
}

func (f *fixture) step(token string) (st Step) {
	f.Helper()
	f.do(func(tx *db.Tx) (err error) { st, err = f.Next(f.ctx, tx, token); return err })
	return st
}

func (f *fixture) want(token, step string) Step {
	f.Helper()
	st := f.step(token)
	if st.Name != step {
		f.Fatalf("next step is %s, want %s (%+v)", st.Name, step, st.Flow)
	}
	return st
}

func (f *fixture) ok(err error) {
	f.Helper()
	if err != nil {
		f.Fatal(err)
	}
}

// inbox opens all queued messages, oldest first.
func (f *fixture) inbox() (out []mail.Message) {
	f.Helper()
	f.do(func(tx *db.Tx) error {
		rows, err := db.All[struct {
			ID      uuid.UUID
			Payload []byte
		}](f.ctx, tx, `SELECT id, payload FROM outbox WHERE tenant_id = $1 AND kind IN ('email','sms') ORDER BY created_at`, f.t)
		for _, r := range rows {
			if strings.Contains(string(r.Payload), "@") {
				f.Error("a queued message is readable in the database")
			}
			m, err := mail.Unseal(f.ctx, f.Box, f.t, r.ID, r.Payload)
			if err != nil {
				return err
			}
			out = append(out, m)
		}
		return err
	})
	return out
}

func (f *fixture) lastLink() string {
	f.Helper()
	all := f.inbox()
	for _, x := range slices.Backward(all) { // a notice may have gone out in the same moment
		if m := regexp.MustCompile(`token=(\S+)`).FindStringSubmatch(x.Body); m != nil {
			return m[1]
		}
	}
	f.Fatal("no link in ", all)
	return ""
}

func (f *fixture) totp(u directory.User) (next func() string) {
	f.Helper()
	var key string
	f.do(func(tx *db.Tx) (err error) { _, key, _, err = f.BeginTOTP(f.ctx, tx, u, "Acme"); return err })
	raw, _ := b32.DecodeString(key)
	f.do(func(tx *db.Tx) error {
		return f.ConfirmTOTP(f.ctx, tx, u, "phone", totpCode(raw, time.Now().Unix()/30-1))
	})
	n := time.Now().Unix()/30 - 1
	return func() string { n++; return totpCode(raw, n) }
}

func TestPasswordRules(t *testing.T) {
	for pw, ok := range map[string]bool{
		"short":                            false,
		"correct horse battery staple":     true,
		"aaaaaaaaaaaaaaaaaaaaaa":           false,
		"abababababababababab":             false,
		"acme corporation 1":               false, // the service's name with little else
		"acme corporation is my employer!": true,
		"пароль из нескольких слов":        true,
		strings.Repeat("abcdefgh", 8):      true, // 64 characters are accepted
		strings.Repeat("abcdefgh", 200):    false,
	} {
		if err := CheckPassword(pw, 15, "acme corporation"); (err == nil) != ok {
			t.Errorf("%.40q: %v", pw, err)
		}
	}
	if CheckPassword("Password123", 8) == nil {
		t.Error("a common password was accepted")
	}
	if len(common()) < 30000 {
		t.Error("the blocklist is missing")
	}
}

// Whoever floods one tenant, or brought passwords there that take long to compare, keeps nobody else from signing in.
func TestHashesLeaveRoom(t *testing.T) {
	h := NewHasher(4)
	hold, busy := make(chan struct{}), uuid.New()
	var wg sync.WaitGroup
	var inside atomic.Int32
	for range 20 {
		wg.Go(func() {
			if err := h.run(t.Context(), busy, argonMemory*4, func() { inside.Add(1); <-hold }); err != nil {
				t.Error(err)
			}
		})
	}
	for inside.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	soon, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := h.run(soon, uuid.New(), argonMemory, func() {}); err != nil {
		t.Error("another tenant:", err)
	}
	close(hold)
	wg.Wait()
}

func TestHashes(t *testing.T) {
	h := NewHasher(2)
	ctx := context.Background()
	a, err := h.Hash(ctx, uuid.Nil, "étude pathétique")
	if err != nil {
		t.Fatal(err)
	}
	if ok, up, _ := h.Verify(ctx, uuid.Nil, a, "étude pathétique"); !ok || up {
		t.Error("the same password in another Unicode form does not match")
	}
	if ok, _, _ := h.Verify(ctx, uuid.Nil, a, "etude pathétique"); ok {
		t.Error("a wrong password matches")
	}
	// Known answer from the Argon2 reference implementation, and an old bcrypt hash.
	if ok, up, err := h.Verify(ctx, uuid.Nil, "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", "password"); !ok || !up || err != nil {
		t.Errorf("argon2id reference vector: %v %v %v", ok, up, err)
	}
	old, _ := bcrypt.GenerateFromPassword([]byte("imported"), 10)
	if ok, up, err := h.Verify(ctx, uuid.Nil, string(old), "imported"); !ok || !up || err != nil || CheckHash(string(old)) != nil {
		t.Errorf("bcrypt: %v %v %v", ok, up, err)
	}
	if ok, _, _ := h.Verify(ctx, uuid.Nil, string(old), "Imported"); ok {
		t.Error("bcrypt: a wrong password matches")
	}
	// Made with Python's hashlib. PBKDF2 also as passlib writes it: without "i=", and with dots.
	for _, x := range []string{"$scrypt$ln=15,r=8,p=1$MDEyMzQ1Njc4OWFiY2RlZg$T2euJX5vg1zx2laQu3JFcA/dMnc3Qw8uBkuHZ06Q1lY", "$pbkdf2-sha256$i=27500$MDEyMzQ1Njc4OWFiY2RlZg$/AhKrlqolLAOKZzfEojSN3klwp0QyWEsZoW92ehFoV0",
		"$pbkdf2-sha512$27500$MDEyMzQ1Njc4OWFiY2RlZg==$6hWxEazjJze9gZspEzbTQGx.WglceD28K.bmcPIdRBS9yoaAbq3ENmLh/zi1dFEtD1k1OwEyIHVm94g244nYhQ=="} {
		if ok, up, err := h.Verify(ctx, uuid.Nil, x, "imported"); !ok || !up || err != nil {
			t.Errorf("%s: %v %v %v", x[:16], ok, up, err)
		}
		if ok, _, _ := h.Verify(ctx, uuid.Nil, x, "Imported"); ok {
			t.Errorf("%s: a wrong password matches", x[:16])
		}
	}
	// One that needs more memory than there is room for takes all of it, and does not wait for ever.
	if ok, _, err := NewHasher(1).Verify(ctx, uuid.Nil, "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", "password"); !ok || err != nil {
		t.Errorf("a big hash with little room: %v %v", ok, err)
	}
	for _, bad := range []string{"", "x", "$argon2id$v=19$m=1048576,t=1,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", "$argon2id$v=19$m=131072,t=9,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc",
		"$scrypt$ln=20,r=8,p=1$MDEyMzQ1Njc4OWFiY2RlZg$T2euJX5vg1zx2laQu3JFcA/dMnc3Qw8uBkuHZ06Q1lY", "$scrypt$ln=16,r=8,p=16$MDEyMzQ1Njc4OWFiY2RlZg$T2euJX5vg1zx2laQu3JFcA/dMnc3Qw8uBkuHZ06Q1lY", "$pbkdf2-sha256$i=999$MDEyMzQ1Njc4OWFiY2RlZg$/AhKrlqolLAOKZzfEojSN3klwp0QyWEsZoW92ehFoV0",
		"$pbkdf2-sha256$i=99999999$MDEyMzQ1Njc4OWFiY2RlZg$/AhKrlqolLAOKZzfEojSN3klwp0QyWEsZoW92ehFoV0", "$pbkdf2-sha1$i=27500$MDEyMzQ1Njc4OWFiY2RlZg$/AhKrlqolLAOKZzfEojSN3klwp0QyWEsZoW92ehFoV0", "$2b$16$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", string(bytes.Repeat([]byte("$2b$10$"), 100)), "$argon2id$v=19$m=9999999,t=1,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", "$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFh", "$2a$04$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
		"$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXP", "$argon2id$v=19$m=65536,t=2,p=1$c29t$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"} {
		if CheckHash(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if ok, _, err := h.Verify(ctx, uuid.Nil, decoy, "x"); ok || err != nil {
		t.Error("the decoy hash cannot be checked", err)
	}
}

// AN-03: an attempt that waited in line until the pause was over is still refused, because it was
// not counted.
func TestThrottleAfterWaiting(t *testing.T) {
	f := setup(t, nil)
	f.ok(reserve(f.ctx, f.DB, f.t, "k", 5))
	done := make(chan error, 1)
	f.do(func(tx *db.Tx) error {
		if _, err := tx.Exec(f.ctx, `UPDATE throttles SET blocked_until = clock_timestamp() + interval '300 milliseconds' WHERE tenant_id = $1`, f.t); err != nil {
			return err
		}
		go func() { done <- reserve(f.ctx, f.DB, f.t, "k", 5) }()
		testkit.Waiting(f.T, f.DB, 1)
		_, err := tx.Exec(f.ctx, `SELECT pg_sleep_until(blocked_until) FROM throttles WHERE tenant_id = $1`, f.t)
		return err
	})
	if err := <-done; !isThrottled(err) {
		t.Fatalf("an uncounted attempt was let through: %v", err)
	}
}

// AN-03: every guess is counted, however many arrive together.
func TestThrottleCountsParallelGuesses(t *testing.T) {
	f := setup(t, nil)
	var let atomic.Int64
	var wg sync.WaitGroup
	for range 1000 {
		wg.Go(func() {
			switch err := reserve(f.ctx, f.DB, f.t, "k", 5); {
			case err == nil:
				let.Add(1)
			case !isThrottled(err):
				t.Error(err)
			}
		})
	}
	wg.Wait()
	// Five are free, the sixth starts the first one-second pause; the run may last a few seconds.
	if n := let.Load(); n < 6 || n > 10 {
		t.Fatalf("%d of 1000 parallel guesses were let through", n)
	}
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE throttles SET fails = 99, blocked_until = now() WHERE tenant_id = $1`, f.t)
		return err
	})
	f.ok(reserve(f.ctx, f.DB, f.t, "k", 5))
	var th ErrThrottled
	if err := reserve(f.ctx, f.DB, f.t, "k", 5); !errors.As(err, &th) || time.Until(th.Until) < 23*time.Hour {
		t.Fatalf("no hard stop at 100: %v", err)
	}
}

func TestPasswordSignIn(t *testing.T) {
	f := setup(t, nil)
	u := f.user("ana", goodPassword)
	tok := f.begin(Flow{ReturnTo: "/x"})
	if err := f.Password(f.ctx, f.t, tok, "ana", "wrong"); err != ErrWrong {
		t.Fatal(err)
	}
	if err := f.Password(f.ctx, f.t, tok, "nobody", goodPassword); err != ErrWrong {
		t.Fatal(err)
	}
	f.want(tok, "identify")
	f.ok(f.Password(f.ctx, f.t, tok, "ANA@example.com", goodPassword))
	f.want(tok, "done")
	s, cookie, to, err := f.Finish(f.ctx, f.t, tok)
	if err != nil || to != "/x" || s.UserID != u.ID || s.AAL != 1 || !slices.Equal(s.AMR, []string{"pwd"}) {
		t.Fatal(s, to, err)
	}
	if _, _, _, err := f.Finish(f.ctx, f.t, tok); err != ErrFlow {
		t.Fatal("one flow gave two sessions", err)
	}
	get := func(c string) (err error) {
		return f.DB.InTenant(f.ctx, f.t, func(tx *db.Tx) error { _, err := session.Get(f.ctx, tx, c); return err })
	}
	f.ok(get(cookie))
	// Suspension ends everything at once, and coming back does not revive it (ID-02).
	for _, status := range []string{"suspended", "active"} {
		u.Status = status
		f.do(func(tx *db.Tx) (err error) { u, err = f.Dir.UpdateUser(f.ctx, tx, u); return err })
		if get(cookie) != db.ErrNotFound {
			t.Fatal("the session survived while the user is", status)
		}
	}
}

// With a directory, how long a refusal takes does not tell whether the account is here, there or nowhere.
func TestRefusalsTakeEquallyLong(t *testing.T) {
	f := setup(t, nil)
	f.user("ana", goodPassword)
	f.Outside = func(context.Context, uuid.UUID, string, string, func(string) error) (*Proven, error) {
		time.Sleep(600 * time.Millisecond)
		return nil, nil
	}
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `INSERT INTO connections (tenant_id, slug, kind, name, settings) VALUES ($1, 'corp', 'ldap', 'Corp', '{}')`, tx.Tenant)
		return err
	})
	tok, seconds := f.begin(Flow{}), []float64{}
	for _, name := range []string{"ana", "nobody"} {
		start := time.Now()
		if err := f.Password(f.ctx, f.t, tok, name, "wrong"); err != ErrWrong {
			t.Fatal(err)
		}
		seconds = append(seconds, time.Since(start).Seconds())
	}
	for _, s := range seconds {
		if part := s - math.Floor(s); s < 1 || part > 0.5 {
			t.Error("refusals come at", seconds, "seconds")
		}
	}
}

// Whoever confirms that it is them is asked for by their own name: guesses at somebody else's would count for the wrong person.
func TestConfirmingAsksForOneself(t *testing.T) {
	f := setup(t, nil)
	u, asked := f.user("ana", ""), ""
	f.Outside = func(_ context.Context, _ uuid.UUID, login, _ string, _ func(string) error) (*Proven, error) {
		asked = login
		return nil, nil
	}
	if err := f.Password(f.ctx, f.t, f.begin(Flow{User: u.ID, Fixed: true}), "bob", "a guess"); err != ErrWrong || asked != "ana" {
		t.Errorf("the directory was asked for %q: %v", asked, err)
	}
}

func TestOneFlowOneSession(t *testing.T) {
	f := setup(t, nil)
	f.user("ana", goodPassword)
	for range 10 {
		tok := f.begin(Flow{})
		f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
		var n atomic.Int64
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				if _, _, _, err := f.Finish(f.ctx, f.t, tok); err == nil {
					n.Add(1)
				} else if err != ErrFlow {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if n.Load() != 1 {
			t.Fatalf("%d sessions from one sign-in", n.Load())
		}
	}
}

// A password that was long enough only beside a second factor is replaced once that one is gone.
func TestShortPasswordAlone(t *testing.T) {
	f := setup(t, nil)
	u := f.user("ana", goodPassword)
	next := f.totp(u)
	const short = "nine lives"
	f.do(func(tx *db.Tx) error { return f.SetPassword(f.ctx, tx, u, short, false) })
	tok := f.begin(Flow{})
	f.ok(f.Password(f.ctx, f.t, tok, "ana", short))
	f.want(tok, "second")
	f.ok(f.Code(f.ctx, f.t, tok, "totp", next()))
	f.want(tok, "done")
	f.do(func(tx *db.Tx) error {
		fs, err := GetFactors(f.ctx, tx, u.ID)
		if err != nil {
			return err
		}
		return f.RemoveFactor(f.ctx, tx, u, "totp", fs.TOTPs[0].ID[:])
	})
	tok = f.begin(Flow{})
	f.ok(f.Password(f.ctx, f.t, tok, "ana", short))
	f.want(tok, "password")
	if _, err := f.ChangePassword(f.ctx, f.t, tok, "ten more lives"); !errors.As(err, new(authz.Invalid)) {
		t.Error("another short one:", err)
	}
	if _, err := f.ChangePassword(f.ctx, f.t, tok, goodPassword+" again"); err != nil {
		t.Fatal(err)
	}
	f.want(tok, "done")
}

// AN-05: one code, many simultaneous uses, one success.
func TestSecondFactorCodesWorkOnce(t *testing.T) {
	f := setup(t, nil)
	u := f.user("ana", goodPassword)
	next := f.totp(u)
	var codes []string
	f.do(func(tx *db.Tx) (err error) { codes, err = f.NewRecoveryCodes(f.ctx, tx, u); return err })
	f.do(func(tx *db.Tx) error { // a fast hash of 50 bits could be undone by whoever steals the database
		var fast bool
		err := tx.QueryRow(f.ctx, `SELECT bool_or(hash = $2) FROM recovery_codes WHERE tenant_id = $1`, tx.Tenant, secret.Hash(strings.ToUpper(strings.ReplaceAll(codes[0], "-", "")))).Scan(&fast)
		if fast {
			t.Error("recovery codes are stored under a fast hash")
		}
		return err
	})
	for kind, code := range map[string]string{"totp": next(), "recovery": strings.ToLower(codes[0])} {
		var toks []string
		for range 5 { // within the free attempts, so that only the code itself decides
			tok := f.begin(Flow{})
			f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
			f.want(tok, "second")
			toks = append(toks, tok)
		}
		var n atomic.Int64
		var wg sync.WaitGroup
		for _, tok := range toks {
			wg.Go(func() {
				if err := f.Code(f.ctx, f.t, tok, kind, code); err == nil {
					n.Add(1)
					if s := f.step(tok); s.Name != "done" || s.Flow.AAL != 2 {
						t.Errorf("%+v", s.Flow)
					}
				} else if err != ErrWrong {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if n.Load() != 1 {
			t.Fatalf("%s: %d successes with one code", kind, n.Load())
		}
		f.do(func(tx *db.Tx) error { return clear(f.ctx, tx, "code:"+u.ID.String()) })
	}
	tok := f.begin(Flow{})
	if err := f.Code(f.ctx, f.t, tok, "totp", next()); err != ErrWrong {
		t.Fatal("a second factor was accepted as the first", err)
	}
}

func TestPasskeys(t *testing.T) {
	f := setup(t, nil)
	ana, bob := f.user("ana", goodPassword), f.user("bob", "")
	reg := func(u directory.User, a *testkit.Authenticator) error {
		return f.DB.InTenant(f.ctx, f.t, func(tx *db.Tx) error {
			opt, sess, err := f.BeginPasskey(f.ctx, tx, f.site, u)
			if err != nil {
				return err
			}
			_, err = f.FinishPasskey(f.ctx, tx, f.site, u, sess, "key", a.Register(opt))
			return err
		})
	}
	dev := &testkit.Authenticator{Origin: "https://id.test", RPID: "id.test", UV: true, Synced: true}
	f.ok(reg(bob, dev))
	// An answer with room for a key that takes minutes to check.
	f.ok(f.DB.InTenant(f.ctx, f.t, func(tx *db.Tx) error {
		opt, sess, err := f.BeginPasskey(f.ctx, tx, f.site, ana)
		if err != nil {
			return err
		}
		other := &testkit.Authenticator{Origin: "https://id.test", RPID: "id.test", UV: true}
		if _, err := f.FinishPasskey(f.ctx, tx, f.site, ana, sess, "key", append(other.Register(opt), strings.Repeat(" ", maxAnswer)...)); err != ErrWrong {
			t.Error("an endless answer was read:", err)
		}
		return nil
	}))
	in := func(a *testkit.Authenticator, fl Flow) (string, error) {
		tok := f.begin(fl)
		opt, err := f.PasskeyOptions(f.ctx, f.t, tok, f.site)
		if err != nil {
			return tok, err
		}
		return tok, f.Passkey(f.ctx, f.t, tok, f.site, a.Sign(opt))
	}
	long := f.begin(Flow{})
	opt, err := f.PasskeyOptions(f.ctx, f.t, long, f.site)
	f.ok(err)
	if err := f.Passkey(f.ctx, f.t, long, f.site, append(dev.Sign(opt), strings.Repeat(" ", maxAnswer)...)); err != ErrWrong {
		t.Error("an endless answer was read:", err)
	}
	tok, err := in(dev, Flow{})
	f.ok(err)
	if st := f.want(tok, "done"); st.User.ID != bob.ID || st.Flow.AAL != 2 || !slices.Contains(st.Flow.AMR, "swk") {
		t.Fatalf("%+v", st.Flow)
	}
	// Used once.
	opt, _ = f.PasskeyOptions(f.ctx, f.t, tok, f.site)
	ans := dev.Sign(opt)
	f.ok(f.Passkey(f.ctx, f.t, tok, f.site, ans))
	if err := f.Passkey(f.ctx, f.t, tok, f.site, ans); err != ErrWrong {
		t.Fatal("an answer was accepted twice", err)
	}
	// AN-04: each check fails closed.
	bad := *dev
	for name, change := range map[string]func(){
		"another origin":        func() { bad.Origin = "https://id.test.evil.example" },
		"another relying party": func() { bad.RPID = "evil.example" },
	} {
		bad = *dev
		change()
		if _, err := in(&bad, Flow{}); err != ErrWrong {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := in(dev, Flow{User: ana.ID, Fixed: true}); err == nil {
		t.Error("bob's passkey worked for ana")
	}
	evil := &testkit.Authenticator{Origin: "https://evil.example", RPID: "id.test", UV: true}
	if err := reg(ana, evil); err != ErrWrong {
		t.Error("registration from another origin", err)
	}
	// Without user verification it is one factor, also when used twice; after a password it is two.
	plain := &testkit.Authenticator{Origin: "https://id.test", RPID: "id.test"}
	f.ok(reg(ana, plain))
	tok, err = in(plain, Flow{})
	f.ok(err)
	f.want(tok, "second")
	opt, _ = f.PasskeyOptions(f.ctx, f.t, tok, f.site)
	f.ok(f.Passkey(f.ctx, f.t, tok, f.site, plain.Sign(opt)))
	f.want(tok, "second")
	f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
	f.want(tok, "done")
	// A counter that goes back means a copied key.
	counting := &testkit.Authenticator{Origin: "https://id.test", RPID: "id.test", UV: true, Count: 10}
	f.ok(reg(ana, counting))
	counting.Count = 5
	if _, err := in(counting, Flow{}); err != ErrWrong {
		t.Error("a cloned key was accepted", err)
	}
	// Removed while its challenge is out: the answer comes too late.
	tok = f.begin(Flow{})
	opt, _ = f.PasskeyOptions(f.ctx, f.t, tok, f.site)
	ans = dev.Sign(opt)
	f.ok(f.DB.InTenant(f.ctx, f.t, func(tx *db.Tx) error { return f.ResetFactors(f.ctx, tx, bob) }))
	if err := f.Passkey(f.ctx, f.t, tok, f.site, ans); err == nil {
		t.Error("a removed passkey was accepted")
	}
}

func TestPolicyRequiresSecondFactor(t *testing.T) {
	for _, c := range []struct {
		mfa   string
		admin bool
		min   int
		want  string
	}{{"optional", false, 0, "done"}, {"optional", true, 0, "done"}, {"", false, 0, "done"}, {"", true, 0, "enroll"}, {"all", false, 0, "enroll"}, {"optional", false, 2, "enroll"}} {
		t.Run(fmt.Sprintf("%+v", c), func(t *testing.T) {
			f := setup(t, func(s *tenant.Settings) { s.Login.MFA = c.mfa })
			u := f.user("ana", goodPassword)
			if c.admin {
				f.do(func(tx *db.Tx) error {
					return f.Dir.Authz.Assign(f.ctx, tx, authz.Assignment{Role: "auditor", Scope: authz.Ref{Type: "tenant", ID: f.t.String()}, Subject: authz.Node{Ref: authz.Ref{Type: "user", ID: u.ID.String()}}})
				})
			}
			tok := f.begin(Flow{MinAAL: c.min})
			f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
			f.want(tok, c.want)
			if c.want != "enroll" {
				return
			}
			key, _, err := f.EnrollTOTP(f.ctx, f.t, tok, f.site)
			f.ok(err)
			raw, _ := b32.DecodeString(key)
			codes, err := f.EnrollTOTPFinish(f.ctx, f.t, tok, totpCode(raw, time.Now().Unix()/30))
			f.ok(err)
			if len(codes) != 10 {
				t.Error("no recovery codes")
			}
			f.want(tok, "done")
			// Someone who has a second factor must use it, and cannot enroll another instead (AN-07).
			tok = f.begin(Flow{MinAAL: c.min})
			f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
			f.want(tok, "second")
			if _, _, err := f.EnrollTOTP(f.ctx, f.t, tok, f.site); err != ErrFlow {
				t.Error("a new factor was added without the old one", err)
			}
			if _, _, _, err := f.Finish(f.ctx, f.t, tok); err != ErrFlow {
				t.Error("signed in without the second factor", err)
			}
		})
	}
}

// AN-06: recovery with a second factor needs that factor, ends all sessions and works once.
// A new address counts once somebody showed that it is theirs, and links that went elsewhere count no longer.
func TestChangeEmail(t *testing.T) {
	f := setup(t, nil)
	u := f.user("ana", goodPassword)
	f.user("eve", goodPassword)
	now := func() (n directory.User) {
		f.do(func(tx *db.Tx) (err error) { n, err = directory.GetUser(f.ctx, tx, u.ID); return err })
		return n
	}
	ask := func(email string) (string, error) {
		err := f.DB.InTenant(f.ctx, f.t, func(tx *db.Tx) error { return f.ChangeEmail(f.ctx, tx, f.site, now(), "", email) })
		return f.lastLink(), err
	}
	first, err := ask("ana@new.example")
	f.ok(err)
	f.do(func(tx *db.Tx) error {
		p, err := PendingEmail(f.ctx, tx, u.ID)
		if p != "ana@new.example" {
			t.Errorf("waiting for %q", p)
		}
		return err
	})
	if n := now(); *n.Email != "ana@example.com" || !n.EmailVerified {
		t.Fatalf("changed before it was shown: %+v", n)
	}
	second, err := ask("Ana@Newer.example")
	f.ok(err)
	// Who gets this may not be who asked: mail and page say which account wants the address.
	f.do(func(tx *db.Tx) error {
		purpose, username, err := PeekLink(f.ctx, tx, second)
		if all := f.inbox(); purpose != "verify" || username != "ana" || !strings.Contains(all[len(all)-1].Body, "your account ana at") {
			t.Errorf("the account is not named: %q %q", purpose, username)
		}
		return err
	})
	f.ok(f.Recover(f.ctx, f.t, f.site, "ana", "")) // goes to the old address
	recovery := f.lastLink()
	if _, _, err := f.OpenLink(f.ctx, f.t, first, Flow{}); err == nil {
		t.Error("the first link still counts")
	}
	_, _, err = f.OpenLink(f.ctx, f.t, second, Flow{})
	f.ok(err)
	if n := now(); *n.Email != "Ana@Newer.example" || !n.EmailVerified {
		t.Fatalf("%+v", n)
	}
	if _, _, err := f.OpenLink(f.ctx, f.t, recovery, Flow{}); err == nil {
		t.Error("a link that went to the old address still opens the account")
	}
	if _, err := ask("ana@newer.example"); err == nil {
		t.Error("changed to the same")
	}
	// Whoever asks does not learn that eve has it, and cannot take it.
	taken, err := ask("eve@example.com")
	f.ok(err)
	if _, _, err := f.OpenLink(f.ctx, f.t, taken, Flow{}); err != directory.ErrTaken {
		t.Error(err)
	}
	// An address that an administrator set meanwhile stays.
	late, err := ask("ana@late.example")
	f.ok(err)
	f.do(func(tx *db.Tx) error {
		n, other := now(), "ana@admin.example"
		n.Email = &other
		_, err := f.Dir.UpdateUser(f.ctx, tx, n)
		return err
	})
	if _, _, err := f.OpenLink(f.ctx, f.t, late, Flow{}); err == nil {
		t.Error("the link undid what an administrator did")
	}
}

// Somebody who was invited comes in another way. What the invitation could do, it cannot do past their second factor.
func TestInvitationAfterArrival(t *testing.T) {
	f := setup(t, nil)
	email := "bob@example.com"
	for _, opened := range []bool{false, true} {
		var u directory.User
		f.do(func(tx *db.Tx) (err error) {
			if u, err = f.Dir.CreateUser(f.ctx, tx, directory.User{Username: "bob", Email: &email, Status: "invited"}); err != nil {
				return err
			}
			_, err = f.Invite(f.ctx, tx, f.site, u)
			return err
		})
		link, flow := f.lastLink(), ""
		if opened {
			var err error
			flow, _, err = f.OpenLink(f.ctx, f.t, link, Flow{})
			f.ok(err)
		}
		f.do(func(tx *db.Tx) (err error) {
			u.Status, u.EmailVerified = "active", true // as when they come through a provider
			u, err = f.Dir.UpdateUser(f.ctx, tx, u)
			return err
		})
		f.totp(u)
		if opened {
			f.want(flow, "second")
			if _, err := f.ChangePassword(f.ctx, f.t, flow, goodPassword); err != ErrFlow {
				t.Error("a mailbox was enough:", err)
			}
		} else if _, _, err := f.OpenLink(f.ctx, f.t, link, Flow{}); err == nil {
			t.Error("the invitation still works")
		}
		f.do(func(tx *db.Tx) error { return f.Dir.DeleteUser(f.ctx, tx, u.ID) })
	}
}

// Of several recovery links the first that is used up ends the others.
func TestRecoveryEndsOtherLinks(t *testing.T) {
	f := setup(t, nil)
	f.user("ana", goodPassword)
	var links []string
	for range 2 {
		f.ok(f.Recover(f.ctx, f.t, f.site, "ana@example.com", ""))
		links = append(links, f.lastLink())
	}
	flow, _, err := f.OpenLink(f.ctx, f.t, links[0], Flow{})
	f.ok(err)
	if _, err := f.ChangePassword(f.ctx, f.t, flow, "another long pass phrase 42"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.OpenLink(f.ctx, f.t, links[1], Flow{}); err == nil {
		t.Error("the other link still works")
	}
	// Writing an address differently does not get around the count.
	for _, s := range []string{"ＡＮＡ@example.com", "ana@EXAMPLE.com", "ａna@example.com"} {
		err = f.Recover(f.ctx, f.t, f.site, s, "")
	}
	if !isThrottled(err) {
		t.Error("a fifth message:", err)
	}
}

// Whoever ends all sessions means also the sign-ins that somebody else has begun and not finished.
func TestBegunSignInsEnd(t *testing.T) {
	f := setup(t, func(s *tenant.Settings) { s.Login.MFA = "all" })
	u := f.user("ana", goodPassword)
	begun := func() string { // somebody knows the password and has got as far as setting up a second factor of their own
		tok := f.begin(Flow{})
		f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
		f.want(tok, "enroll")
		return tok
	}
	other := f.begin(Flow{})
	sql := func(q string, args ...any) {
		f.do(func(tx *db.Tx) error { _, err := tx.Exec(f.ctx, q, append([]any{tx.Tenant}, args...)...); return err })
	}
	sql(`WITH a AS (INSERT INTO applications (tenant_id, slug, name, audience) VALUES ($1, 'docs', 'Docs', 'x') RETURNING id) INSERT INTO clients (tenant_id, id, app_id, settings) SELECT $1, 'web', id, '{}' FROM a`)
	// All that lasts, one of each: what is made here and still there afterwards lets somebody in.
	given := func() {
		sql(`WITH s AS (INSERT INTO sessions (tenant_id, hash, user_id, amr, aal, idle_seconds, expires_at) VALUES ($1, uuidv7()::text::bytea, $2, '{pwd}', 1, 3600, now() + interval '1 day') RETURNING id),
			g AS (INSERT INTO grants (tenant_id, client_id, user_id, session_id, scopes, offline, auth_time, aal, amr, expires_at) SELECT $1, 'web', $2, id, '{offline_access}', true, now(), 1, '{pwd}', now() + interval '1 day' FROM s),
			t AS (INSERT INTO api_tokens (tenant_id, hash, user_id, name, scopes, expires_at) VALUES ($1, uuidv7()::text::bytea, $2, 'x', '{admin}', now() + interval '1 day'))
			INSERT INTO delegations (tenant_id, delegator_id, token_hash, actions, object_type, object_id, expires_at) VALUES ($1, $2, uuidv7()::text::bytea, '{read}', 'docs.document', '*', now() + interval '1 day')`, u.ID)
	}
	left := func() (out []string) {
		f.do(func(tx *db.Tx) (err error) {
			out, err = db.Column[string](f.ctx, tx, `SELECT 'session' FROM sessions WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now()
				UNION ALL SELECT 'offline' FROM grants WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL
				UNION ALL SELECT 'token' FROM api_tokens WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL
				UNION ALL SELECT 'capability' FROM delegations WHERE tenant_id = $1 AND delegator_id = $2 AND revoked_at IS NULL`, tx.Tenant, u.ID)
			return err
		})
		return out
	}
	status := func(s string) {
		f.do(func(tx *db.Tx) error {
			now, err := directory.GetUser(f.ctx, tx, u.ID)
			if err != nil {
				return err
			}
			now.Status = s
			_, err = f.Dir.UpdateUser(f.ctx, tx, now)
			return err
		})
	}
	for _, c := range []struct {
		name string
		end  func()
	}{
		{"suspended and back", func() { status("suspended"); status("active") }},
		{"everybody, with tokens", func() {
			f.do(func(tx *db.Tx) error { _, err := session.EndEverybody(f.ctx, tx, uuid.Nil, true); return err })
			other = f.begin(Flow{})
		}},
		{"signed out everywhere", func() { f.do(func(tx *db.Tx) error { return session.EndUser(f.ctx, tx, u.ID, "x", uuid.Nil) }) }},
		{"factors reset", func() { f.do(func(tx *db.Tx) error { return f.ResetFactors(f.ctx, tx, u) }) }},
		{"everybody signed out", func() {
			f.do(func(tx *db.Tx) error { _, err := session.EndEverybody(f.ctx, tx, uuid.Nil, false); return err })
			other = f.begin(Flow{})
		}},
		{"recovered", func() {
			f.ok(f.Recover(f.ctx, f.t, f.site, "ana@example.com", ""))
			flow, _, err := f.OpenLink(f.ctx, f.t, f.lastLink(), Flow{})
			f.ok(err)
			if _, err := f.ChangePassword(f.ctx, f.t, flow, "another long pass phrase 42"); err != nil {
				t.Fatal(err)
			}
			f.want(flow, "identify") // this one goes on
		}},
	} {
		tok := begun()
		given()
		c.end()
		if l := left(); c.name == "everybody signed out" && !slices.Equal(l, []string{"token", "capability"}) || c.name != "everybody signed out" && len(l) > 0 {
			t.Errorf("%s: %v", c.name, l)
		}
		if _, _, err := f.EnrollTOTP(f.ctx, f.t, tok, f.site); err != ErrFlow {
			t.Errorf("%s: the sign-in goes on: %v", c.name, err)
		}
	}
	f.want(other, "identify") // nobody's yet

	// A code or a link that went to an address which is no longer the account's.
	f = setup(t, func(s *tenant.Settings) { s.Login.EmailCode = true })
	u = f.user("ana", goodPassword)
	tok := f.begin(Flow{})
	f.ok(f.SendCode(f.ctx, f.t, tok, "email", "ana"))
	f.ok(f.Recover(f.ctx, f.t, f.site, "ana@example.com", ""))
	opened, _, err := f.OpenLink(f.ctx, f.t, f.lastLink(), Flow{})
	f.ok(err)
	f.do(func(tx *db.Tx) error {
		now, mail := u, "new@example.com"
		now.Email = &mail
		_, err := f.Dir.UpdateUser(f.ctx, tx, now)
		return err
	})
	for name, token := range map[string]string{"code": tok, "link": opened} {
		if err := f.try(func(tx *db.Tx) error { _, err := f.Next(f.ctx, tx, token); return err }); err != ErrFlow {
			t.Errorf("a %s to the old address still leads in: %v", name, err)
		}
	}
}

func TestRecovery(t *testing.T) {
	f := setup(t, nil)
	u := f.user("ana", goodPassword)
	next := f.totp(u)
	tok := f.begin(Flow{})
	f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
	f.ok(f.Code(f.ctx, f.t, tok, "totp", next()))
	_, cookie, _, err := f.Finish(f.ctx, f.t, tok)
	f.ok(err)

	before := len(f.inbox())
	f.ok(f.Recover(f.ctx, f.t, f.site, "nobody@example.com", ""))
	if len(f.inbox()) != before {
		t.Fatal("mail to an unknown address")
	}
	f.ok(f.Recover(f.ctx, f.t, f.site, "ana@example.com", ""))
	link := f.lastLink()
	flow, _, err := f.OpenLink(f.ctx, f.t, link, Flow{})
	f.ok(err)
	if _, _, err := f.OpenLink(f.ctx, f.t, link, Flow{}); err == nil {
		t.Fatal("a recovery link worked twice")
	}
	f.want(flow, "second")
	const fresh = "another long pass phrase 42"
	if _, err := f.ChangePassword(f.ctx, f.t, flow, fresh); err != ErrFlow {
		t.Fatal("password changed without the second factor", err)
	}
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE totps SET last_step = 0 WHERE tenant_id = $1`, f.t)
		return err
	})
	f.ok(f.Code(f.ctx, f.t, flow, "totp", next()))
	f.want(flow, "password")
	if _, _, _, err := f.Finish(f.ctx, f.t, flow); err != ErrFlow {
		t.Fatal("recovery gave a session", err)
	}
	if _, err := f.ChangePassword(f.ctx, f.t, flow, goodPassword); err == nil {
		t.Fatal("the old password was accepted as new")
	}
	fin, err := f.ChangePassword(f.ctx, f.t, flow, fresh)
	if err != nil || !fin {
		t.Fatal(err)
	}
	f.want(flow, "identify") // from here an ordinary sign-in
	if err := f.DB.InTenant(f.ctx, f.t, func(tx *db.Tx) error { _, err := session.Get(f.ctx, tx, cookie); return err }); err != db.ErrNotFound {
		t.Fatal("an old session survived recovery", err)
	}
	all := f.inbox()
	if !strings.Contains(all[len(all)-1].Body, "password of your account was changed") {
		t.Error("no notice", all[len(all)-1])
	}
}

func TestLinksWorkOnceInParallel(t *testing.T) {
	f := setup(t, nil)
	f.user("ana", goodPassword)
	f.ok(f.Recover(f.ctx, f.t, f.site, "ana", ""))
	link := f.lastLink()
	var n atomic.Int64
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if _, _, err := f.OpenLink(f.ctx, f.t, link, Flow{}); err == nil {
				n.Add(1)
			}
		})
	}
	wg.Wait()
	if n.Load() != 1 {
		t.Fatalf("%d redemptions", n.Load())
	}
}

func TestInviteAndSignUp(t *testing.T) {
	f := setup(t, func(s *tenant.Settings) { s.Login.SignUp = true })
	email := "new@example.com"
	var u directory.User
	f.do(func(tx *db.Tx) (err error) {
		if u, err = f.Dir.CreateUser(f.ctx, tx, directory.User{Username: "new", Email: &email, Status: "invited"}); err != nil {
			return err
		}
		_, err = f.Invite(f.ctx, tx, f.site, u)
		return err
	})
	flow, _, err := f.OpenLink(f.ctx, f.t, f.lastLink(), Flow{})
	f.ok(err)
	f.want(flow, "password")
	if _, err := f.ChangePassword(f.ctx, f.t, flow, goodPassword); err != nil {
		t.Fatal(err)
	}
	f.do(func(tx *db.Tx) (err error) { u, err = directory.GetUser(f.ctx, tx, u.ID); return err })
	if u.Status != "active" || !u.EmailVerified {
		t.Fatalf("%+v", u)
	}
	f.ok(f.SignUp(f.ctx, f.t, f.site, "zed", "zed@example.com", "Zed", goodPassword, ""))
	tok, done, err := f.OpenLink(f.ctx, f.t, f.lastLink(), Flow{})
	if err != nil || done == "" {
		t.Fatal(err)
	}
	// Whoever has the mailbox may not be who registered: without the password there is no account.
	exists := func(login string) (ok bool) {
		f.do(func(tx *db.Tx) error { _, err := directory.FindLogin(f.ctx, tx, login); ok = err == nil; return nil })
		return ok
	}
	if err := f.Password(f.ctx, f.t, tok, "zed", "not what was chosen"); err != ErrWrong || exists("zed") {
		t.Error("an account without the password of its registration:", err)
	}
	elsewhere := f.begin(Flow{})
	if err := f.Password(f.ctx, f.t, elsewhere, "zed", goodPassword); err != ErrWrong || exists("zed") {
		t.Error("an account without its link:", err)
	}
	if err := f.Password(f.ctx, f.t, tok, "new", goodPassword); err != nil {
		t.Error("another account in the same window:", err)
	}
	// The link keeps working until then, also in another browser, and makes one account.
	tok, _, err = f.OpenLink(f.ctx, f.t, f.lastLink(), Flow{})
	f.ok(err)
	second, _, err := f.OpenLink(f.ctx, f.t, f.lastLink(), Flow{})
	f.ok(err)
	var wg sync.WaitGroup
	results := make([]error, 2)
	for i, tok := range []string{tok, second} {
		wg.Go(func() { results[i] = f.Password(f.ctx, f.t, tok, []string{"zed", "Zed@example.com"}[i], goodPassword) })
	}
	wg.Wait()
	if (results[0] == nil) == (results[1] == nil) || !exists("zed") {
		t.Error("two at the same time:", results)
	}
	if _, _, err := f.OpenLink(f.ctx, f.t, f.lastLink(), Flow{}); err == nil {
		t.Error("the link of a finished registration works")
	}
	// A name that was taken from the start is said to whoever opens the link, and to nobody before.
	f.ok(f.SignUp(f.ctx, f.t, f.site, "Zed", "other@example.com", "", goodPassword, ""))
	if _, _, err := f.OpenLink(f.ctx, f.t, f.lastLink(), Flow{}); !errors.Is(err, directory.ErrTaken) {
		t.Error("a taken name:", err)
	}
	// A name that somebody else took meanwhile is an answer, and the person can register again.
	f.ok(f.SignUp(f.ctx, f.t, f.site, "yan", "yan@example.com", "", goodPassword, ""))
	tok, _, err = f.OpenLink(f.ctx, f.t, f.lastLink(), Flow{})
	f.ok(err)
	f.user("yan2", "")
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE users SET username_key = 'yan' WHERE tenant_id = $1 AND username = 'yan2'`, f.t)
		return err
	})
	if err := f.Password(f.ctx, f.t, tok, "yan@example.com", goodPassword); !errors.Is(err, directory.ErrTaken) {
		t.Error("a name that is taken:", err)
	}
	// Nobody registers after it was closed, also not with a link from before.
	f.ok(f.SignUp(f.ctx, f.t, f.site, "late", "late@example.com", "", goodPassword, ""))
	tok, _, err = f.OpenLink(f.ctx, f.t, f.lastLink(), Flow{})
	f.ok(err)
	open := func(on bool) {
		f.do(func(tx *db.Tx) error {
			_, err := tx.Exec(f.ctx, `UPDATE tenants SET settings = jsonb_set(settings, '{login,sign_up}', to_jsonb($2::bool)) WHERE id = $1`, f.t, on)
			return err
		})
	}
	open(false)
	if err := f.Password(f.ctx, f.t, tok, "late", goodPassword); err == nil || exists("late") {
		t.Error("registered after it was closed:", err)
	}
	open(true)
	// A known address gives the same answer and tells only its owner.
	f.ok(f.SignUp(f.ctx, f.t, f.site, "zed2", "new@example.com", "", goodPassword, ""))
	all := f.inbox()
	if !strings.Contains(all[len(all)-1].Subject, "already have an account") {
		t.Error(all[len(all)-1])
	}
}

// Where nobody uses passwords, a registration asks for none, and goes on with a passkey.
func TestSignUpWithoutPasswords(t *testing.T) {
	f := setup(t, func(s *tenant.Settings) { s.Login.SignUp, s.Login.NoPassword = true, true })
	f.ok(f.SignUp(f.ctx, f.t, f.site, "zed", "zed@example.com", "Zed", "", ""))
	tok, _, err := f.OpenLink(f.ctx, f.t, f.lastLink(), Flow{})
	f.ok(err)
	if st := f.want(tok, "enroll"); st.User.Username != "zed" || st.Factors.Password {
		t.Errorf("%+v", st)
	}
	if _, _, err := f.OpenLink(f.ctx, f.t, f.lastLink(), Flow{}); err == nil {
		t.Error("the link works twice")
	}
}

func TestEmailCodes(t *testing.T) {
	f := setup(t, func(s *tenant.Settings) { s.Login.EmailCode = true })
	u := f.user("ana", "")
	code := func() string {
		all := f.inbox()
		return regexp.MustCompile(`[0-9]{8}`).FindString(all[len(all)-1].Subject)
	}
	tok := f.begin(Flow{})
	f.ok(f.SendCode(f.ctx, f.t, tok, "email", "nobody"))
	if len(f.inbox()) != 0 {
		t.Fatal("mail for nobody")
	}
	f.ok(f.SendCode(f.ctx, f.t, tok, "email", "ana"))
	other := f.begin(Flow{})
	if err := f.Code(f.ctx, f.t, other, "email", code()); err != ErrWrong {
		t.Fatal("a code worked in another sign-in", err)
	}
	if err := f.Code(f.ctx, f.t, tok, "email", "00000000"); err != ErrWrong {
		t.Fatal(err)
	}
	f.ok(f.Code(f.ctx, f.t, tok, "email", code()))
	if st := f.want(tok, "done"); st.Flow.AAL != 1 {
		t.Fatal("email counted as a second factor")
	}
	if err := f.Code(f.ctx, f.t, tok, "email", code()); err != ErrWrong {
		t.Fatal("a code worked twice", err)
	}
	f.totp(u)
	tok = f.begin(Flow{})
	f.ok(f.SendCode(f.ctx, f.t, tok, "email", "ana"))
	f.ok(f.Code(f.ctx, f.t, tok, "email", code()))
	f.want(tok, "second")
}

func TestRiskAsksForMore(t *testing.T) {
	f := setup(t, func(s *tenant.Settings) { s.Login.Risk, s.Login.EmailCode = "step_up", true })
	f.user("ana", goodPassword)
	f.user("eve", "")
	in := func(device, ip string) string {
		ctx := audit.WithOrigin(f.ctx, "", ip, "Browser "+device)
		tok := f.begin(Flow{Device: fmt.Sprintf("%064s", device)})
		f.ok(f.Password(ctx, f.t, tok, "ana", goodPassword))
		if f.step(tok).Name == "done" {
			_, _, _, err := f.Finish(ctx, f.t, tok)
			f.ok(err)
			return "done"
		}
		return tok
	}
	if r := in("a1", "192.0.2.7"); r != "done" {
		t.Fatal("the first sign-in ever")
	}
	if r := in("a1", "198.51.100.1"); r != "done" {
		t.Fatal("known device, new network")
	}
	// A thief of the password asks for a code to their own mailbox first and types it as ana.
	tok := f.begin(Flow{Device: fmt.Sprintf("%064s", "e5")})
	f.ok(f.SendCode(f.ctx, f.t, tok, "email", "eve"))
	mine := f.inbox()
	f.ok(f.Password(audit.WithOrigin(f.ctx, "", "203.0.113.77", "Browser e5"), f.t, tok, "ana", goodPassword))
	f.want(tok, "confirm_email")
	if err := f.Code(f.ctx, f.t, tok, "email", regexp.MustCompile(`[0-9]{8}`).FindString(mine[len(mine)-1].Subject)); err != ErrWrong {
		t.Error("a code sent to somebody else confirmed the address:", err)
	}
	f.want(tok, "confirm_email")

	tok = in("b2", "203.0.113.5")
	f.want(tok, "confirm_email")
	f.ok(f.SendCode(f.ctx, f.t, tok, "email", ""))
	all := f.inbox()
	f.ok(f.Code(f.ctx, f.t, tok, "email", regexp.MustCompile(`[0-9]{8}`).FindString(all[len(all)-1].Subject)))
	f.want(tok, "done")
	_, _, _, err := f.Finish(f.ctx, f.t, tok)
	f.ok(err)
	all = f.inbox()
	if !strings.Contains(all[len(all)-1].Body, "new device") {
		t.Error("no notice about the new device")
	}
}

// An outsider who keeps guessing cannot lock out the browser the owner has used before.
func TestStrangerCannotLockOut(t *testing.T) {
	t.Run("codes", func(t *testing.T) {
		f := setup(t, func(s *tenant.Settings) { s.Login.EmailCode = true })
		code := f.totp(f.user("ana", goodPassword))
		evil := f.begin(Flow{})
		f.ok(f.SendCode(f.ctx, f.t, evil, "email", "ana"))
		for range 8 {
			for _, kind := range []string{"totp", "recovery", "email", "x"} {
				if err := f.Code(f.ctx, f.t, evil, kind, "00000000"); err == nil {
					t.Fatal(kind)
				}
			}
		}
		tok := f.begin(Flow{})
		f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
		f.ok(f.Code(f.ctx, f.t, tok, "totp", code()))
	})
	f := setup(t, nil)
	f.user("ana", goodPassword)
	dev := fmt.Sprintf("%064s", "aa")
	tok := f.begin(Flow{Device: dev})
	f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
	_, _, _, err := f.Finish(f.ctx, f.t, tok)
	f.ok(err)
	evil := audit.WithOrigin(f.ctx, "", "203.0.113.9", "x")
	var last error
	for range 8 {
		last = f.Password(evil, f.t, f.begin(Flow{}), "ana", "guess")
	}
	if !isThrottled(last) {
		t.Fatal("guessing was not slowed down", last)
	}
	f.ok(f.Password(f.ctx, f.t, f.begin(Flow{Device: dev}), "ana", goodPassword))
}

func TestSessionLimits(t *testing.T) {
	f := setup(t, func(s *tenant.Settings) { s.Session.MaxConcurrent = 2 })
	u := f.user("ana", "")
	var cookies []string
	for range 3 {
		f.do(func(tx *db.Tx) error {
			_, c, err := session.Create(f.ctx, tx, session.New{UserID: u.ID, AMR: []string{"pwd"}, AAL: 1, Idle: time.Hour, Max: time.Hour, Concurrent: 2})
			cookies = append(cookies, c)
			return err
		})
	}
	alive := func(c string) (ok bool) {
		f.do(func(tx *db.Tx) error {
			_, err := session.Get(f.ctx, tx, c)
			if ok = err == nil; err == db.ErrNotFound {
				err = nil
			}
			return err
		})
		return ok
	}
	if alive(cookies[0]) || !alive(cookies[1]) || !alive(cookies[2]) {
		t.Fatal("the oldest of three sessions should have ended")
	}
	seen := func(ago string) {
		f.do(func(tx *db.Tx) error {
			_, err := tx.Exec(f.ctx, `UPDATE sessions SET last_seen_at = now() - $3::text::interval WHERE tenant_id = $1 AND hash = $2`, f.t, secret.Hash(cookies[2]), ago)
			return err
		})
	}
	seen("59 minutes")
	alive(cookies[2]) // being used moves the limit
	f.do(func(tx *db.Tx) error {
		if s, err := session.Get(f.ctx, tx, cookies[2]); err != nil || time.Since(s.LastSeenAt) > time.Minute {
			t.Error("use does not keep a session:", s.LastSeenAt, err)
		}
		return nil
	})
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE sessions SET last_seen_at = now() - interval '61 minutes' WHERE tenant_id = $1 AND hash = $2`, f.t, secret.Hash(cookies[1]))
		return err
	})
	if alive(cookies[1]) {
		t.Fatal("idle limit ignored")
	}
}

// The test values of RFC 6238, appendix B, of which apps show the last six digits.
func TestTOTPVectors(t *testing.T) {
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := totpCode([]byte("12345678901234567890"), at/30); got != want {
			t.Errorf("at %d: %s, want %s", at, got, want)
		}
	}
}

// What somebody chose as a username cannot stand in the way of what somebody else has proved.
func TestNamesThatLookLikeAddresses(t *testing.T) {
	f := setup(t, func(s *tenant.Settings) { s.Login.SignUp = true })
	f.user("ana", goodPassword) // ana@example.com, verified
	var squatter directory.User
	f.do(func(tx *db.Tx) (err error) {
		squatter, err = f.Dir.CreateUser(f.ctx, tx, directory.User{Username: "ana@example.com"})
		return err
	})
	f.do(func(tx *db.Tx) error {
		if u, err := directory.FindLogin(f.ctx, tx, "Ana@Example.com"); err != nil || u.Username != "ana" {
			t.Error("the address leads to", u.Username, err)
		}
		return nil
	})
	if err := f.SignUp(f.ctx, f.t, f.site, "bob@example.com", "eve@example.com", "", goodPassword, ""); err == nil {
		t.Error("somebody registers another's address as a name")
	}
	f.ok(f.SignUp(f.ctx, f.t, f.site, "Bob@example.com", "bob@example.com", "", goodPassword, ""))
	// A name that looks like an address, held by somebody without any.
	f.do(func(tx *db.Tx) (err error) {
		squatter.Username = "zoe@example.com"
		squatter, err = f.Dir.UpdateUser(f.ctx, tx, squatter)
		return err
	})
	f.ok(f.SignUp(f.ctx, f.t, f.site, "zoe", "zoe@example.com", "", goodPassword, ""))
	if all := f.inbox(); all[len(all)-1].To != "zoe@example.com" {
		t.Error(all[len(all)-1])
	}
}

// The number of messages to one person does not grow by writing their name differently.
func TestMessagesAreCounted(t *testing.T) {
	f := setup(t, func(s *tenant.Settings) { s.Login.EmailCode, s.Login.Risk = true, "step_up" })
	f.user("ana", goodPassword)
	tok := f.begin(Flow{})
	f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
	var last error
	for n := range 6 {
		last = f.SendCode(f.ctx, f.t, tok, "email", fmt.Sprint("x", n))
	}
	if !isThrottled(last) {
		t.Error("six messages in a row to somebody who has given their password:", last)
	}
	for _, s := range []string{"ANA", "ana", " ana", "Ana", "aNa", "anA"} {
		last = f.SendCode(f.ctx, f.t, f.begin(Flow{}), "email", s)
	}
	if !isThrottled(last) {
		t.Error("six messages in a row to one name:", last)
	}
}

func TestKeyID(t *testing.T) {
	for _, id := range []KeyID{{}, {0xfb}, {0xff, 0xef}, {0xfb, 0xff, 0xbf}, bytes.Repeat([]byte{0xfb, 0xff}, 16)} {
		out, _ := id.MarshalText()
		for _, s := range []string{string(out), base64.StdEncoding.EncodeToString(id)} { // as earlier versions wrote it
			var back KeyID
			if err := back.UnmarshalText([]byte(s)); err != nil || !bytes.Equal(back, id) {
				t.Errorf("%q: %x, not %x: %v", s, back, id, err)
			}
		}
	}
	if err := new(KeyID).UnmarshalText([]byte("a b")); err == nil {
		t.Error("nonsense was read")
	}
}

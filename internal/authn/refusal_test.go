package authn

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/bloopdex/wardreeve/internal/testkit"
)

func (f *fixture) try(fn func(*db.Tx) error) error { return f.DB.InTenant(f.ctx, f.t, fn) }

func (f *fixture) status(u directory.User, status string) {
	f.Helper()
	u.Status = status
	f.do(func(tx *db.Tx) error { _, err := f.Dir.UpdateUser(f.ctx, tx, u); return err })
}

func (f *fixture) code() string {
	all := f.inbox()
	return regexp.MustCompile(`[0-9]{8}`).FindString(all[len(all)-1].Subject)
}

// A code that was guessed at five times is spent, for its owner too.
func TestCodesRunOutOfTries(t *testing.T) {
	f := setup(t, func(s *tenant.Settings) { s.Login.EmailCode = true })
	f.user("ana", "")
	tok := f.begin(Flow{})
	f.ok(f.SendCode(f.ctx, f.t, tok, "email", "ana"))
	for range 5 {
		f.Code(f.ctx, f.t, tok, "email", "0")
	}
	f.do(func(tx *db.Tx) error { // the pause between attempts is another barrier
		_, err := tx.Exec(f.ctx, `DELETE FROM throttles WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	if err := f.Code(f.ctx, f.t, tok, "email", f.code()); err != ErrWrong {
		t.Error("the sixth try was heard:", err)
	}
}

// Whatever a browser calls itself, its owner gets in.
func TestStrangeBrowser(t *testing.T) {
	f := setup(t, nil)
	f.user("ana", goodPassword)
	f.ctx = audit.WithOrigin(f.ctx, "", "192.0.2.7", "\xff\xfe"+strings.Repeat("ü", 200))
	tok := f.begin(Flow{Device: fmt.Sprintf("%064s", "a1")})
	f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
	s, _, _, err := f.Finish(f.ctx, f.t, tok)
	if err != nil || !strings.HasPrefix(s.UserAgent, "üü") {
		t.Error(s.UserAgent, err)
	}
}

// Suspension in the middle of a sign-in ends it.
func TestSuspendedWhileSigningIn(t *testing.T) {
	f := setup(t, nil)
	u := f.user("ana", goodPassword)
	tok := f.begin(Flow{})
	f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
	f.status(u, "suspended")
	if _, _, _, err := f.Finish(f.ctx, f.t, tok); err != ErrFlow {
		t.Error(err)
	}
	if err := f.Password(f.ctx, f.t, f.begin(Flow{}), "ana", goodPassword); err != ErrWrong {
		t.Error("the answer tells that the account exists:", err)
	}
	if err := f.try(func(tx *db.Tx) error {
		v, _ := directory.GetUser(f.ctx, tx, u.ID)
		_, err := f.Invite(f.ctx, tx, f.site, v)
		return err
	}); err == nil {
		t.Error("a link for a suspended account")
	}
}

// Second factors count only after a first one, and answers only to a question.
func TestStepsOutOfOrder(t *testing.T) {
	f := setup(t, nil)
	u := f.user("ana", goodPassword)
	next := f.totp(u)
	for _, fl := range []Flow{{}, {User: u.ID, Fixed: true}} {
		if err := f.Code(f.ctx, f.t, f.begin(fl), "totp", next()); err != ErrWrong {
			t.Error("a code from the app came first:", err)
		}
		if err := f.Passkey(f.ctx, f.t, f.begin(fl), f.site, []byte(`{}`)); err != ErrWrong {
			t.Error("a passkey nobody asked for:", err)
		}
	}
	// Somebody who confirms who they are can only confirm that.
	f.user("bob", goodPassword)
	tok := f.begin(Flow{User: u.ID, Fixed: true})
	f.ok(f.Password(f.ctx, f.t, tok, "bob", goodPassword)) // the name is not asked for, and not heard
	if st := f.step(tok); st.User.ID != u.ID {
		t.Error("the sign-in changed to", st.User.Username)
	}
}

func TestHighRiskIsStopped(t *testing.T) {
	f := setup(t, func(s *tenant.Settings) { s.Login.Risk = "block" })
	f.user("ana", goodPassword)
	tok := f.begin(Flow{Device: fmt.Sprintf("%064s", "a1")})
	f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
	_, _, _, err := f.Finish(f.ctx, f.t, tok)
	f.ok(err)
	f.do(func(tx *db.Tx) error { // six failures a while ago
		_, err := tx.Exec(f.ctx, `INSERT INTO throttles (tenant_id, key, fails, last_at, blocked_until) SELECT tenant_id, 'pw:' || id, 7, now() - interval '10 minutes', 'epoch' FROM users WHERE tenant_id = $1 AND username = 'ana'
			ON CONFLICT (tenant_id, key) DO UPDATE SET fails = 7, last_at = excluded.last_at`, tx.Tenant)
		return err
	})
	ctx := audit.WithOrigin(f.ctx, "", "203.0.113.5", "Browser")
	tok = f.begin(Flow{Device: fmt.Sprintf("%064s", "b2")})
	f.ok(f.Password(ctx, f.t, tok, "ana", goodPassword))
	if st := f.want(tok, "blocked"); !slices.Contains(st.Flow.Signals, "failed_attempts") {
		t.Error(st.Flow.Signals)
	}
	if _, _, _, err := f.Finish(ctx, f.t, tok); err != ErrFlow {
		t.Error(err)
	}
}

func TestFactorsStayReachable(t *testing.T) {
	f := setup(t, nil)
	u := f.user("ana", "")
	dev := &testkit.Authenticator{Origin: "https://id.test", RPID: "id.test", UV: true}
	var key []byte
	f.do(func(tx *db.Tx) error {
		opt, sess, err := f.BeginPasskey(f.ctx, tx, f.site, u)
		if err != nil {
			return err
		}
		if _, err = f.FinishPasskey(f.ctx, tx, f.site, u, sess, "", dev.Register(opt)); err != nil {
			return err
		}
		return tx.QueryRow(f.ctx, `SELECT id FROM passkeys WHERE tenant_id = $1`, tx.Tenant).Scan(&key)
	})
	remove := func(who directory.User) error {
		return f.try(func(tx *db.Tx) error { return f.RemoveFactor(f.ctx, tx, who, "passkey", key) })
	}
	if err := remove(u); err == nil || !strings.Contains(err.Error(), "only way") {
		t.Error("the last way to sign in was removed:", err)
	}
	bob := f.user("bob", goodPassword)
	if err := remove(bob); err != db.ErrNotFound {
		t.Error("bob removes the key of ana:", err)
	}
	if err := f.try(func(tx *db.Tx) error { return f.RemovePassword(f.ctx, tx, bob) }); err == nil {
		t.Error("bob is left without any way to sign in")
	}
	f.do(func(tx *db.Tx) error { return f.SetPassword(f.ctx, tx, u, goodPassword, false) })
	// A password that the organization does not accept is no way in.
	passwords := func(off bool) {
		f.do(func(tx *db.Tx) error {
			_, err := tx.Exec(f.ctx, `UPDATE tenants SET settings = jsonb_set(settings, '{login}', jsonb_build_object('no_password', $2::boolean)) WHERE id = $1`, tx.Tenant, off)
			return err
		})
	}
	passwords(true)
	if err := remove(u); err == nil || !strings.Contains(err.Error(), "only way") {
		t.Error("the last way to sign in that works was removed:", err)
	}
	passwords(false)
	// The key and the password, each while the other one is still there.
	second := make(chan error, 1)
	f.do(func(tx *db.Tx) error {
		if err := f.RemovePassword(f.ctx, tx, u); err != nil {
			return err
		}
		go func() { second <- remove(u) }()
		testkit.Waiting(t, f.DB, 1)
		return nil
	})
	if err := <-second; err == nil || !strings.Contains(err.Error(), "only way") {
		t.Error("both ways to sign in were removed at once:", err)
	}
	f.do(func(tx *db.Tx) error { return f.SetPassword(f.ctx, tx, u, goodPassword, false) })
	f.ok(remove(u))

	var job directory.User
	f.do(func(tx *db.Tx) (err error) {
		job, err = f.Dir.CreateUser(f.ctx, tx, directory.User{Username: "job", Kind: "service"})
		return err
	})
	if f.try(func(tx *db.Tx) error { return f.SetPassword(f.ctx, tx, job, goodPassword, false) }) == nil {
		t.Error("a service account got a password")
	}
	if f.try(func(tx *db.Tx) error { _, err := f.Invite(f.ctx, tx, f.site, job); return err }) == nil {
		t.Error("a service account got a link")
	}
	f.do(func(tx *db.Tx) error { _, _, _, err := f.BeginTOTP(f.ctx, tx, bob, "Acme"); return err })
	if err := f.try(func(tx *db.Tx) error { return f.ConfirmTOTP(f.ctx, tx, bob, "", "000000") }); err != ErrWrong {
		t.Error("an app was added that never showed a right code:", err)
	}
}

// A recovered account with a passkey forgets the password someone else may know, and a changed
// password ends the other sessions.
func TestOldPasswordsEnd(t *testing.T) {
	f := setup(t, nil)
	u := f.user("ana", goodPassword)
	f.ok(f.Recover(f.ctx, f.t, f.site, "ana", ""))
	flow, _, err := f.OpenLink(f.ctx, f.t, f.lastLink(), Flow{})
	f.ok(err)
	if _, _, err := f.EnrollPasskeyFinish(f.ctx, f.t, flow, f.site, "", []byte(`{}`)); err != ErrWrong {
		t.Error("a passkey nobody asked for:", err)
	}
	opt, err := f.EnrollPasskey(f.ctx, f.t, flow, f.site)
	f.ok(err)
	dev := &testkit.Authenticator{Origin: "https://id.test", RPID: "id.test", UV: true}
	_, fin, err := f.EnrollPasskeyFinish(f.ctx, f.t, flow, f.site, "", dev.Register(opt))
	if err != nil || !fin {
		t.Fatal(fin, err)
	}
	if err := f.Password(f.ctx, f.t, f.begin(Flow{}), "ana", goodPassword); err != ErrWrong {
		t.Error("the forgotten password still works:", err)
	}

	u = f.user("bob", goodPassword)
	f.do(func(tx *db.Tx) error { return f.SetPassword(f.ctx, tx, u, "chosen by an administrator", true) })
	var cookie string
	f.do(func(tx *db.Tx) (err error) {
		_, cookie, err = session.Create(f.ctx, tx, session.New{UserID: u.ID, AMR: []string{"pwd"}, AAL: 1, Idle: time.Hour, Max: time.Hour})
		return err
	})
	f.do(func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `INSERT INTO api_tokens (tenant_id, hash, user_id, name, scopes, expires_at) VALUES ($1, 'x', $2, 'x', '{}', now() + interval '1 day')`, tx.Tenant, u.ID)
		return err
	})
	tok := f.begin(Flow{})
	f.ok(f.Password(f.ctx, f.t, tok, "bob", "chosen by an administrator"))
	f.want(tok, "password")
	if fin, err := f.ChangePassword(f.ctx, f.t, tok, "and now one of my own"); fin || err != nil {
		t.Fatal(fin, err)
	}
	if err := f.try(func(tx *db.Tx) error { _, err := session.Get(f.ctx, tx, cookie); return err }); err != db.ErrNotFound {
		t.Error("another session outlives the password:", err)
	}
	f.do(func(tx *db.Tx) error { // whoever knew the old password may have made it
		left, err := db.Column[string](f.ctx, tx, `SELECT name FROM api_tokens WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL`, tx.Tenant, u.ID)
		if len(left) > 0 {
			t.Error("an API token outlives the password")
		}
		return err
	})
	f.want(tok, "done")
}

func TestAddressesAreProven(t *testing.T) {
	f := setup(t, nil)
	if err := f.SignUp(f.ctx, f.t, f.site, "zed", "zed@example.com", "", goodPassword, ""); err == nil || len(f.inbox()) != 0 {
		t.Error("registration is closed:", err)
	}
	u := f.user("ana", goodPassword)
	verify := func() error {
		return f.try(func(tx *db.Tx) (err error) {
			if u, err = directory.GetUser(f.ctx, tx, u.ID); err != nil {
				return err
			}
			return f.VerifyEmail(f.ctx, tx, f.site, u, "")
		})
	}
	if verify() == nil {
		t.Error("a proven address is proven again")
	}
	move := func(to *string) {
		u.Email, u.EmailVerified = to, false
		f.do(func(tx *db.Tx) (err error) { u, err = f.Dir.UpdateUser(f.ctx, tx, u); return err })
	}
	one, two := "one@example.com", "two@example.com"
	move(&one)
	f.ok(verify())
	link := f.lastLink()
	move(&two)
	if _, _, err := f.OpenLink(f.ctx, f.t, link, Flow{}); err == nil {
		t.Error("the link for one address proved another")
	}
	before := len(f.inbox())
	f.do(func(tx *db.Tx) error { return f.Notify(f.ctx, tx, u, "x") })
	f.ok(f.Recover(f.ctx, f.t, f.site, "ana", ""))
	if len(f.inbox()) != before {
		t.Error("mail to an address nobody has proven")
	}
	move(nil)
	if verify() == nil {
		t.Error("no address, and a link for it")
	}
	f.do(func(tx *db.Tx) error {
		l, err := f.Invite(f.ctx, tx, f.site, u)
		if !strings.Contains(l, "/link?token=") {
			t.Error("the administrator gets the link of somebody without an address:", l)
		}
		return err
	})
	if len(f.inbox()) != before {
		t.Error("mail to nobody")
	}
}

// How soon guesses are slowed down does not tell whether there is somebody of that name, however it is written.
func TestGuessesCountForNobodyToo(t *testing.T) {
	f := setup(t, func(s *tenant.Settings) { s.Login.EmailCode = true })
	f.user("ana", goodPassword)
	tries := func(names []string, guess func(token, name string) error) int {
		f.do(func(tx *db.Tx) error {
			_, err := tx.Exec(f.ctx, `DELETE FROM throttles WHERE tenant_id = $1`, tx.Tenant)
			return err
		})
		for i := range 12 {
			if err := guess(f.begin(Flow{}), names[i%len(names)]); isThrottled(err) {
				return i
			} else if err != ErrWrong {
				t.Fatal(err)
			}
		}
		return -1
	}
	password := func(tok, name string) error { return f.Password(f.ctx, f.t, tok, name, "a wrong one") }
	code := func(tok, name string) error {
		f.do(func(tx *db.Tx) error { // how many are sent is counted apart
			_, err := tx.Exec(f.ctx, `DELETE FROM throttles WHERE tenant_id = $1 AND key LIKE 'send:%'`, tx.Tenant)
			return err
		})
		f.ok(f.SendCode(f.ctx, f.t, tok, "email", name))
		return f.Code(f.ctx, f.t, tok, "email", "00000000")
	}
	for what, guess := range map[string]func(token, name string) error{"password": password, "code": code} {
		here, nobody := tries([]string{"ana", "ANA", "ana ", "\uff41na"}, guess), tries([]string{"eve", "EVE", "eve ", "\uff45ve"}, guess)
		if here < 1 || here != nobody {
			t.Errorf("%s: slowed down after %d guesses at somebody, and after %d at nobody", what, here, nobody)
		}
	}
}

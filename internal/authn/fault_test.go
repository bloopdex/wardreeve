package authn

import (
	"testing"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/bloopdex/wardreeve/internal/testkit"
)

// The database goes away before every single query of a sign-in. Nobody gets further than they were told, no guess goes
// uncounted, and what failed can be done again.
func TestEveryQueryOfASignInMayBeTheLast(t *testing.T) {
	f := setup(t, func(s *tenant.Settings) { s.Login.MFA = "all" })
	u := f.user("ana", goodPassword)
	f.totp(u)
	guesses := func() (n int) {
		f.do(func(tx *db.Tx) error {
			return tx.QueryRow(f.ctx, `SELECT coalesce(sum(fails), 0) FROM throttles WHERE tenant_id = $1 AND key LIKE 'pw:%'`, tx.Tenant).Scan(&n)
		})
		return n
	}
	forget := func() {
		f.do(func(tx *db.Tx) error {
			_, err := tx.Exec(f.ctx, `DELETE FROM throttles WHERE tenant_id = $1`, tx.Tenant)
			return err
		})
	}

	tok := f.begin(Flow{})
	testkit.Cut(t, f.DB, func() error {
		if err := f.Password(f.ctx, f.t, tok, "ana", "wrong"); err != ErrWrong {
			return err
		}
		return nil // it was looked at
	}, func(n int, err error) {
		if err == nil && guesses() != 1 {
			t.Errorf("a guess cut before query %d was answered and counted %d times", n, guesses())
		}
		f.want(tok, "identify")
		forget()
	})

	testkit.Cut(t, f.DB, func() error { return f.Password(f.ctx, f.t, tok, "ana", goodPassword) }, func(n int, err error) {
		if st := f.step(tok).Name; err == nil && st != "second" || err != nil && st != "identify" {
			t.Errorf("password cut before query %d: %v, and next is %s", n, err, st)
		}
		tok = f.begin(Flow{})
		forget()
	})

	var codes []string
	again := func() {
		f.do(func(tx *db.Tx) (err error) { codes, err = f.NewRecoveryCodes(f.ctx, tx, u); return err })
		tok = f.begin(Flow{})
		f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
		forget()
	}
	again()
	testkit.Cut(t, f.DB, func() error { return f.Code(f.ctx, f.t, tok, "recovery", codes[0]) }, func(n int, err error) {
		if st := f.step(tok).Name; err == nil && st != "done" || err != nil && st != "second" {
			t.Errorf("code cut before query %d: %v, and next is %s", n, err, st)
		}
		if err != nil {
			f.ok(f.Code(f.ctx, f.t, tok, "recovery", codes[0])) // not used up
		}
		other := f.begin(Flow{})
		f.ok(f.Password(f.ctx, f.t, other, "ana", goodPassword))
		if err := f.Code(f.ctx, f.t, other, "recovery", codes[0]); err != ErrWrong {
			t.Errorf("one code twice, cut before query %d: %v", n, err)
		}
		again()
	})

	sessions := func() (n int) {
		f.do(func(tx *db.Tx) error { l, err := session.List(f.ctx, tx, u.ID); n = len(l); return err })
		return n
	}
	had := 0
	f.ok(f.Code(f.ctx, f.t, tok, "recovery", codes[0]))
	testkit.Cut(t, f.DB, func() error { _, _, _, err := f.Finish(f.ctx, f.t, tok); return err }, func(n int, err error) {
		if err == nil {
			had++
		}
		if sessions() != had {
			t.Errorf("finish cut before query %d: %v, and %d sessions, not %d", n, err, sessions(), had)
		}
		if err != nil { // the same sign-in goes on
			if _, _, _, err := f.Finish(f.ctx, f.t, tok); err != nil {
				t.Errorf("after the cut before query %d: %v", n, err)
			}
			had++
		}
		again()
		f.ok(f.Code(f.ctx, f.t, tok, "recovery", codes[0]))
	})
}

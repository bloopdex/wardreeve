package authn

import (
	"errors"
	"regexp"
	"testing"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/tenant"
)

// Text messages are a second factor for people who have nothing better. Asking for one past the page changes nothing
// about that: otherwise whoever stole a password and a phone number would get around an authenticator app.
func TestTextMessages(t *testing.T) {
	f := setup(t, func(s *tenant.Settings) { s.Login.SMSCode = true })
	f.SMS = true
	u := f.user("ana", goodPassword)
	phone := "+4930123456"
	u.Phone, u.PhoneVerified = &phone, true
	f.do(func(tx *db.Tx) (err error) { u, err = f.Dir.UpdateUser(f.ctx, tx, u); return err })
	refused := func(err error) {
		t.Helper()
		if !errors.As(err, new(authz.Invalid)) {
			t.Error("a code was sent:", err)
		}
	}

	tok := f.begin(Flow{})
	refused(f.SendCode(f.ctx, f.t, tok, "sms", "ana")) // never the first factor
	f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
	if st := f.want(tok, "second"); !st.SMSCode {
		t.Fatal("no text message is offered")
	}
	f.ok(f.SendCode(f.ctx, f.t, tok, "sms", ""))
	all := f.inbox()
	last := all[len(all)-1]
	if last.To != phone {
		t.Fatalf("sent to %s", last.To)
	}
	f.ok(f.Code(f.ctx, f.t, tok, "sms", regexp.MustCompile(`[0-9]{8}`).FindString(last.Subject+last.Body)))
	f.want(tok, "done")

	f.totp(u)
	tok = f.begin(Flow{})
	f.ok(f.Password(f.ctx, f.t, tok, "ana", goodPassword))
	if st := f.want(tok, "second"); st.SMSCode {
		t.Error("a text message is offered to somebody with an app")
	}
	before := len(f.inbox())
	refused(f.SendCode(f.ctx, f.t, tok, "sms", ""))
	if len(f.inbox()) != before {
		t.Error("a message is on its way")
	}
}

// Where codes by mail are off, they are also off for somebody who is asked to sign in again.
func TestNoCodesByMail(t *testing.T) {
	f := setup(t, nil)
	u := f.user("ana", goodPassword)
	for _, fl := range []Flow{{}, {User: u.ID, Fixed: true}} {
		tok := f.begin(fl)
		if err := f.SendCode(f.ctx, f.t, tok, "email", "ana"); !errors.As(err, new(authz.Invalid)) {
			t.Errorf("%+v: %v", fl, err)
		}
	}
	if n := len(f.inbox()); n != 0 {
		t.Errorf("%d messages", n)
	}
}

func TestAddressesThatLookAlike(t *testing.T) {
	for in, want := range map[string]string{"Ana@Example.com": "ana@example.com", "jörg@example.com": "jörg@example.com",
		"ana＠example.com@evil.example": "", "ana@example.com@evil.example": "", `"a@b"@example.com`: "", "Ana <ana@example.com>": "", "ana@example.com\r\nBcc: x@y.z": ""} {
		if got, err := directory.EmailKey(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

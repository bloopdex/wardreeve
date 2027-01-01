package api

import (
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/mail"
)

// lastMail reads what waits for the mail server.
func (f *fix) lastMail(sp *space) mail.Message {
	f.Helper()
	return f.lastMails(sp)[0]
}

// lastMails reads all that the newest change with a mail wanted to send.
func (f *fix) lastMails(sp *space) (out []mail.Message) {
	f.Helper()
	f.in(sp, func(tx *db.Tx) error {
		type row struct {
			ID      [16]byte
			Payload []byte
		}
		rows, err := db.All[row](f.ctx, tx, `SELECT id, payload FROM outbox WHERE tenant_id = $1 AND kind IN ('email', 'sms') ORDER BY created_at DESC FETCH FIRST ROW WITH TIES`, tx.Tenant)
		for _, r := range rows {
			var m mail.Message
			if m, err = mail.Unseal(f.ctx, f.Box, tx.Tenant, r.ID, r.Payload); err != nil {
				break
			}
			out = append(out, m)
		}
		return err
	})
	if len(out) == 0 {
		return []mail.Message{{}}
	}
	return out
}

// An organization writes its mails itself, but cannot use them to lead people somewhere.
func TestMailTexts(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	at := "/api/v1/mail-texts"
	for _, x := range f.ok(sp, o, "GET", at, nil).items() {
		x := x.(m)
		if x["own"] != false || x["title"] == "" || x["example"] == "" || strings.Contains(x["example"].(string), "{") {
			t.Errorf("%v", x)
		}
	}
	good := m{"subject": "Willkommen bei {organization} 👋", "body": "Hallo {username},\r\n\r\nöffne {link}\nAdresse: {username}"}
	f.ok(sp, o, "PUT", at+"/invite", good)
	for _, x := range []struct {
		name, subject, body, why string
	}{
		{"invite", "Hi", "no link", "{link}"},
		{"invite", "", "{link}", "subject"},
		{"invite", "Hi", "", "missing"},
		{"invite", "Hi", "{link} {code}", "{code}"},
		{"invite", "Hi", "{link} {}", "{}"},
		{"invite", "Hi\nBcc: eve@evil.test", "{link}", "characters"},
		{"invite", "Hi", "{link} https://evil.test", "web pages"},
		{"invite", "WWW.evil.test", "{link}", "web pages"},
		{"invite", "Hi", "{link}\x1b[2J", "characters"},
		{"invite", strings.Repeat("ä", 201), "{link}", "too long"},
		{"sms_code", "", "{code}" + strings.Repeat("a", 140), "too long"},
		{"sms_code", "Code", "{code}", "subject"},
	} {
		if a := f.no(sp, o, "PUT", at+"/"+x.name, m{"subject": x.subject, "body": x.body}, 400, "invalid"); !strings.Contains(a.str("detail"), x.why) {
			t.Errorf("%q %q: %s", x.subject, x.body, a.raw)
		}
	}
	f.no(sp, o, "PUT", at+"/nothing", good, 404, "")
	f.no(sp, sp.userSID, "PUT", at+"/invite", good, 403, "")
	f.no(sp, sp.userSID, "GET", at, nil, 403, "")

	// A name that looks like a value or a line break stays a name.
	send := func(sp *space, name string) mail.Message {
		u := f.person(sp, name)
		f.ok(sp, sp.ownerSID, "PATCH", "/api/v1/users/"+u.ID.String(), m{"status": "invited"})
		f.ok(sp, sp.ownerSID, "POST", "/api/v1/users/"+u.ID.String()+"/invite", nil)
		return f.lastMail(sp)
	}
	if got := send(sp, "ada"); got.Subject != "Willkommen bei ACME 👋" || !strings.HasPrefix(got.Body, "Hallo ada,\n\nöffne https://id.test/") {
		t.Errorf("%+v", got)
	}
	if got := send(&f.other, "ada"); strings.Contains(got.Subject, "Willkommen") {
		t.Error("another organization got this text")
	}
	f.in(sp, func(tx *db.Tx) error { // as a later version might find it
		_, err := tx.Exec(f.ctx, `UPDATE mail_texts SET body = '{link} {gone}' WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	if got := send(sp, "bob"); !strings.Contains(got.Body, "choose how you sign in") {
		t.Errorf("a text that cannot be filled stops the mail: %+v", got)
	}
	f.ok(sp, o, "DELETE", at+"/invite", nil)
	if a := f.ok(sp, o, "GET", at, nil); strings.Contains(a.raw, `"own":true`) {
		t.Error("the usual text is not back")
	}
}

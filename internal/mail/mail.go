// Package mail queues and sends messages to people. A message is stored encrypted until it is
// delivered, because it can contain a link or code that signs someone in.
package mail

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Message is one text for one recipient. Kind is "email" or "sms".
type Message struct {
	Kind    string `json:"kind"`
	To      string `json:"to"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

// MailText is what a message says. {link} and the like stand for values. An organization can write its own.
type MailText struct {
	Name     string   `json:"name"`
	Language string   `json:"language"`        // of the text; empty for one of the organization's that is for all
	Title    string   `json:"title" say:"yes"` // when it is sent, in a few words
	Subject  string   `json:"subject"`         // empty for a text message
	Body     string   `json:"body"`
	Own      bool     `json:"own"`     // written by the organization
	Values   []string `json:"values"`  // that can stand in it
	Needs    []string `json:"needs"`   // that have to
	Example  string   `json:"example"` // the body with values filled in
}

var texts = []MailText{
	{Name: "code", Title: "Sign-in code", Values: []string{"organization", "code"}, Needs: []string{"code"},
		Subject: "Your code: {code}",
		Body:    "Your sign-in code for {organization} is\n\n    {code}\n\nIt works once, for 10 minutes. Nobody from {organization} will ask you for it.\nIf you did not try to sign in, you can ignore this message."},
	{Name: "sms_code", Title: "Sign-in code by text message", Values: []string{"organization", "code"}, Needs: []string{"code"}, Body: "Your code: {code}"},
	{Name: "invite", Title: "Invitation", Values: []string{"organization", "username", "link", "valid"}, Needs: []string{"link"},
		Subject: "Your account at {organization}",
		Body:    "An account was created for you at {organization}. Your username is {username}.\n\nOpen this link to choose how you sign in:\n\n    {link}\n\nIt works once, for {valid}."},
	{Name: "recover", Title: "Forgotten password", Values: []string{"organization", "username", "link", "valid"}, Needs: []string{"link"},
		Subject: "Regain access to {organization}",
		Body:    "Someone, hopefully you, asked to regain access to the account {username} at {organization}.\n\n    {link}\n\nThe link works once, for {valid}. If this was not you, ignore this message: nothing has changed."},
	{Name: "verify", Title: "Confirming an address", Values: []string{"organization", "username", "link", "valid"}, Needs: []string{"link"},
		Subject: "Confirm your email address",
		Body:    "Open this link to confirm this address for your account {username} at {organization}:\n\n    {link}\n\nIt works once, for {valid}. If this is not your account, or you did not ask for this, ignore this message: somebody else would have your address."},
	{Name: "signup", Title: "Registration", Values: []string{"organization", "link", "valid"}, Needs: []string{"link"},
		Subject: "Finish your registration at {organization}",
		Body:    "Open this link to create your account at {organization}:\n\n    {link}\n\nIt works once, for {valid}. If this was not you, ignore this message: no account exists yet."},
	{Name: "signup_exists", Title: "Registration with a known address", Values: []string{"organization", "username"}, Needs: []string{},
		Subject: "You already have an account at {organization}",
		Body:    "Someone, hopefully you, tried to register with this address at {organization}. You already have an account; your username is {username}.\n\nIf you forgot your password, choose \"Forgot password\" on the sign-in page. If this was not you, ignore this message."},
	{Name: "notice", Title: "Security notice", Values: []string{"organization", "text", "username", "time", "address"}, Needs: []string{"text"},
		Subject: "Security notice from {organization}",
		Body:    "{text}\n\nAccount: {username}\nTime: {time}\nAddress: {address}\n\nIf this was not you, end all sessions and change your password on your account page now, or contact your administrator."},
	{Name: "unused", Title: "Account not used", Values: []string{"organization", "username", "until"}, Needs: []string{"until"},
		Subject: "Your account at {organization} will be suspended",
		Body:    "Your account {username} at {organization} has not been used for a long time. It will be suspended after {until}.\n\nTo keep it, sign in once before then. If you do not need it any more, you need not do anything."},
	{Name: "deleted", Title: "Account deleted", Values: []string{"organization", "username", "time"}, Needs: []string{},
		Subject: "Your account at {organization} was deleted",
		Body:    "Your account {username} at {organization} was deleted, as asked for on its account page at {time}.\n\nIf this was not you, contact the administrators of {organization}."},
	{Name: "webhook", Title: "Webhook that does not work", Values: []string{"organization", "webhook", "text"}, Needs: []string{"webhook", "text"},
		Subject: "A webhook of {organization} does not work",
		Body:    "The webhook {webhook} of {organization} needs attention.\n\n{text}\n\nLook at its deliveries in the console, under Webhooks. What it missed can be sent again from there for 30 days."},
	{Name: "expiring", Title: "Something is about to expire", Values: []string{"organization", "text", "until"}, Needs: []string{"text", "until"},
		Subject: "Something at {organization} expires soon",
		Body:    "{text}\n\nLast day: {until}\n\nReplace it before then, so that nothing stops."},
	{Name: "approval", Title: "Access request", Values: []string{"organization", "text", "link"}, Needs: []string{"text"},
		Subject: "Access request at {organization}",
		Body:    "{text}\n\nReview it on the console:\n\n    {link}"},
}

// values are the names of what callers of Queue give, and an example of each.
var values = map[string]struct{ key, example string }{
	"organization": {"Tenant", "Acme"}, "username": {"Username", "ada"}, "link": {"Link", "https://id.example.com/t/acme/..."}, "valid": {"Valid", "24 hours"},
	"code": {"Code", "123456"}, "text": {"Text", "A passkey was added to your account."}, "time": {"Time", "31 December 2026 15:04 UTC"}, "address": {"IP", "203.0.113.7"},
	"until": {"Until", "31 December 2026"}, "webhook": {"URL", "https://example.com/hook"},
}

var placeholder = regexp.MustCompile(`\{[^{}\s]*\}`)

// Usual are the texts that come with Wardreeve, in English.
func Usual() []MailText { return slices.Clone(texts) }

func known(name string) (MailText, bool) {
	i := slices.IndexFunc(texts, func(t MailText) bool { return t.Name == name })
	if i < 0 {
		return MailText{}, false
	}
	return texts[i], true
}

// fill puts the values in. A line whose value is empty is left out, such as an address that nobody knows. Values
// are put in once, so one that looks like {link} stays what it is, and none can begin a line or a header.
func fill(s string, vars map[string]string) (out string, err error) {
	var lines []string
	for line := range strings.SplitSeq(s, "\n") {
		drop := false
		line = placeholder.ReplaceAllStringFunc(line, func(p string) string {
			v, ok := vars[values[p[1:len(p)-1]].key]
			if !ok && p != "{address}" {
				err = fmt.Errorf("no value for %s", p)
			}
			drop = drop || v == ""
			return strings.Map(func(r rune) rune {
				if unicode.IsControl(r) {
					return ' '
				}
				return r
			}, v)
		})
		if !drop {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n"), err
}

// Render fills a text.
func Render(kind, to string, t MailText, vars map[string]string) (Message, error) {
	subject, err := fill(t.Subject, vars)
	if err != nil {
		return Message{}, err
	}
	body, err := fill(t.Body, vars)
	return Message{kind, to, subject, body}, err
}

// Texts lists what the organization's messages say.
// With a language, it lists what somebody who reads it gets, and otherwise the texts for all languages.
func Texts(ctx context.Context, tx *db.Tx, lang string) ([]MailText, error) {
	if lang != "" && !i18n.Known(lang) {
		return nil, authz.Invalid{Msg: "the language is not one that Wardreeve has"}
	}
	own, err := db.All[struct{ Name, Subject, Body, Language string }](ctx, tx, `SELECT name, subject, body, language FROM mail_texts WHERE tenant_id = $1 AND language IN ('', $2) ORDER BY language`, tx.Tenant, lang)
	if err != nil {
		return nil, err
	}
	examples := map[string]string{}
	for _, v := range values {
		examples[v.key] = v.example
	}
	out := slices.Clone(texts)
	for i := range out {
		t := &out[i]
		*t = t.in(lang)
		for _, o := range own { // the one for this language comes last
			if o.Name == t.Name {
				t.Subject, t.Body, t.Own, t.Language = o.Subject, o.Body, true, o.Language
			}
		}
		if t.Example, err = fill(t.Body, examples); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// in is the text in a language.
func (t MailText) in(lang string) MailText {
	t.Language = "en"
	if lang != "" {
		t.Language = lang
	}
	if t.Subject != "" {
		t.Subject = i18n.T(lang, t.Subject)
	}
	t.Body = i18n.T(lang, t.Body)
	return t
}

// SetText stores what an organization writes, for one language or for all. Without subject and body the text that
// comes with Wardreeve is back.
func SetText(ctx context.Context, tx *db.Tx, name, lang, subject, body string) error {
	t, ok := known(name)
	if !ok {
		return db.ErrNotFound
	}
	bad := func(format string, args ...any) error { return authz.Invalid{Msg: fmt.Sprintf(format, args...)} }
	subject, body = strings.TrimSpace(subject), strings.TrimSpace(strings.ReplaceAll(body, "\r\n", "\n"))
	if lang != "" && !i18n.Known(lang) {
		return bad("the language is not one that Wardreeve has")
	}
	target, data := "tenant:"+tx.Tenant.String(), map[string]any{"name": name}
	if lang != "" {
		data["language"] = lang
	}
	if subject == "" && body == "" {
		if _, err := tx.Exec(ctx, `DELETE FROM mail_texts WHERE tenant_id = $1 AND name = $2 AND language = $3`, tx.Tenant, name, lang); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{Type: "mail_text.removed", Target: target, Data: data})
	}
	sms, both := t.Subject == "", subject+"\n"+body
	switch {
	case body == "" || sms != (subject == ""):
		return bad("a mail has a subject and a body, and a text message only a body")
	case utf8.RuneCountInString(subject) > 200 || utf8.RuneCountInString(body) > 4000 || sms && utf8.RuneCountInString(body) > 140:
		return bad("the text is too long: 200 characters for the subject, 4000 for the body, 140 for a text message")
	case strings.ContainsFunc(subject, unicode.IsControl) || strings.ContainsFunc(body, func(r rune) bool { return r != '\n' && unicode.IsControl(r) }):
		return bad("the text has characters that do not belong into a mail")
	case strings.Contains(both, "://") || strings.Contains(strings.ToLower(both), "www."):
		return bad("addresses of web pages cannot be written into the text: only {link} leads somewhere, so that nobody else can be written to in your name with a link of their own")
	}
	used := placeholder.FindAllString(both, -1)
	for _, p := range used {
		if !slices.Contains(t.Values, p[1:len(p)-1]) {
			return bad("%s means nothing in this text; there are {%s}", p, strings.Join(t.Values, "}, {"))
		}
	}
	for _, n := range t.Needs {
		if !strings.Contains(body, "{"+n+"}") {
			return bad("the body must contain {%s}", n)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mail_texts (tenant_id, name, subject, body, language) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (tenant_id, name, language) DO UPDATE SET subject = $3, body = $4, updated_at = now()`, tx.Tenant, name, subject, body, lang); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "mail_text.changed", Target: target, Data: data})
}

// Queue stores a message in the caller's transaction. A background job delivers it. lang is the language of whoever
// reads it, or empty if nobody knows: then it is that of the organization.
func Queue(ctx context.Context, tx *db.Tx, box *secret.Box, kind, to, lang, name string, vars map[string]string) error {
	if kind == "sms" {
		name = "sms_" + name
	}
	t, ok := known(name)
	if !ok {
		return fmt.Errorf("no text %q", name)
	}
	var set tenant.Settings
	if err := tx.QueryRow(ctx, `SELECT settings FROM tenants WHERE id = $1`, tx.Tenant).Scan(&set); err != nil {
		return err
	}
	lang = set.Language(lang)
	t = t.in(lang)
	usual := t
	if err := tx.QueryRow(ctx, `SELECT subject, body FROM mail_texts WHERE tenant_id = $1 AND name = $2 AND language IN ('', $3) ORDER BY language DESC LIMIT 1`, tx.Tenant, name, lang).Scan(&t.Subject, &t.Body); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	vars = maps.Clone(vars)
	for _, k := range []string{"Text", "Valid"} { // these are sentences of ours
		if vars[k] != "" {
			vars[k] = i18n.Say(lang, vars[k])
		}
	}
	if i18n.Of(lang).Dir == "rtl" {
		for _, k := range []string{"Tenant", "Username", "Time", "IP", "Until"} { // not what has to be copied or opened
			if vars[k] != "" {
				vars[k] = "\u2068" + vars[k] + "\u2069"
			}
		}
	}
	m, err := Render(kind, to, t, vars)
	if err != nil && t.Body != usual.Body { // written for another version: a sign-in must not fail for it
		m, err = Render(kind, to, usual, vars)
	}
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(m)
	id := uuid.New()
	sealed, err := box.Seal(ctx, "outbox", tx.Tenant, id.String(), raw)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO outbox (tenant_id, id, kind, target, payload) VALUES ($1,$2,$3,'',$4)`, tx.Tenant, id, kind, map[string]string{"sealed": base64.StdEncoding.EncodeToString(sealed)})
	return err
}

// Unseal reads a queued message.
func Unseal(ctx context.Context, box *secret.Box, tenant, id uuid.UUID, payload []byte) (m Message, err error) {
	var p struct{ Sealed []byte }
	if err = json.Unmarshal(payload, &p); err != nil {
		return m, err
	}
	raw, err := box.Open(ctx, "outbox", tenant, id.String(), p.Sealed)
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(raw, &m)
}

// Sender delivers one message.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// SMTP sends email over TLS. URL form: smtps://user:password@host:465 or smtp://user:password@host:587
// (STARTTLS required). Only smtp://localhost may be unencrypted.
type SMTP struct {
	URL   *url.URL
	From  string
	Roots *x509.CertPool // nil: the system's
}

func (s SMTP) Send(ctx context.Context, m Message) error {
	host := s.URL.Hostname()
	port := s.URL.Port()
	if port == "" {
		port = map[string]string{"smtps": "465", "smtp": "587"}[s.URL.Scheme]
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	conf := &tls.Config{ServerName: host, RootCAs: s.Roots, MinVersion: tls.VersionTLS12}
	if s.URL.Scheme == "smtps" {
		conn = tls.Client(conn, conf)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	local := host == "localhost" || host == "127.0.0.1"
	if s.URL.Scheme != "smtps" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(conf); err != nil {
				return err
			}
		} else if !local {
			return errors.New("the mail server does not offer STARTTLS")
		}
	}
	if s.URL.User != nil {
		pw, _ := s.URL.User.Password()
		if err := c.Auth(smtp.PlainAuth("", s.URL.User.Username(), pw, host)); err != nil {
			return err
		}
	}
	if err := c.Mail(s.From); err != nil {
		return err
	}
	if err := c.Rcpt(m.To); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(s.Format(m)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	c.Quit() // the server has taken the message: an error now is no reason to send it again
	return nil
}

// Format renders the message as RFC 5322 text.
func (s SMTP) Format(m Message) []byte {
	_, host, _ := strings.Cut(strings.TrimSuffix(s.From, ">"), "@")
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\nAuto-Submitted: auto-generated\r\n\r\n",
		s.From, m.To, mime.QEncoding.Encode("utf-8", m.Subject), time.Now().Format(time.RFC1123Z), uuid.NewString(), host)
	q := quotedprintable.NewWriter(&b)
	q.Write([]byte(strings.ReplaceAll(m.Body, "\n", "\r\n")))
	q.Close()
	return b.Bytes()
}

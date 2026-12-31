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
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/url"
	"strings"
	"text/template"
	"time"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/google/uuid"
)

// Message is one text for one recipient. Kind is "email" or "sms".
type Message struct {
	Kind    string `json:"kind"`
	To      string `json:"to"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

// Texts by name: first line subject, rest body. {{.Tenant}} is always available.
var texts = map[string]string{
	"code":          "Your code: {{.Code}}\nYour sign-in code for {{.Tenant}} is\n\n    {{.Code}}\n\nIt works once, for 10 minutes. Nobody from {{.Tenant}} will ask you for it.\nIf you did not try to sign in, you can ignore this message.",
	"invite":        "Your account at {{.Tenant}}\nAn account was created for you at {{.Tenant}}. Your username is {{.Username}}.\n\nOpen this link to choose how you sign in:\n\n    {{.Link}}\n\nIt works once, for {{.Valid}}.",
	"recover":       "Regain access to {{.Tenant}}\nSomeone, hopefully you, asked to regain access to the account {{.Username}} at {{.Tenant}}.\n\n    {{.Link}}\n\nThe link works once, for {{.Valid}}. If this was not you, ignore this message: nothing has changed.",
	"verify":        "Confirm your email address\nOpen this link to confirm this address for your account at {{.Tenant}}:\n\n    {{.Link}}\n\nIt works once, for {{.Valid}}. If you did not ask for this, ignore this message.",
	"signup":        "Finish your registration at {{.Tenant}}\nOpen this link to create your account at {{.Tenant}}:\n\n    {{.Link}}\n\nIt works once, for {{.Valid}}. If this was not you, ignore this message: no account exists yet.",
	"signup_exists": "You already have an account at {{.Tenant}}\nSomeone, hopefully you, tried to register with this address at {{.Tenant}}. You already have an account; your username is {{.Username}}.\n\nIf you forgot your password, choose \"Forgot password\" on the sign-in page. If this was not you, ignore this message.",
	"notice":        "Security notice from {{.Tenant}}\n{{.Text}}\n\nAccount: {{.Username}}\nTime: {{.Time}}\n{{if .IP}}Address: {{.IP}}\n{{end}}\nIf this was not you, end all sessions and change your password on your account page now, or contact your administrator.",
	"unused":        "Your account at {{.Tenant}} will be suspended\nYour account {{.Username}} at {{.Tenant}} has not been used for a long time. It will be suspended after {{.Until}}.\n\nTo keep it, sign in once before then. If you do not need it any more, you need not do anything.",
	"deleted":       "Your account at {{.Tenant}} was deleted\nYour account {{.Username}} at {{.Tenant}} was deleted, as asked for on its account page at {{.Time}}.\n\nIf this was not you, contact the administrators of {{.Tenant}}.",
	"webhook":       "A webhook of {{.Tenant}} does not work\nThe webhook {{.URL}} of {{.Tenant}} needs attention.\n\n{{.Text}}\n\nLook at its deliveries in the console, under Webhooks. What it missed can be sent again from there for 30 days.",
	"approval":      "Access request at {{.Tenant}}\n{{.Text}}\n\nReview it on the console:\n\n    {{.Link}}",
}

var templates = func() map[string]*template.Template {
	m := map[string]*template.Template{}
	for name, t := range texts {
		m[name] = template.Must(template.New(name).Option("missingkey=error").Parse(t))
	}
	return m
}()

// Render fills a text. Values cannot start a new header or line in the subject.
func Render(kind, to, name string, vars map[string]string) (Message, error) {
	clean := map[string]string{"IP": ""}
	for k, v := range vars {
		clean[k] = strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f {
				return ' '
			}
			return r
		}, v)
	}
	var b bytes.Buffer
	t, ok := templates[name]
	if !ok {
		return Message{}, fmt.Errorf("no text %q", name)
	}
	if err := t.Execute(&b, clean); err != nil {
		return Message{}, err
	}
	subject, body, _ := strings.Cut(b.String(), "\n")
	return Message{kind, to, subject, body}, nil
}

// Queue stores a message in the caller's transaction. A background job delivers it.
func Queue(ctx context.Context, tx *db.Tx, box *secret.Box, kind, to, name string, vars map[string]string) error {
	m, err := Render(kind, to, name, vars)
	if err != nil {
		return err
	}
	if kind == "sms" {
		m.Body = m.Subject // short: only the first line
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
	return c.Quit()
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

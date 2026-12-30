package authn

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/mail"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/google/uuid"
)

// Issue makes a token that works once.
func Issue(ctx context.Context, tx *db.Tx, purpose string, user uuid.UUID, data any, life time.Duration) (string, error) {
	token := secret.Token()
	var who *uuid.UUID
	if user != uuid.Nil {
		who = &user
	}
	_, err := tx.Exec(ctx, `INSERT INTO one_time_tokens (tenant_id, hash, purpose, user_id, data, expires_at) VALUES ($1,$2,$3,$4,$5,$6)`, tx.Tenant, secret.Hash(token), purpose, who, data, time.Now().Add(life))
	return token, err
}

// Ticket is what a one-time token stands for.
type Ticket struct {
	Purpose string
	UserID  *uuid.UUID
	Data    json.RawMessage
}

// Redeem uses up a token. Of any number of parallel attempts exactly one gets the row.
func Redeem(ctx context.Context, tx *db.Tx, token string) (Ticket, error) {
	t, err := db.One[Ticket](ctx, tx, `UPDATE one_time_tokens SET consumed_at = now() WHERE tenant_id = $1 AND hash = $2 AND consumed_at IS NULL AND expires_at > now() RETURNING purpose, user_id, data`,
		tx.Tenant, secret.Hash(token))
	if err == db.ErrNotFound {
		err = authz.Invalid{Msg: "This link has expired or was already used."}
	}
	return t, err
}

// address is where a link leads: to the page of the application that the person came from, or of the
// tenant's main application, or to ours.
func address(ctx context.Context, tx *db.Tx, site Site, client, token string) (string, error) {
	own, err := db.Column[string](ctx, tx, `SELECT coalesce(c.settings->>'link_uri', '') FROM clients c JOIN tenants t ON t.id = c.tenant_id
		WHERE c.tenant_id = $1 AND c.enabled AND c.id = coalesce(nullif($2, ''), t.settings->'login'->>'application')`, tx.Tenant, client)
	if err != nil {
		return "", err
	}
	if len(own) == 0 || own[0] == "" {
		return site.Base + "/link?token=" + token, nil
	}
	sep := "?"
	if strings.Contains(own[0], "?") {
		sep = "&"
	}
	return own[0] + sep + "token=" + token, nil
}

func (s *Service) link(ctx context.Context, tx *db.Tx, site Site, client, to, text, token, username, valid string) error {
	at, err := address(ctx, tx, site, client, token)
	if err != nil {
		return err
	}
	return mail.Queue(ctx, tx, s.Box, "email", to, text, map[string]string{"Tenant": site.Name, "Username": username, "Link": at, "Valid": valid})
}

// Invite sends an invitation, or returns its link when the user has no address. An administrator
// uses the same to recover someone who lost everything; the caller has checked MayControl.
func (s *Service) Invite(ctx context.Context, tx *db.Tx, site Site, user directory.User) (string, error) {
	purpose, text := "invite", "invite"
	if user.Status == "active" {
		purpose, text = "recover", "recover"
	}
	if user.Kind != "human" || user.Status == "suspended" {
		return "", authz.Invalid{Msg: "only an invited or active person can get a link"}
	}
	token, err := Issue(ctx, tx, purpose, user.ID, struct{}{}, 72*time.Hour)
	if err != nil {
		return "", err
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "user." + purpose + "_link", Target: "user:" + user.ID.String()}); err != nil {
		return "", err
	}
	if user.Email == nil {
		return address(ctx, tx, site, "", token)
	}
	return "", s.link(ctx, tx, site, "", *user.Email, text, token, user.Username, "3 days")
}

// Recover sends a recovery link if login belongs to someone with a verified address. The caller
// learns nothing about that. client is the application that the person was going to.
func (s *Service) Recover(ctx context.Context, t uuid.UUID, site Site, login, client string) error {
	if err := reserve(ctx, s.DB, t, "send:"+network(audit.IP(ctx)), 20); err != nil {
		return err
	}
	if err := reserve(ctx, s.DB, t, "send:"+strings.ToLower(strings.TrimSpace(login)), 3); err != nil {
		return err
	}
	return s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
		user, err := directory.FindLogin(ctx, tx, login)
		if err == db.ErrNotFound || err == nil && (user.Status != "active" || user.Email == nil || !user.EmailVerified) {
			return nil
		}
		if err != nil {
			return err
		}
		token, err := Issue(ctx, tx, "recover", user.ID, origin{client}, time.Hour)
		if err != nil {
			return err
		}
		if err := audit.Record(ctx, tx, audit.Event{Type: "login.recovery_requested", Target: "user:" + user.ID.String()}); err != nil {
			return err
		}
		return s.link(ctx, tx, site, client, *user.Email, "recover", token, user.Username, "1 hour")
	})
}

// VerifyEmail sends a link that confirms the user's present address. client is the application where they ask for it, if any.
func (s *Service) VerifyEmail(ctx context.Context, tx *db.Tx, site Site, user directory.User, client string) error {
	if user.Email == nil || user.EmailVerified {
		return authz.Invalid{Msg: "There is no address to confirm."}
	}
	token, err := Issue(ctx, tx, "verify", user.ID, map[string]string{"email": *user.Email}, 24*time.Hour)
	if err != nil {
		return err
	}
	return s.link(ctx, tx, site, client, *user.Email, "verify", token, user.Username, "24 hours")
}

type signup struct{ Username, Email, Name, Hash, Client string }

// origin remembers the application that somebody came from until they open the link.
type origin struct{ Client string }

// Home is where people go on after a link: where the application begins a sign-in, or its home page.
// Without an application it is the tenant's main one. Both addresses were registered by an administrator.
// The link can be opened in another browser, so the interrupted request itself is of no use there.
func Home(ctx context.Context, tx *db.Tx, client string) (string, error) {
	to, err := db.Column[string](ctx, tx, `SELECT coalesce(nullif(c.settings->>'initiate_login_uri', ''), c.settings->>'client_uri', '') FROM clients c JOIN tenants t ON t.id = c.tenant_id
		WHERE c.tenant_id = $1 AND c.enabled AND c.id = coalesce(nullif($2, ''), t.settings->'login'->>'application')`, tx.Tenant, client)
	if err != nil || len(to) == 0 {
		return "", err
	}
	return to[0], nil
}

// SignUp registers a new person once they open the link sent to their address. The answer is the
// same whether or not the address is known.
func (s *Service) SignUp(ctx context.Context, t uuid.UUID, site Site, username, email, name, password, client string) error {
	if _, err := directory.Key(username); err != nil {
		return err
	}
	if _, err := directory.EmailKey(email); err != nil {
		return err
	}
	if strings.Contains(username, "@") && !strings.EqualFold(username, email) {
		return authz.Invalid{Msg: "Choose a username without @, or use your own address."}
	}
	if err := reserve(ctx, s.DB, t, "send:"+network(audit.IP(ctx)), 20); err != nil {
		return err
	}
	if err := reserve(ctx, s.DB, t, "send:"+strings.ToLower(email), 3); err != nil {
		return err
	}
	hash, err := s.Hash.Hash(ctx, password)
	if err != nil {
		return err
	}
	return s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
		ten, err := tenant.Get(ctx, tx)
		if err != nil {
			return err
		}
		if !ten.Settings.Login.SignUp {
			return authz.Invalid{Msg: "Registration is closed."}
		}
		if err := CheckPassword(password, MinPassword(ten.Settings, Factors{}), username, name, ten.Name, ten.Slug); err != nil {
			return err
		}
		if u, err := directory.FindEmail(ctx, tx, email); err == nil {
			return mail.Queue(ctx, tx, s.Box, "email", *u.Email, "signup_exists", map[string]string{"Tenant": ten.Name, "Username": u.Username})
		} else if err != db.ErrNotFound {
			return err
		}
		token, err := Issue(ctx, tx, "signup", uuid.Nil, signup{username, email, name, hash, client}, 24*time.Hour)
		if err != nil {
			return err
		}
		return s.link(ctx, tx, site, client, email, "signup", token, username, "24 hours")
	})
}

// PeekLink tells what a link is for without using it up. Mail scanners open links, so only a
// button on the page redeems.
func PeekLink(ctx context.Context, tx *db.Tx, token string) (string, error) {
	p, err := db.Column[string](ctx, tx, `SELECT purpose FROM one_time_tokens WHERE tenant_id = $1 AND hash = $2 AND consumed_at IS NULL AND expires_at > now()`, tx.Tenant, secret.Hash(token))
	if err != nil {
		return "", err
	}
	if len(p) == 0 {
		return "", authz.Invalid{Msg: "This link has expired or was already used."}
	}
	return p[0], nil
}

// OpenLink redeems a link. For an invitation, recovery or registration it returns a flow to go on with,
// and a text that says what was done, if anything was. in describes the flow as far as the caller knows it.
func (s *Service) OpenLink(ctx context.Context, t uuid.UUID, token string, in Flow) (flow, done string, err error) {
	err = s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
		k, err := Redeem(ctx, tx, token)
		if err != nil {
			return err
		}
		switch k.Purpose {
		case "invite", "recover":
			f := in
			f.Kind, f.User, f.Fixed = k.Purpose, *k.UserID, true
			f.add(1, "email")
			var from origin
			if err := json.Unmarshal(k.Data, &from); err != nil {
				return err
			}
			if f.ReturnTo, err = Home(ctx, tx, from.Client); err != nil {
				return err
			}
			flow, err = s.Begin(ctx, tx, f)
			return err
		case "verify":
			var d struct{ Email string }
			if err := json.Unmarshal(k.Data, &d); err != nil {
				return err
			}
			c, err := tx.Exec(ctx, `UPDATE users SET email_verified = true WHERE tenant_id = $1 AND id = $2 AND email = $3`, tx.Tenant, *k.UserID, d.Email)
			if err != nil {
				return err
			}
			if c.RowsAffected() == 0 {
				return authz.Invalid{Msg: "The address of the account has changed since."}
			}
			done = "Your email address is confirmed."
			return audit.Record(ctx, tx, audit.Event{Type: "user.email_verified", Actor: "user:" + k.UserID.String(), Target: "user:" + k.UserID.String()})
		case "signup":
			var d signup
			if err := json.Unmarshal(k.Data, &d); err != nil {
				return err
			}
			u, err := s.Dir.CreateUser(ctx, tx, directory.User{Username: d.Username, Email: &d.Email, EmailVerified: true, Name: d.Name})
			if err != nil {
				return err
			}
			if err := StoreHash(ctx, tx, u.ID, d.Hash, false); err != nil {
				return err
			}
			f := in
			f.Kind, f.Hint = "login", u.Username
			if f.ReturnTo, err = Home(ctx, tx, d.Client); err != nil {
				return err
			}
			done = "Your account is ready. You can sign in now."
			flow, err = s.Begin(ctx, tx, f)
			return err
		}
		return authz.Invalid{Msg: "This link cannot be used here."}
	})
	return flow, done, err
}

// ResetFactors removes every second factor and passkey, for someone who lost them, and ends all
// sessions. The caller has checked MayControl and the person's identity.
func (s *Service) ResetFactors(ctx context.Context, tx *db.Tx, user directory.User) error {
	for _, q := range []string{`DELETE FROM passkeys WHERE tenant_id = $1 AND user_id = $2`, `DELETE FROM totps WHERE tenant_id = $1 AND user_id = $2`, `DELETE FROM recovery_codes WHERE tenant_id = $1 AND user_id = $2`} {
		if _, err := tx.Exec(ctx, q, tx.Tenant, user.ID); err != nil {
			return err
		}
	}
	if err := session.EndUser(ctx, tx, user.ID, "factors_reset", uuid.Nil, true); err != nil {
		return err
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "credential.factors_reset", Target: "user:" + user.ID.String()}); err != nil {
		return err
	}
	return s.Notify(ctx, tx, user, "An administrator removed the passkeys and second factors of your account.")
}

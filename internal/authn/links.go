package authn

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/i18n"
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
	if errors.Is(err, db.ErrNotFound) {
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

func (s *Service) link(ctx context.Context, tx *db.Tx, site Site, client, to, lang, text, token, username, valid string) error {
	at, err := address(ctx, tx, site, client, token)
	if err != nil {
		return err
	}
	return mail.Queue(ctx, tx, s.Box, "email", to, lang, text, map[string]string{"Tenant": site.Name, "Username": username, "Link": at, "Valid": valid})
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
	return "", s.link(ctx, tx, site, "", *user.Email, user.Language, text, token, user.Username, "3 days")
}

// Recover sends a recovery link if login belongs to someone with a verified address. The caller
// learns nothing about that. client is the application that the person was going to.
func (s *Service) Recover(ctx context.Context, t uuid.UUID, site Site, login, client string) error {
	if err := reserve(ctx, s.DB, t, "send:"+network(audit.IP(ctx)), 20); err != nil {
		return err
	}
	if err := reserve(ctx, s.DB, t, sending(login), 3); err != nil {
		return err
	}
	return s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
		user, err := directory.FindLogin(ctx, tx, login)
		if errors.Is(err, db.ErrNotFound) || err == nil && (user.Status != "active" || user.Email == nil || !user.EmailVerified) {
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
		return s.link(ctx, tx, site, client, *user.Email, user.Reads(ctx), "recover", token, user.Username, "1 hour")
	})
}

// proof is an address that somebody has to show is theirs. For a new one, From is what the account had when they
// asked for it.
type proof struct {
	Email string
	New   bool
	From  string
}

// RoomForMail counts a message that a signed-in person has sent to an address of their choice.
func (s *Service) RoomForMail(ctx context.Context, t, user uuid.UUID, email string) error {
	return errors.Join(reserve(ctx, s.DB, t, "send:"+user.String(), 5), reserve(ctx, s.DB, t, sending(email), 3))
}

// sending counts messages to somebody, however their name is written.
func sending(login string) string { return "send:" + sameName(login) }

// sameName is one spelling for all that FindLogin takes for the same name.
func sameName(login string) string {
	login = strings.TrimSpace(login)
	if k, err := directory.EmailKey(login); err == nil {
		return k
	}
	if k, err := directory.Key(login); err == nil {
		return k
	}
	return strings.ToLower(login)
}

// VerifyEmail sends a link that confirms the address that the user is changing to, or else the present one.
// client is the application where they ask for it, if any.
func (s *Service) VerifyEmail(ctx context.Context, tx *db.Tx, site Site, user directory.User, client string) error {
	p, err := waiting(ctx, tx, user.ID)
	if err != nil {
		return err
	}
	if p == nil {
		if user.Email == nil || user.EmailVerified {
			return authz.Invalid{Msg: "There is no address to confirm."}
		}
		p = &proof{Email: *user.Email}
	}
	return s.prove(ctx, tx, site, user, client, *p)
}

// ChangeEmail gives an account a new address once somebody opened the link that is sent there. Until then the old
// one stays: a mistake in the new one must not cost the way back in, and nobody can occupy an address of others.
// Whether somebody else has it is told only to whoever opens the link.
func (s *Service) ChangeEmail(ctx context.Context, tx *db.Tx, site Site, user directory.User, client, email string) error {
	key, err := directory.EmailKey(email)
	if err != nil {
		return err
	}
	p := proof{Email: email, New: true}
	if user.Email != nil {
		if p.From = *user.Email; user.EmailVerified {
			if have, _ := directory.EmailKey(*user.Email); have == key {
				return authz.Invalid{Msg: "This is already your address."}
			}
		}
	}
	if err := s.Notify(ctx, tx, user, "The email address of your account is being changed to "+email+"."); err != nil {
		return err
	}
	return s.prove(ctx, tx, site, user, client, p)
}

func (s *Service) prove(ctx context.Context, tx *db.Tx, site Site, user directory.User, client string, p proof) error {
	if err := voidLinks(ctx, tx, user.ID, "verify"); err != nil { // the last one counts
		return err
	}
	token, err := Issue(ctx, tx, "verify", user.ID, p, 24*time.Hour)
	if err != nil {
		return err
	}
	name := user.Username
	if strings.Contains(name, "/") || strings.HasPrefix(name, "www.") { // it may go to a stranger, who is not to find a link of somebody else in it
		name = "…"
	}
	return s.link(ctx, tx, site, client, p.Email, user.Reads(ctx), "verify", token, name, "24 hours")
}

// proved ends what prove began.
func (s *Service) proved(ctx context.Context, tx *db.Tx, id uuid.UUID, p proof) error {
	u, err := directory.GetUser(ctx, tx, id)
	if err != nil {
		return err
	}
	have := ""
	if u.Email != nil {
		have = *u.Email
	}
	if p.New && have != p.From || !p.New && have != p.Email {
		return authz.Invalid{Msg: "The address of the account has changed since."}
	}
	if p.New {
		if err := s.Notify(ctx, tx, u, "The email address of your account was changed to "+p.Email+"."); err != nil {
			return err
		}
	}
	u.Email, u.EmailVerified = &p.Email, true
	if _, err := s.Dir.UpdateUser(authz.AsSystem(audit.WithOrigin(ctx, "user:"+id.String(), audit.IP(ctx), audit.Agent(ctx))), tx, u); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "user.email_verified", Actor: "user:" + id.String(), Target: "user:" + id.String()})
}

// waiting is the new address that somebody has not confirmed yet.
func waiting(ctx context.Context, tx *db.Tx, user uuid.UUID) (*proof, error) {
	raw, err := db.Column[json.RawMessage](ctx, tx, `SELECT data FROM one_time_tokens WHERE tenant_id = $1 AND user_id = $2 AND purpose = 'verify' AND consumed_at IS NULL AND expires_at > now() ORDER BY expires_at DESC LIMIT 1`, tx.Tenant, user)
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	p := new(proof)
	if err := json.Unmarshal(raw[0], p); err != nil || !p.New {
		return nil, err
	}
	return p, nil
}

// PendingEmail is the same for others, or empty.
func PendingEmail(ctx context.Context, tx *db.Tx, user uuid.UUID) (string, error) {
	p, err := waiting(ctx, tx, user)
	if err != nil || p == nil {
		return "", err
	}
	return p.Email, nil
}

// voidLinks makes links of some kinds that were sent to somebody worthless.
func voidLinks(ctx context.Context, tx *db.Tx, user uuid.UUID, purposes ...string) error {
	_, err := tx.Exec(ctx, `UPDATE one_time_tokens SET consumed_at = now() WHERE tenant_id = $1 AND user_id = $2 AND purpose = ANY($3) AND consumed_at IS NULL`, tx.Tenant, user, purposes)
	return err
}

type signup struct{ Username, Email, Name, Hash, Client, Language string }

// origin remembers the application that somebody came from until they open the link.
type origin struct{ Client string }

// Home is where people go on after a link: where the application begins a sign-in, or its home page.
// Without an application it is the tenant's main one, and so it is after one that describes itself (its ID
// is an address): nobody here chose where that leads. Other addresses were registered by an administrator.
// The link can be opened in another browser, so the interrupted request itself is of no use there.
func Home(ctx context.Context, tx *db.Tx, client string) (string, error) {
	if strings.Contains(client, "://") {
		client = ""
	}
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
	if err := reserve(ctx, s.DB, t, sending(email), 3); err != nil {
		return err
	}
	var ten tenant.Tenant
	if err := s.DB.InTenant(ctx, t, func(tx *db.Tx) (err error) { ten, err = tenant.Get(ctx, tx); return err }); err != nil {
		return err
	}
	if !ten.Settings.Login.SignUp {
		return authz.Invalid{Msg: "Registration is closed."}
	}
	hash := ""
	if !ten.Settings.Login.NoPassword { // otherwise there is nothing to use one for
		words := append([]string{username, name, ten.Name, ten.Slug}, ten.Settings.Password.Blocked...)
		if err := CheckPassword(password, MinPassword(ten.Settings, Factors{}), words...); err != nil {
			return err
		}
		if err := s.CheckBreached(ctx, password); err != nil {
			return err
		}
		var err error
		if hash, err = s.Hash.Hash(ctx, t, password); err != nil {
			return err
		}
	}
	return s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
		if u, err := directory.FindEmail(ctx, tx, email); err == nil {
			return mail.Queue(ctx, tx, s.Box, "email", *u.Email, u.Reads(ctx), "signup_exists", map[string]string{"Tenant": ten.Name, "Username": u.Username})
		} else if !errors.Is(err, db.ErrNotFound) {
			return err
		}
		token, err := Issue(ctx, tx, "signup", uuid.Nil, signup{username, email, name, hash, client, i18n.From(ctx)}, 24*time.Hour)
		if err != nil {
			return err
		}
		return s.link(ctx, tx, site, client, email, i18n.From(ctx), "signup", token, username, "24 hours")
	})
}

// PeekLink tells what a link is for, and for whose account if there is one, without using it up. Mail scanners
// open links, so only a button on the page redeems.
func PeekLink(ctx context.Context, tx *db.Tx, token string) (purpose, username string, err error) {
	p, err := db.One[struct{ Purpose, Username string }](ctx, tx, `SELECT purpose, coalesce(u.username, '') AS username FROM one_time_tokens t LEFT JOIN users u ON u.tenant_id = t.tenant_id AND u.id = t.user_id
		WHERE t.tenant_id = $1 AND t.hash = $2 AND t.consumed_at IS NULL AND t.expires_at > now()`, tx.Tenant, secret.Hash(token))
	if errors.Is(err, db.ErrNotFound) {
		err = authz.Invalid{Msg: "This link has expired or was already used."}
	}
	return p.Purpose, p.Username, err
}

// OpenLink redeems a link. For an invitation, recovery or registration it returns a flow to go on with,
// and a text that says what was done, if anything was. in describes the flow as far as the caller knows it.
func (s *Service) OpenLink(ctx context.Context, t uuid.UUID, token string, in Flow) (flow, done string, err error) {
	err = s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
		purpose, _, err := PeekLink(ctx, tx, token)
		if err != nil {
			return err
		}
		if purpose == "signup" {
			flow, done, err = s.openSignUp(ctx, tx, token, in)
			return err
		}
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
			var p proof
			if err := json.Unmarshal(k.Data, &p); err != nil {
				return err
			}
			done = "Your email address is confirmed."
			return s.proved(ctx, tx, *k.UserID, p)
		}
		return authz.Invalid{Msg: "This link cannot be used here."}
	})
	return flow, done, err
}

// openSignUp begins the sign-in that finishes a registration. The account is made when the password that was
// chosen is typed there, and not before: whoever has the mailbox may not be who registered with its address,
// and would open an account for a stranger who knows the password. Until then the link keeps working.
// Where nobody uses passwords there is none to misuse, and the person goes on to make a passkey.
func (s *Service) openSignUp(ctx context.Context, tx *db.Tx, token string, f Flow) (flow, done string, err error) {
	d, err := pending(ctx, tx, secret.Hash(token))
	if err != nil {
		return "", "", err
	}
	// Said here, to whoever reads the mail. At the sign-in the name would mean the account that has it, and the password would only be wrong.
	key, _ := directory.Key(d.Username)
	if n, err := db.Column[int](ctx, tx, `SELECT 1 FROM users WHERE tenant_id = $1 AND username_key = $2`, tx.Tenant, key); err != nil {
		return "", "", err
	} else if len(n) > 0 {
		return "", "", directory.ErrTaken
	}
	t, err := tenant.Get(ctx, tx)
	if err != nil {
		return "", "", err
	}
	f.Kind, f.Hint, f.SignUp = "login", d.Username, secret.Hash(token)
	if f.ReturnTo, err = Home(ctx, tx, d.Client); err != nil {
		return "", "", err
	}
	done = "Your address is confirmed. Sign in with the password you chose, and your account is ready."
	if t.Settings.Login.NoPassword {
		u, err := s.join(ctx, tx, &f, *d)
		if err != nil {
			return "", "", err
		}
		f.Kind, f.User, f.Fixed, done = "invite", u.ID, true, "Your account is ready. Choose how to sign in to it."
		f.add(1, "email")
	}
	flow, err = s.Begin(ctx, tx, f)
	return flow, done, err
}

// pending is the registration behind a link that has not been finished yet.
func pending(ctx context.Context, tx *db.Tx, hash []byte) (*signup, error) {
	k, err := db.One[Ticket](ctx, tx, `SELECT purpose, user_id, data FROM one_time_tokens WHERE tenant_id = $1 AND hash = $2 AND purpose = 'signup' AND consumed_at IS NULL AND expires_at > now()`, tx.Tenant, hash)
	if errors.Is(err, db.ErrNotFound) {
		return nil, authz.Invalid{Msg: "This link has expired or was already used."}
	}
	d := new(signup)
	if err == nil {
		err = json.Unmarshal(k.Data, d)
	}
	return d, err
}

// registered is the registration that a sign-in is about to finish, if login means its account.
func registered(ctx context.Context, tx *db.Tx, f Flow, login string) (*signup, error) {
	if f.SignUp == nil {
		return nil, nil
	}
	d, err := pending(ctx, tx, f.SignUp)
	if errors.As(err, new(authz.Invalid)) {
		return nil, nil // finished or too old: like any other name that is not known
	} else if err != nil {
		return nil, err
	}
	login = strings.TrimSpace(login)
	name, _ := directory.Key(login)
	email, _ := directory.EmailKey(login)
	if n, _ := directory.Key(d.Username); name != "" && n == name {
		return d, nil
	}
	if e, _ := directory.EmailKey(d.Email); email != "" && e == email {
		return d, nil
	}
	return nil, nil
}

// join makes the account of a registration. The link is used up with that, once.
func (s *Service) join(ctx context.Context, tx *db.Tx, f *Flow, d signup) (u directory.User, err error) {
	c, err := tx.Exec(ctx, `UPDATE one_time_tokens SET consumed_at = now() WHERE tenant_id = $1 AND hash = $2 AND consumed_at IS NULL AND expires_at > now()`, tx.Tenant, f.SignUp)
	if err != nil {
		return u, err
	}
	if c.RowsAffected() == 0 {
		return u, ErrFlow
	}
	if t, err := tenant.Get(ctx, tx); err != nil {
		return u, err
	} else if !t.Settings.Login.SignUp {
		return u, authz.Invalid{Msg: "Registration is closed."}
	}
	f.SignUp = nil
	err = tx.Savepoint(ctx, func(tx *db.Tx) (err error) { // a name that was taken meanwhile is an answer, and not a failure
		if u, err = s.Dir.CreateUser(ctx, tx, directory.User{Username: d.Username, Email: &d.Email, EmailVerified: true, Name: d.Name, Language: d.Language}); err != nil || d.Hash == "" {
			return err
		}
		return StoreHash(ctx, tx, u.ID, d.Hash, false)
	})
	return u, err
}

// ResetFactors removes every second factor and passkey, for someone who lost them, and ends all
// sessions. The caller has checked MayControl and the person's identity.
func (s *Service) ResetFactors(ctx context.Context, tx *db.Tx, user directory.User) error {
	for _, q := range []string{`DELETE FROM passkeys WHERE tenant_id = $1 AND user_id = $2`, `DELETE FROM totps WHERE tenant_id = $1 AND user_id = $2`, `DELETE FROM recovery_codes WHERE tenant_id = $1 AND user_id = $2`} {
		if _, err := tx.Exec(ctx, q, tx.Tenant, user.ID); err != nil {
			return err
		}
	}
	if err := session.EndUser(ctx, tx, user.ID, "factors_reset", uuid.Nil); err != nil {
		return err
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "credential.factors_reset", Target: "user:" + user.ID.String()}); err != nil {
		return err
	}
	return s.Notify(ctx, tx, user, "An administrator removed the passkeys and second factors of your account.")
}

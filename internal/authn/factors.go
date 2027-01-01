package authn

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/mail"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
	"rsc.io/qr"
)

// Proven is a person whom something outside Wardreeve has authenticated.
type Proven struct {
	User, Connection uuid.UUID
	Level            int
}

// Service performs authentication for all tenants.
type Service struct {
	// Outside checks a password that Wardreeve does not hold, against the tenant's LDAP directories.
	// It returns nil if none of them accepts it.
	Outside func(ctx context.Context, tenant uuid.UUID, login, password string, count func(entry string) error) (*Proven, error)

	DB   *db.DB
	Box  *secret.Box
	Dir  *directory.Directory
	Hash *Hasher
	SMS  bool // an SMS provider is configured

	Breached *Breached // nil: only the built-in list
}

// Site is the address people see. Passkeys are bound to its host.
type Site struct {
	Origin string // https://id.example.com
	Base   string // https://id.example.com/t/acme
	Host   string // id.example.com
	Name   string

	RP      string   // to which domain passkeys belong, if that is a parent of Host
	Origins []string // where passkeys are asked for, if that is not on our own pages
}

// PasskeyDomain is what browsers call the relying party ID.
func (st Site) PasskeyDomain() string {
	host, _, _ := strings.Cut(st.Host, ":")
	return cmpOr(st.RP, host)
}

// ErrWrong is the one answer to every wrong secret, unknown user or used code.
var ErrWrong = errors.New("That did not match. Check it and try again.")

// Factors is what a user can sign in with.
type Factors struct {
	Password     bool       `json:"password"`
	MustChange   bool       `json:"must_change"`
	PasswordAt   *time.Time `json:"password_changed_at,omitempty"`
	Passkeys     []Passkey  `json:"passkeys"`
	TOTPs        []TOTP     `json:"totps"`
	RecoveryLeft int        `json:"recovery_codes_left"`
	Short        bool       `json:"-"` // the password was accepted only because there was a second factor
}

// Second reports whether the user has a real second factor. A recovery code alone is not one.
func (f Factors) Second() bool { return len(f.Passkeys)+len(f.TOTPs) > 0 }

// KeyID is the ID of a passkey, written as WebAuthn does: base64url. Earlier versions wrote standard base64, which is still read.
type KeyID []byte

func (k KeyID) MarshalText() ([]byte, error) {
	return []byte(base64.RawURLEncoding.EncodeToString(k)), nil
}

func (k *KeyID) UnmarshalText(t []byte) (err error) {
	*k, err = base64.RawURLEncoding.DecodeString(strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(string(t)))
	return err
}

type Passkey struct {
	ID         KeyID      `json:"id"`
	Name       string     `json:"name"`
	Synced     bool       `json:"synced"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type TOTP struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

func GetFactors(ctx context.Context, tx *db.Tx, user uuid.UUID) (f Factors, err error) {
	pw, err := db.All[struct {
		MustChange bool
		ChangedAt  time.Time
		Short      bool
	}](ctx, tx, `SELECT must_change, changed_at, short FROM passwords WHERE tenant_id = $1 AND user_id = $2`, tx.Tenant, user)
	if err != nil {
		return f, err
	}
	if len(pw) > 0 {
		f.Password, f.MustChange, f.PasswordAt, f.Short = true, pw[0].MustChange, &pw[0].ChangedAt, pw[0].Short
	}
	if f.Passkeys, err = db.All[Passkey](ctx, tx, `SELECT id, name, coalesce((credential->'flags'->>'backupEligible')::bool, false) AS synced, created_at, last_used_at
		FROM passkeys WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at`, tx.Tenant, user); err != nil {
		return f, err
	}
	if f.TOTPs, err = db.All[TOTP](ctx, tx, `SELECT id, name, created_at FROM totps WHERE tenant_id = $1 AND user_id = $2 AND confirmed_at IS NOT NULL ORDER BY created_at`, tx.Tenant, user); err != nil {
		return f, err
	}
	err = tx.QueryRow(ctx, `SELECT count(*) FROM recovery_codes WHERE tenant_id = $1 AND user_id = $2 AND consumed_at IS NULL`, tx.Tenant, user).Scan(&f.RecoveryLeft)
	return f, err
}

// Notify tells a user about a security-relevant change (AN-06).
func (s *Service) Notify(ctx context.Context, tx *db.Tx, user directory.User, text string) error {
	if user.Email == nil || !user.EmailVerified {
		return nil
	}
	t, err := tenant.Get(ctx, tx)
	if err != nil {
		return err
	}
	lang := user.Language
	if by := audit.Actor(ctx); by == "" || by == "user:"+user.ID.String() {
		lang = user.Reads(ctx) // and not that of an administrator who did it
	}
	return mail.Queue(ctx, tx, s.Box, "email", *user.Email, lang, "notice", map[string]string{"Tenant": t.Name, "Text": text, "Username": user.Username,
		"Time": time.Now().UTC().Format("2006-01-02 15:04 UTC"), "IP": audit.IP(ctx)})
}

// ---------------------------------------------------------------- password

// SetPassword checks and stores a new password. mustChange marks one that an administrator chose.
func (s *Service) SetPassword(ctx context.Context, tx *db.Tx, user directory.User, password string, mustChange bool) error {
	if user.Kind != "human" {
		return authz.Invalid{Msg: "service accounts have no password"}
	}
	t, err := tenant.Get(ctx, tx)
	if err != nil {
		return err
	}
	f, err := GetFactors(ctx, tx, user.ID)
	if err != nil {
		return err
	}
	words := append([]string{user.Username, user.Name, t.Name, t.Slug}, t.Settings.Password.Blocked...)
	if user.Email != nil {
		local, _, _ := strings.Cut(*user.Email, "@")
		words = append(words, local)
	}
	if err := CheckPassword(password, MinPassword(t.Settings, f), words...); err != nil {
		return err
	}
	if f.Password {
		old, err := db.Column[string](ctx, tx, `SELECT hash FROM passwords WHERE tenant_id = $1 AND user_id = $2`, tx.Tenant, user.ID)
		if err != nil {
			return err
		}
		if same, _, err := s.Hash.Verify(ctx, tx.Tenant, old[0], password); err != nil {
			return err
		} else if same {
			return authz.Invalid{Msg: "This is your current password. Choose another one."}
		}
	}
	hash, err := s.Hash.Hash(ctx, tx.Tenant, password)
	if err != nil {
		return err
	}
	if err := StoreHash(ctx, tx, user.ID, hash, mustChange); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE passwords SET short = $3 WHERE tenant_id = $1 AND user_id = $2`, tx.Tenant, user.ID, utf8.RuneCountInString(norm.NFKC.String(password)) < alone)
	return err
}

// alone is the shortest password that is enough without a second factor, unless a tenant says otherwise.
const alone = 15

// MinPassword is the shortest password a user may choose (AN-02).
func MinPassword(s tenant.Settings, f Factors) int {
	if s.Password.MinLength > 0 {
		return s.Password.MinLength
	}
	if s.Login.MFA == "all" || f.Second() {
		return 8
	}
	return alone
}

// StoreHash saves a password hash, for example from another system.
func StoreHash(ctx context.Context, tx *db.Tx, user uuid.UUID, hash string, mustChange bool) error {
	_, err := tx.Exec(ctx, `INSERT INTO passwords (tenant_id, user_id, hash, must_change) VALUES ($1,$2,$3,$4)
		ON CONFLICT (tenant_id, user_id) DO UPDATE SET hash = $3, must_change = $4, short = false, changed_at = now()`, tx.Tenant, user, hash, mustChange)
	if err != nil {
		return err
	}
	if err := voidLinks(ctx, tx, user, "recover"); err != nil { // one that was asked for before must not undo this
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "credential.password_set", Target: "user:" + user.String(), User: user, Data: map[string]any{"temporary": mustChange}})
}

// RemovePassword makes an account passwordless. It must keep another way to sign in.
func (s *Service) RemovePassword(ctx context.Context, tx *db.Tx, user directory.User) error {
	if err := oneByOne(ctx, tx, user.ID); err != nil {
		return err
	}
	f, err := GetFactors(ctx, tx, user.ID)
	if err != nil {
		return err
	}
	if len(f.Passkeys) == 0 {
		return authz.Invalid{Msg: "Add a passkey before you remove your password."}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM passwords WHERE tenant_id = $1 AND user_id = $2`, tx.Tenant, user.ID); err != nil {
		return err
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "credential.password_removed", Target: "user:" + user.ID.String()}); err != nil {
		return err
	}
	return s.Notify(ctx, tx, user, "The password of your account was removed.")
}

// ---------------------------------------------------------------- one-time passwords from an app

const totpPeriod = 30

func totpCode(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key) // RFC 6238 default; the only algorithm every app supports
	m.Write(msg[:])
	sum := m.Sum(nil)
	o := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[o:])&0x7fffffff)%1_000_000)
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// BeginTOTP stores a new secret that does not count until ConfirmTOTP.
func (s *Service) BeginTOTP(ctx context.Context, tx *db.Tx, user directory.User, issuer string) (id uuid.UUID, key, uri string, err error) {
	raw := secret.Hash(secret.Token())[:20]
	id = uuid.New()
	sealed, err := s.Box.Seal(ctx, "totp", tx.Tenant, id.String(), raw)
	if err != nil {
		return
	}
	if _, err = tx.Exec(ctx, `DELETE FROM totps WHERE tenant_id = $1 AND user_id = $2 AND confirmed_at IS NULL`, tx.Tenant, user.ID); err != nil {
		return
	}
	if _, err = tx.Exec(ctx, `INSERT INTO totps (tenant_id, id, user_id, name, secret) VALUES ($1,$2,$3,'Authenticator app',$4)`, tx.Tenant, id, user.ID, sealed); err != nil {
		return
	}
	key = b32.EncodeToString(raw)
	uri = "otpauth://totp/" + url.PathEscape(issuer+":"+user.Username) + "?" + url.Values{"secret": {key}, "issuer": {issuer}}.Encode()
	return id, key, uri, nil
}

// QR draws the address of a TOTP key as an image for a page. If it does not fit, there is none, and
// the person types the key.
func QR(uri string) string {
	c, err := qr.Encode(uri, qr.M)
	if err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(c.PNG())
}

// ConfirmTOTP activates the secret once the app has produced a right code.
func (s *Service) ConfirmTOTP(ctx context.Context, tx *db.Tx, user directory.User, name, code string) error {
	ok, id, err := s.useTOTP(ctx, tx, user.ID, code, false)
	if err != nil {
		return err
	}
	if !ok {
		return ErrWrong
	}
	if name = strings.TrimSpace(name); name == "" || len(name) > 100 {
		name = "Authenticator app"
	}
	if _, err := tx.Exec(ctx, `UPDATE totps SET confirmed_at = now(), name = $3 WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id, name); err != nil {
		return err
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "credential.totp_added", Target: "user:" + user.ID.String()}); err != nil {
		return err
	}
	return s.Notify(ctx, tx, user, "An authenticator app was added to your account.")
}

// useTOTP accepts a code of the current step or its neighbours, each step once (AN-05).
func (s *Service) useTOTP(ctx context.Context, tx *db.Tx, user uuid.UUID, code string, confirmed bool) (bool, uuid.UUID, error) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	rows, err := db.All[struct {
		ID     uuid.UUID
		Secret []byte
	}](ctx, tx, `SELECT id, secret FROM totps WHERE tenant_id = $1 AND user_id = $2 AND (confirmed_at IS NOT NULL) = $3`, tx.Tenant, user, confirmed)
	if err != nil {
		return false, uuid.Nil, err
	}
	now := time.Now().Unix() / totpPeriod
	for _, r := range rows {
		key, err := s.Box.Open(ctx, "totp", tx.Tenant, r.ID.String(), r.Secret)
		if err != nil {
			return false, uuid.Nil, err
		}
		for step := now - 1; step <= now+1; step++ {
			if subtle.ConstantTimeCompare([]byte(totpCode(key, step)), []byte(code)) == 1 {
				c, err := tx.Exec(ctx, `UPDATE totps SET last_step = $3 WHERE tenant_id = $1 AND id = $2 AND last_step < $3`, tx.Tenant, r.ID, step)
				if err != nil || c.RowsAffected() == 1 {
					return err == nil, r.ID, err
				}
			}
		}
	}
	return false, uuid.Nil, nil
}

// ---------------------------------------------------------------- recovery codes

// NewRecoveryCodes replaces all recovery codes and returns the new ones, shown once.
func (s *Service) NewRecoveryCodes(ctx context.Context, tx *db.Tx, user directory.User) ([]string, error) {
	if _, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE tenant_id = $1 AND user_id = $2`, tx.Tenant, user.ID); err != nil {
		return nil, err
	}
	codes := make([]string, 10)
	for i := range codes {
		codes[i] = secret.RecoveryCode()
		if _, err := tx.Exec(ctx, `INSERT INTO recovery_codes (tenant_id, user_id, hash) VALUES ($1,$2,$3)`, tx.Tenant, user.ID, recoveryHash(user.ID, codes[i])); err != nil {
			return nil, err
		}
	}
	return codes, audit.Record(ctx, tx, audit.Event{Type: "credential.recovery_codes_made", Target: "user:" + user.ID.String()})
}

// Codes had about 50 bits until 1.0.0-beta.5, few enough to try them all against a plain hash from a stolen database.
// The user as salt lets one hash find the row. Spaces, dashes and case do not matter.
func recoveryHash(user uuid.UUID, code string) []byte {
	return argon2.IDKey([]byte(strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(code))), append([]byte("recovery"), user[:]...), 1, 8<<10, 1, 32)
}

func useRecovery(ctx context.Context, tx *db.Tx, user uuid.UUID, code string) (bool, error) {
	c, err := tx.Exec(ctx, `UPDATE recovery_codes SET consumed_at = now() WHERE tenant_id = $1 AND user_id = $2 AND hash = $3 AND consumed_at IS NULL`, tx.Tenant, user, recoveryHash(user, code))
	return err == nil && c.RowsAffected() == 1, err
}

// ---------------------------------------------------------------- passkeys

type person struct {
	directory.User
	creds []webauthn.Credential
}

func (p person) WebAuthnID() []byte          { return p.ID[:] }
func (p person) WebAuthnName() string        { return p.Username }
func (p person) WebAuthnDisplayName() string { return cmpOr(p.Name, p.Username) }
func (p person) WebAuthnCredentials() []webauthn.Credential {
	return p.creds
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (st Site) rp() (*webauthn.WebAuthn, error) {
	origins := st.Origins
	if origins == nil {
		origins = []string{st.Origin}
	}
	return webauthn.New(&webauthn.Config{RPID: st.PasskeyDomain(), RPDisplayName: st.Name, RPOrigins: origins, AttestationPreference: protocol.PreferNoAttestation})
}

func credentials(ctx context.Context, tx *db.Tx, user uuid.UUID) ([]webauthn.Credential, error) {
	return db.Column[webauthn.Credential](ctx, tx, `SELECT credential FROM passkeys WHERE tenant_id = $1 AND user_id = $2`, tx.Tenant, user)
}

// BeginPasskey starts registration. session must be kept on the server until FinishPasskey.
func (s *Service) BeginPasskey(ctx context.Context, tx *db.Tx, site Site, user directory.User) (options any, session json.RawMessage, err error) {
	rp, err := site.rp()
	if err != nil {
		return nil, nil, err
	}
	creds, err := credentials(ctx, tx, user.ID)
	if err != nil {
		return nil, nil, err
	}
	if len(creds) >= 20 {
		return nil, nil, authz.Invalid{Msg: "This account already has 20 passkeys."}
	}
	var known []protocol.CredentialDescriptor
	for _, c := range creds {
		known = append(known, c.Descriptor())
	}
	opt, sess, err := rp.BeginRegistration(person{user, creds}, webauthn.WithExclusions(known), webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
		ResidentKey: protocol.ResidentKeyRequirementPreferred, UserVerification: protocol.VerificationPreferred}))
	if err != nil {
		return nil, nil, err
	}
	session, err = json.Marshal(sess)
	return opt, session, err
}

// maxAnswer bounds what an authenticator answers, and with it the size of the keys and signatures that are checked: the
// library takes an RSA key of any size, and a large one takes minutes.
const maxAnswer = 16 << 10

// FinishPasskey verifies the browser's answer and stores the passkey.
func (s *Service) FinishPasskey(ctx context.Context, tx *db.Tx, site Site, user directory.User, session json.RawMessage, name string, response []byte) (uv bool, err error) {
	rp, err := site.rp()
	if err != nil {
		return false, err
	}
	var sess webauthn.SessionData
	if err := json.Unmarshal(session, &sess); err != nil {
		return false, err
	}
	if len(response) > maxAnswer {
		return false, ErrWrong
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return false, ErrWrong
	}
	c, err := rp.CreateCredential(person{User: user}, sess, parsed)
	if err != nil {
		return false, ErrWrong
	}
	if name = strings.TrimSpace(name); name == "" || len(name) > 100 {
		name = "Passkey"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO passkeys (tenant_id, id, user_id, name, credential) VALUES ($1,$2,$3,$4,$5)`, tx.Tenant, c.ID, user.ID, name, c); err != nil {
		if db.Violates(err, "passkeys") {
			return false, authz.Invalid{Msg: "This passkey is already registered."}
		}
		return false, err
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "credential.passkey_added", Target: "user:" + user.ID.String(), Data: map[string]any{"synced": c.Flags.BackupEligible}}); err != nil {
		return false, err
	}
	return c.Flags.UserVerified, s.Notify(ctx, tx, user, "A passkey was added to your account.")
}

// challengePasskey starts sign-in with a passkey: any passkey of this site, or one of user's.
func (s *Service) challengePasskey(ctx context.Context, tx *db.Tx, site Site, user *directory.User) (any, json.RawMessage, error) {
	rp, err := site.rp()
	if err != nil {
		return nil, nil, err
	}
	var opt *protocol.CredentialAssertion
	var sess *webauthn.SessionData
	if user == nil {
		opt, sess, err = rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
	} else {
		creds, cerr := credentials(ctx, tx, user.ID)
		if cerr != nil {
			return nil, nil, cerr
		}
		if len(creds) == 0 {
			return nil, nil, authz.Invalid{Msg: "This account has no passkey."}
		}
		opt, sess, err = rp.BeginLogin(person{*user, creds}, webauthn.WithUserVerification(protocol.VerificationPreferred))
	}
	if err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(sess)
	return opt, raw, err
}

// checkPasskey verifies an assertion. With user it must be that user's passkey.
func (s *Service) checkPasskey(ctx context.Context, tx *db.Tx, site Site, session json.RawMessage, user *uuid.UUID, response []byte) (uuid.UUID, []string, bool, error) {
	none := func(err error) (uuid.UUID, []string, bool, error) { return uuid.Nil, nil, false, err }
	rp, err := site.rp()
	if err != nil {
		return none(err)
	}
	var sess webauthn.SessionData
	if json.Unmarshal(session, &sess) != nil {
		return none(ErrWrong)
	}
	if len(response) > maxAnswer {
		return none(ErrWrong)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return none(ErrWrong)
	}
	var who person
	find := func(id uuid.UUID) error {
		u, err := directory.GetUser(ctx, tx, id)
		if err != nil {
			return err
		}
		creds, err := credentials(ctx, tx, id)
		who = person{u, creds}
		return err
	}
	var cred *webauthn.Credential
	if user != nil {
		if err := find(*user); err != nil {
			return none(err)
		}
		cred, err = rp.ValidateLogin(who, sess, parsed)
	} else {
		cred, err = rp.ValidateDiscoverableLogin(func(_, handle []byte) (webauthn.User, error) {
			id, err := uuid.FromBytes(handle)
			if err != nil {
				return nil, err
			}
			err = find(id)
			return who, err
		}, sess, parsed)
	}
	if err != nil {
		return none(ErrWrong)
	}
	if cred.Authenticator.CloneWarning {
		// The counter went backwards: a copy of a device-bound key may exist.
		if err := audit.Record(ctx, tx, audit.Event{Type: "credential.passkey_clone_warning", Target: "user:" + who.ID.String(), Outcome: "refused"}); err != nil {
			return none(err)
		}
		return none(ErrWrong)
	}
	if _, err := tx.Exec(ctx, `UPDATE passkeys SET credential = $4, last_used_at = now() WHERE tenant_id = $1 AND id = $2 AND user_id = $3`, tx.Tenant, cred.ID, who.ID, cred); err != nil {
		return none(err)
	}
	amr := []string{"hwk"}
	if cred.Flags.BackupEligible {
		amr[0] = "swk"
	}
	uv := parsed.Response.AuthenticatorData.Flags.UserVerified() // of this ceremony, not of the record
	if uv {
		amr = append(amr, "user")
	}
	return who.ID, amr, uv, nil
}

// oneByOne makes the removals of ways to sign in to an account wait for each other: of two that go at the same moment
// each would see the other one still there.
func oneByOne(ctx context.Context, tx *db.Tx, user uuid.UUID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('ways' || $1::text || $2::text, 0))`, tx.Tenant, user)
	return err
}

// Remove takes something away with which a person can sign in, unless it was the last one that works.
func Remove(ctx context.Context, tx *db.Tx, user uuid.UUID, take func() error) error {
	if err := oneByOne(ctx, tx, user); err != nil {
		return err
	}
	if err := take(); err != nil {
		return err
	}
	t, err := tenant.Get(ctx, tx)
	if err != nil {
		return err
	}
	var left bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM passkeys WHERE tenant_id = $1 AND user_id = $2)
		OR EXISTS (SELECT 1 FROM external_identities e JOIN connections c ON c.tenant_id = e.tenant_id AND c.id = e.connection_id AND c.enabled WHERE e.tenant_id = $1 AND e.user_id = $2)
		OR $3 AND EXISTS (SELECT 1 FROM passwords WHERE tenant_id = $1 AND user_id = $2)
		OR $4 AND EXISTS (SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 AND email_verified)`, tx.Tenant, user, !t.Settings.Login.NoPassword, t.Settings.Login.EmailCode).Scan(&left); err != nil {
		return err
	}
	if !left {
		return authz.Invalid{Msg: "This is the only way to sign in to the account. Add another one first."}
	}
	return nil
}

// RemoveFactor deletes a passkey or an authenticator app. Where a second factor is required, the next sign-in asks for a new one.
func (s *Service) RemoveFactor(ctx context.Context, tx *db.Tx, user directory.User, kind string, id []byte) error {
	var q string
	switch kind {
	case "passkey":
		q = `DELETE FROM passkeys WHERE tenant_id = $1 AND user_id = $2 AND id = $3`
	case "totp":
		q = `DELETE FROM totps WHERE tenant_id = $1 AND user_id = $2 AND uuid_send(id) = $3`
	default:
		return authz.Invalid{Msg: "unknown kind of sign-in method"}
	}
	take := func() error {
		c, err := tx.Exec(ctx, q, tx.Tenant, user.ID, id)
		if err == nil && c.RowsAffected() == 0 {
			err = db.ErrNotFound
		}
		return err
	}
	err := error(nil)
	if kind == "passkey" {
		err = Remove(ctx, tx, user.ID, take)
	} else { // nobody signs in with an app alone
		err = take()
	}
	if err != nil {
		return err
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "credential." + kind + "_removed", Target: "user:" + user.ID.String()}); err != nil {
		return err
	}
	text := "A passkey was removed from your account."
	if kind == "totp" {
		text = "An authenticator app was removed from your account."
	}
	return s.Notify(ctx, tx, user, text)
}

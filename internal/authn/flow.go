package authn

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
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
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
)

// Flow is one attempt to sign in, step up, accept an invitation or recover an account. It lives on
// the server; the browser holds only a random token for it.
type Flow struct {
	Kind     string `json:"kind"`      // login, recover or invite
	ReturnTo string `json:"return_to"` // where to go on: here, or an address registered for the client
	App      string `json:"app,omitempty"`
	Client   string `json:"client,omitempty"`  // that sent the person here
	Create   bool   `json:"create,omitempty"`  // show the registration first (prompt=create)
	MinAAL   int    `json:"min_aal,omitempty"` // asked for by the client or application
	Fresh    bool   `json:"fresh,omitempty"`   // the client asked how long ago the person may have signed in
	Hint     string `json:"hint,omitempty"`
	// Languages are those that the application says the person reads (ui_locales).
	Languages string `json:"languages,omitempty"`
	// Own marks a sign-in on pages of the client. Want is the request that its authorization code answers.
	Own     bool            `json:"own,omitempty"`
	Want    json.RawMessage `json:"want,omitempty"`
	Session uuid.UUID       `json:"session,omitzero"` // existing session that is replaced or upgraded
	Device  string          `json:"device,omitempty"` // hash of the browser's device cookie

	User       uuid.UUID       `json:"user,omitzero"` // proven by the first factor, or fixed for step-up
	Fixed      bool            `json:"fixed,omitempty"`
	AMR        []string        `json:"amr,omitempty"`
	AAL        int             `json:"aal,omitempty"`
	Connection *uuid.UUID      `json:"connection,omitempty"`
	Challenge  json.RawMessage `json:"challenge,omitempty"`
	Code       *sentCode       `json:"code,omitempty"`
	Upstream   json.RawMessage `json:"upstream,omitempty"` // state of a sign-in elsewhere

	UpstreamSession string `json:"upstream_session,omitempty"` // what the provider calls the session there
	// Since is when the person signed in at the provider, if that was before they were sent there and nothing was asked here.
	Since *time.Time `json:"since,omitempty"`

	Risk      int      `json:"risk,omitempty"`
	Signals   []string `json:"signals,omitempty"`
	Confirmed bool     `json:"confirmed,omitempty"` // email confirmed because of risk

	hash []byte // under which it is stored, inside With

	SignUp []byte `json:"sign_up,omitempty"` // hash of the link that was opened: the account is made when its password is typed
}

type sentCode struct {
	Kind    string    `json:"kind"`
	User    uuid.UUID `json:"user,omitzero"`
	Name    string    `json:"name,omitempty"` // who was asked for, as a hash, if there is nobody: guesses at them count as well
	Hash    []byte    `json:"hash"`
	Tries   int       `json:"tries"`
	Expires time.Time `json:"expires"`
}

const flowLife = 15 * time.Minute

// ErrFlow means that the sign-in expired or went on elsewhere.
var ErrFlow = errors.New("This sign-in has expired or continued in another window. Please start again.")

// deleted makes a sign-in end whose account is no longer there. Any other error stays what it is.
func deleted(err error) error {
	if errors.Is(err, db.ErrNotFound) {
		return ErrFlow
	}
	return err
}

// OwnKey is under which a sign-in on a client's own pages is kept. With the client in it, the token
// works neither for another client nor on the hosted pages: their cookie cannot carry the zero byte.
func OwnKey(client, token string) string { return client + "\x00" + token }

// Begin stores a new flow.
func (s *Service) Begin(ctx context.Context, tx *db.Tx, f Flow) (string, error) {
	token := secret.Token()
	key := token
	if f.Own {
		key = OwnKey(f.Client, token)
	}
	_, err := tx.Exec(ctx, `INSERT INTO login_flows (tenant_id, hash, data, expires_at) VALUES ($1,$2,$3,$4)`, tx.Tenant, secret.Hash(key), f, time.Now().Add(flowLife))
	return token, err
}

func load(ctx context.Context, tx *db.Tx, token string) (f Flow, version int, err error) {
	r, err := db.One[struct {
		Data    Flow
		Version int
	}](ctx, tx, `SELECT data, version FROM login_flows WHERE tenant_id = $1 AND hash = $2 AND expires_at > now()`, tx.Tenant, secret.Hash(token))
	if errors.Is(err, db.ErrNotFound) {
		err = ErrFlow
	}
	return r.Data, r.Version, err
}

// soft errors are answers to the person; what was recorded about the attempt is kept.
func soft(err error) bool {
	return errors.Is(err, ErrWrong) || isThrottled(err) || errors.As(err, new(authz.Invalid))
}

// With runs one step of a flow. The version makes sure that of two parallel steps only one counts,
// so a code or challenge cannot be used by both.
func (s *Service) With(ctx context.Context, t uuid.UUID, token string, fn func(*db.Tx, *Flow) error) error {
	var answer error
	err := s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
		answer = nil
		// Steps of one flow wait for each other: the page may fetch passkey options while the person
		// already sends a password.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM login_flows WHERE tenant_id = $1 AND hash = $2 FOR UPDATE`, tx.Tenant, secret.Hash(token)); err != nil {
			return err
		}
		f, version, err := load(ctx, tx, token)
		if err != nil {
			return err
		}
		f.hash = secret.Hash(token)
		if err := fn(tx, &f); soft(err) {
			answer = err
		} else if err != nil {
			return err
		}
		c, err := tx.Exec(ctx, `UPDATE login_flows SET data = $3, version = version + 1 WHERE tenant_id = $1 AND hash = $2 AND version = $4`, tx.Tenant, secret.Hash(token), f, version)
		if err == nil && c.RowsAffected() == 0 {
			err = ErrFlow
		}
		return err
	})
	if err != nil {
		return err
	}
	return answer
}

// Step says what the person has to do next.
type Step struct {
	Name        string // identify, second, enroll, confirm_email, password, done, blocked
	Flow        Flow
	Tenant      tenant.Tenant
	User        directory.User
	Factors     Factors
	EmailCode   bool // offer a code by email
	SMSCode     bool
	MinPassword int
}

// Next decides the next step from the flow and the current rules.
func (s *Service) Next(ctx context.Context, tx *db.Tx, token string) (Step, error) {
	f, _, err := load(ctx, tx, token)
	if err != nil {
		return Step{}, err
	}
	return s.next(ctx, tx, f)
}

func (s *Service) next(ctx context.Context, tx *db.Tx, f Flow) (st Step, err error) {
	st.Flow, st.Name = f, "identify"
	if st.Tenant, err = tenant.Get(ctx, tx); err != nil {
		return st, err
	}
	set := st.Tenant.Settings
	st.EmailCode = set.Login.EmailCode
	if f.User == uuid.Nil {
		return st, nil
	}
	if st.User, err = directory.GetUser(ctx, tx, f.User); err != nil {
		return st, deleted(err)
	}
	if st.User.Status != "active" && !(f.Kind == "invite" && st.User.Status == "invited") {
		return st, ErrFlow
	}
	if err := trusted(ctx, tx, f, false); err != nil {
		return st, err
	}
	if st.Factors, err = GetFactors(ctx, tx, f.User); err != nil {
		return st, err
	}
	st.MinPassword = MinPassword(set, st.Factors)
	st.SMSCode = set.Login.SMSCode && s.SMS && st.User.PhoneVerified && !st.Factors.Second() // whoever stole a phone number must not get past something better
	if len(f.AMR) == 0 {
		return st, nil // step-up with a fixed user who has not proved anything yet
	}
	second := st.Factors.Second() || st.SMSCode
	switch f.Kind {
	case "recover":
		switch {
		case second && f.AAL < 2:
			st.Name = "second"
		case set.Login.NoPassword:
			st.Name = "enroll"
		default:
			st.Name = "password"
		}
		return st, nil
	case "invite":
		switch {
		case second && f.AAL < 2: // they came in another way meanwhile, and the mailbox alone must not get past that
			st.Name = "second"
		case set.Login.NoPassword:
			st.Name = "enroll"
		default:
			st.Name = "password"
		}
		return st, nil
	}
	if set.Login.Risk == "block" && f.Risk >= 80 {
		st.Name = "blocked"
		return st, nil
	}
	need := max(1, f.MinAAL)
	if second || set.Login.MFA == "all" {
		need = max(need, 2)
	}
	if need < 2 && (set.Login.MFA == "" || set.Login.MFA == "admins") {
		if admin, err := Administers(ctx, tx, f.User); err != nil {
			return st, err
		} else if admin {
			need = 2
		}
	}
	expired := set.Password.MaxAgeDays > 0 && st.Factors.PasswordAt != nil && time.Since(*st.Factors.PasswordAt) > time.Duration(set.Password.MaxAgeDays)*24*time.Hour
	switch {
	case f.AAL < need && second:
		st.Name = "second"
	case set.Login.Risk != "" && f.Risk >= 50 && f.AAL < 2 && !f.Confirmed && st.User.EmailVerified:
		st.Name = "confirm_email"
	case st.Factors.Password && slices.Contains(f.AMR, "pwd") && (st.Factors.MustChange || expired || st.Factors.Short && need < 2 && st.MinPassword >= alone):
		st.Name = "password"
	case f.AAL < need:
		st.Name = "enroll"
	default:
		st.Name = "done"
	}
	return st, nil
}

// trusted makes sure that the provider which vouched for the person is still one: whoever switches it off means the sign-ins
// that are under way, too. With hold it stays one until the transaction ends.
func trusted(ctx context.Context, tx *db.Tx, f Flow, hold bool) error {
	if f.Connection == nil {
		return nil
	}
	q := `SELECT enabled FROM connections WHERE tenant_id = $1 AND id = $2`
	if hold {
		q += ` FOR SHARE`
	}
	on, err := db.Column[bool](ctx, tx, q, tx.Tenant, *f.Connection)
	if err == nil && (len(on) == 0 || !on[0]) {
		err = ErrFlow
	}
	return err
}

// Administers reports whether the user holds any role over Wardreeve's own objects.
func Administers(ctx context.Context, tx *db.Tx, user uuid.UUID) (bool, error) {
	gs, err := authz.Grants(ctx, tx, authz.Node{Ref: authz.Ref{Type: "user", ID: user.String()}})
	for _, g := range gs {
		if authz.Administrative(g.Effective) {
			return true, nil
		}
	}
	return false, err
}

// add records a proven factor. Two different kinds, or a verified passkey, make level 2.
func (f *Flow) add(level int, amr ...string) {
	had := f.AAL
	for _, a := range amr {
		if !slices.Contains(f.AMR, a) {
			f.AMR = append(f.AMR, a)
		}
	}
	f.AAL, f.Since = max(had, level), nil
	if f.AAL >= 2 && !slices.Contains(f.AMR, "mfa") {
		f.AMR = append(f.AMR, "mfa")
	}
}

// accept makes user the subject of the flow after a first factor, and judges the risk.
func (s *Service) accept(ctx context.Context, tx *db.Tx, f *Flow, user directory.User) error {
	if user.Status != "active" || user.Kind != "human" || f.User != uuid.Nil && f.User != user.ID {
		return s.failed(ctx, tx, user.ID, "not_allowed")
	}
	if len(f.AMR) == 0 && f.Kind == "login" {
		var err error
		if f.Risk, f.Signals, err = risk(ctx, tx, user.ID, f.Device); err != nil {
			return err
		}
	}
	f.User = user.ID
	return nil
}

// failed records a refused attempt and returns the uniform answer.
func (s *Service) failed(ctx context.Context, tx *db.Tx, user uuid.UUID, why string) error {
	target := "user:unknown"
	if user != uuid.Nil {
		target = "user:" + user.String()
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "login.failed", Target: target, Outcome: "refused", Data: map[string]any{"why": why}}); err != nil {
		return err
	}
	return ErrWrong
}

// network shortens an address to its /24 or /48.
func network(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// risk scores a sign-in from what Wardreeve itself has seen of the account: 0 to 100.
func risk(ctx context.Context, tx *db.Tx, user uuid.UUID, device string) (int, []string, error) {
	hash, _ := hex.DecodeString(device)
	var known, sameDevice, sameNet bool
	if err := tx.QueryRow(ctx, `SELECT count(*) > 0, coalesce(bool_or(hash = $3), false), coalesce(bool_or(network = $4), false) FROM devices WHERE tenant_id = $1 AND user_id = $2`,
		tx.Tenant, user, hash, network(audit.IP(ctx))).Scan(&known, &sameDevice, &sameNet); err != nil {
		return 0, nil, err
	}
	fails, err := recentFails(ctx, tx, "pw:"+user.String())
	if err != nil {
		return 0, nil, err
	}
	score, signals := 0, []string{}
	if known && !sameDevice {
		score, signals = score+35, append(signals, "new_device")
	}
	if known && !sameNet {
		score, signals = score+20, append(signals, "new_network")
	}
	if fails > 5 {
		score, signals = score+30, append(signals, "failed_attempts")
	}
	return score, signals, nil
}

// knownDevice reports whether the user has signed in with this browser before.
func knownDevice(ctx context.Context, tx *db.Tx, user uuid.UUID, device string) (ok bool, err error) {
	hash, _ := hex.DecodeString(device)
	err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE tenant_id = $1 AND user_id = $2 AND hash = $3)`, tx.Tenant, user, hash).Scan(&ok)
	return ok, err
}

// decoy costs the same as checking a real password, so that response times do not reveal accounts.
const decoy = "$argon2id$v=19$m=32768,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// candidate is the account that a typed name may mean, and what its password is compared with.
type candidate struct {
	user  directory.User // without an ID: nobody here has the name
	login string         // what a directory is asked for
	hash  string         // decoy if there is no password to compare with
	key   string         // what failures count for
	fresh *signup        // the registration that this sign-in finishes

	noPassword, directories bool // how the organization lets people in
}

// meant finds the candidate. It is not an error if there is nobody.
func (s *Service) meant(ctx context.Context, tx *db.Tx, token, login string) (c candidate, err error) {
	f, _, err := load(ctx, tx, token)
	if err != nil {
		return c, err
	}
	set, err := tenant.Get(ctx, tx)
	if err != nil {
		return c, err
	}
	c.login, c.noPassword = login, set.Settings.Login.NoPassword
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM connections WHERE tenant_id = $1 AND kind = 'ldap' AND enabled)`, tx.Tenant).Scan(&c.directories); err != nil {
		return c, err
	}
	if f.Fixed {
		c.user, err = directory.GetUser(ctx, tx, f.User)
		c.login = c.user.Username // whatever the form says: its guesses count for this person
	} else {
		c.user, err = directory.FindLogin(ctx, tx, login)
	}
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return c, err
	}
	c.key, c.hash = "pw:?"+hex.EncodeToString(secret.Hash(sameName(login))[:12]), decoy
	if err != nil { // nobody, or somebody who has registered and not finished
		d, err := registered(ctx, tx, f, login)
		if err == nil && d != nil && d.Hash != "" && !c.noPassword {
			c.fresh, c.hash = d, d.Hash
		}
		return c, err
	}
	c.key = "pw:" + c.user.ID.String()
	// A browser the person has used before has its own count, so that a stranger who keeps
	// guessing cannot lock them out.
	if known, err := knownDevice(ctx, tx, c.user.ID, f.Device); err != nil {
		return c, err
	} else if known {
		c.key += ":" + f.Device[:16]
	}
	h, err := db.Column[string](ctx, tx, `SELECT hash FROM passwords WHERE tenant_id = $1 AND user_id = $2`, tx.Tenant, c.user.ID)
	if len(h) > 0 && !c.noPassword {
		c.hash = h[0]
	}
	return c, err
}

// Password checks username and password as the first factor.
func (s *Service) Password(ctx context.Context, t uuid.UUID, token, login, password string) (err error) {
	var c candidate
	start := time.Now()
	// A directory is asked only about people without a password here, and answers at its own pace. So that a refusal
	// does not tell who has an account where, it comes on a full second.
	defer func() {
		if c.directories && errors.Is(err, ErrWrong) {
			took := time.Since(start)
			select {
			case <-time.After(took.Truncate(time.Second) + time.Second - took):
			case <-ctx.Done():
			}
		}
	}()
	if err := s.DB.InTenant(ctx, t, func(tx *db.Tx) (err error) { c, err = s.meant(ctx, tx, token, login); return err }); err != nil {
		return err
	}
	from := "ip:" + network(audit.IP(ctx))
	if err := reserve(ctx, s.DB, t, from, 50); err != nil {
		return err
	}
	if err := reserve(ctx, s.DB, t, c.key, 5); err != nil {
		return err
	}
	ok, upgrade, err := s.Hash.Verify(ctx, t, c.hash, password)
	if err != nil {
		return err
	}
	if s.Outside != nil && c.hash == decoy && !c.noPassword {
		// No password here: a company directory may know the person.
		if in, err := s.outside(ctx, t, token, password, c, from); in || err != nil {
			return err
		}
	}
	if ok && upgrade {
		if better, err := s.Hash.Hash(ctx, t, password); err == nil {
			defer s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE passwords SET hash = $4 WHERE tenant_id = $1 AND user_id = $2 AND hash = $3`, tx.Tenant, c.user.ID, c.hash, better)
				return err
			})
		}
	}
	return s.With(ctx, t, token, func(tx *db.Tx, f *Flow) error {
		if !ok || c.hash == decoy {
			return s.failed(ctx, tx, c.user.ID, "password")
		}
		user := c.user
		if c.fresh != nil {
			if user, err = s.join(ctx, tx, f, *c.fresh); err != nil {
				return err
			}
		}
		// The password may have been changed while it was being checked.
		now, err := db.Column[bool](ctx, tx, `SELECT hash = $3 FROM passwords WHERE tenant_id = $1 AND user_id = $2 FOR SHARE`, tx.Tenant, user.ID, c.hash)
		if err != nil {
			return err
		}
		if len(now) == 0 || !now[0] {
			return s.failed(ctx, tx, user.ID, "password")
		}
		if user, err = directory.GetUser(ctx, tx, user.ID); err != nil {
			return deleted(err)
		}
		if err := s.accept(ctx, tx, f, user); err != nil {
			return err
		}
		if err := clear(ctx, tx, c.key); err != nil {
			return err
		}
		if err := forgive(ctx, tx, from); err != nil {
			return err
		}
		level := 1
		if slices.Contains(f.AMR, "otp") || slices.Contains(f.AMR, "hwk") || slices.Contains(f.AMR, "swk") {
			level = 2
		}
		f.add(level, "pwd")
		return nil
	})
}

// outside asks the directories of the organization. in says that one of them knows the person, who has signed in with it.
func (s *Service) outside(ctx context.Context, t uuid.UUID, token, password string, c candidate, from string) (in bool, err error) {
	entry := ""
	count := func(name string) error { return nil }
	if c.user.ID == uuid.Nil { // the directory may take many spellings for one person, who is not to be guessed at with each
		count = func(name string) error {
			entry = "pw:?" + hex.EncodeToString(secret.Hash(name)[:12])
			return reserve(ctx, s.DB, t, entry, 5)
		}
	}
	who, err := s.Outside(ctx, t, c.login, password, count)
	if err != nil || who == nil {
		return false, err
	}
	return true, s.With(ctx, t, token, func(tx *db.Tx, f *Flow) error {
		user, err := directory.GetUser(ctx, tx, who.User)
		if errors.Is(err, db.ErrNotFound) {
			return s.failed(ctx, tx, uuid.Nil, "directory")
		} else if err != nil {
			return err
		}
		if err := s.Federated(ctx, tx, f, user, who.Connection, who.Level, nil); err != nil {
			return err
		}
		if err := clear(ctx, tx, c.key, entry); err != nil {
			return err
		}
		return forgive(ctx, tx, from)
	})
}

// forgive takes back the attempt that a success had counted against a network.
func forgive(ctx context.Context, tx *db.Tx, key string) error {
	_, err := tx.Exec(ctx, `UPDATE throttles SET fails = greatest(0, fails - 1), blocked_until = 'epoch' WHERE tenant_id = $1 AND key = $2`, tx.Tenant, key)
	return err
}

// PasskeyOptions starts a passkey check, as first or second factor.
func (s *Service) PasskeyOptions(ctx context.Context, t uuid.UUID, token string, site Site) (opt any, err error) {
	err = s.With(ctx, t, token, func(tx *db.Tx, f *Flow) error {
		var user *directory.User
		if f.User != uuid.Nil {
			u, err := directory.GetUser(ctx, tx, f.User)
			if err != nil {
				return deleted(err)
			}
			user = &u
		}
		opt, f.Challenge, err = s.challengePasskey(ctx, tx, site, user)
		return err
	})
	return opt, err
}

// Passkey checks the browser's answer. Each challenge works once.
func (s *Service) Passkey(ctx context.Context, t uuid.UUID, token string, site Site, response []byte) error {
	return s.With(ctx, t, token, func(tx *db.Tx, f *Flow) error {
		challenge := f.Challenge
		f.Challenge = nil
		if challenge == nil {
			return ErrWrong
		}
		var fixed *uuid.UUID
		if f.User != uuid.Nil {
			fixed = &f.User
		}
		id, amr, uv, err := s.checkPasskey(ctx, tx, site, challenge, fixed, response)
		if errors.Is(err, ErrWrong) {
			return s.failed(ctx, tx, f.User, "passkey")
		} else if err != nil {
			return err
		}
		user, err := directory.GetUser(ctx, tx, id)
		if err != nil {
			return err
		}
		// Touching the same key twice is still one factor.
		other := slices.ContainsFunc(f.AMR, func(a string) bool { return a != "hwk" && a != "swk" })
		if err := s.accept(ctx, tx, f, user); err != nil {
			return err
		}
		level := 1
		if uv || other {
			level = 2
		}
		f.add(level, amr...)
		return nil
	})
}

// LostPasskey gives the ID of the passkey in a response if the account exists and no longer has it, for example
// since somebody removed it there: the browser can then stop offering it. It says nothing about a passkey of an
// unknown account, which may belong to another tenant at the same address.
func (s *Service) LostPasskey(ctx context.Context, t uuid.UUID, response []byte) (id string) {
	var r struct {
		RawID    protocol.URLEncodedBase64 `json:"rawId"`
		Response struct {
			UserHandle protocol.URLEncodedBase64 `json:"userHandle"`
		} `json:"response"`
	}
	if json.Unmarshal(response, &r) != nil || len(r.RawID) == 0 {
		return ""
	}
	user, err := uuid.FromBytes(r.Response.UserHandle)
	if err != nil {
		return ""
	}
	_ = s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
		lost, err := db.Column[bool](ctx, tx, `SELECT NOT EXISTS (SELECT 1 FROM passkeys WHERE tenant_id = $1 AND id = $3) FROM users WHERE tenant_id = $1 AND id = $2`, tx.Tenant, user, []byte(r.RawID))
		if err == nil && len(lost) == 1 && lost[0] {
			id = r.RawID.String()
		}
		return err
	})
	return id
}

// SendCode sends a code by email or SMS. For someone not yet identified it always reports success.
func (s *Service) SendCode(ctx context.Context, t uuid.UUID, token, kind, login string) error {
	var key string
	if err := s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
		f, _, err := load(ctx, tx, token)
		if key = sending(login); f.User != uuid.Nil {
			key = "send:" + f.User.String() // what they typed does not matter then, so it must not name the count
		}
		return err
	}); err != nil {
		return err
	}
	if err := errors.Join(reserve(ctx, s.DB, t, "send:"+network(audit.IP(ctx)), 20), reserve(ctx, s.DB, t, key, 3)); isThrottled(err) {
		return ErrThrottled{time.Now().Add(time.Minute)}
	} else if err != nil {
		return err
	}
	return s.With(ctx, t, token, func(tx *db.Tx, f *Flow) error {
		ten, err := tenant.Get(ctx, tx)
		if err != nil {
			return err
		}
		// What the page does not offer is not to be had by asking for it either.
		st, err := s.next(ctx, tx, *f)
		if err != nil {
			return err
		}
		first := len(f.AMR) == 0
		if ok := kind == "email" && (first && st.EmailCode || st.Name == "confirm_email") || kind == "sms" && !first && st.SMSCode; !ok {
			return authz.Invalid{Msg: "Codes are not available here."}
		}
		user := st.User
		if f.User == uuid.Nil {
			user, err = directory.FindLogin(ctx, tx, login)
		}
		if err != nil && !errors.Is(err, db.ErrNotFound) {
			return err
		}
		code := secret.Digits(8)
		f.Code = &sentCode{Kind: kind, User: user.ID, Hash: secret.Hash(token + code), Expires: time.Now().Add(10 * time.Minute)}
		if user.ID == uuid.Nil {
			f.Code.Name = "?" + hex.EncodeToString(secret.Hash(sameName(login))[:12])
		}
		vars := map[string]string{"Tenant": ten.Name, "Code": code}
		switch {
		case err != nil || user.Status != "active":
			return nil
		case kind == "email" && user.Email != nil && user.EmailVerified:
			return mail.Queue(ctx, tx, s.Box, "email", *user.Email, user.Reads(ctx), "code", vars)
		case kind == "sms":
			return mail.Queue(ctx, tx, s.Box, "sms", *user.Phone, user.Reads(ctx), "code", vars)
		}
		return nil
	})
}

var codes = []string{"totp", "recovery", "email", "sms"}

// Code checks a code of one of these kinds.
func (s *Service) Code(ctx context.Context, t uuid.UUID, token, kind, code string) error {
	if !slices.Contains(codes, kind) {
		return ErrWrong
	}
	var user uuid.UUID
	var who string
	if err := s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
		f, _, err := load(ctx, tx, token)
		if user = f.User; f.Code != nil && user == uuid.Nil && (kind == "email" || kind == "sms") { // an app and recovery codes are a second factor only
			user, who = f.Code.User, f.Code.Name
		}
		if user != uuid.Nil {
			who = user.String()
		}
		return err
	}); err != nil {
		return err
	}
	// Each kind has its own count: whoever can have codes sent must not use up the guesses for the app, nor get new ones for it.
	key := "code:" + kind + ":" + who
	if who != "" {
		if err := reserve(ctx, s.DB, t, key, 5); err != nil {
			return err
		}
	}
	return s.With(ctx, t, token, func(tx *db.Tx, f *Flow) error {
		ok, amr, level := false, "otp", 2
		var err error
		switch kind {
		case "totp", "recovery":
			if f.User == uuid.Nil || len(f.AMR) == 0 {
				return ErrWrong
			}
			if kind == "totp" {
				ok, _, err = s.useTOTP(ctx, tx, f.User, code, true)
			} else if ok, err = useRecovery(ctx, tx, f.User, code); ok {
				amr = "recovery"
				if u, err := directory.GetUser(ctx, tx, f.User); err != nil {
					return err
				} else if err := s.Notify(ctx, tx, u, "A recovery code was used to sign in to your account."); err != nil {
					return err
				}
			}
		case "email", "sms":
			c := f.Code
			if c == nil || c.Kind != kind || time.Now().After(c.Expires) || c.User == uuid.Nil || f.User != uuid.Nil && c.User != f.User { // sent to whom it is about?
				return s.failed(ctx, tx, user, kind)
			}
			if ok = string(secret.Hash(token+strings.ReplaceAll(strings.TrimSpace(code), " ", ""))) == string(c.Hash); ok {
				f.Code = nil
			} else if c.Tries++; c.Tries >= 5 {
				f.Code = nil
			}
			amr = kind
			if kind == "email" { // never a second factor (AN-09)
				level = 1
				if ok && len(f.AMR) > 0 {
					f.Confirmed = true
				}
			}
		default:
			return ErrWrong
		}
		if err != nil {
			return err
		}
		if !ok {
			return s.failed(ctx, tx, user, kind)
		}
		if len(f.AMR) == 0 {
			u, err := directory.GetUser(ctx, tx, user)
			if err != nil {
				return err
			}
			if err := s.accept(ctx, tx, f, u); err != nil {
				return err
			}
		}
		if err := clear(ctx, tx, key); err != nil {
			return err
		}
		f.add(level, amr)
		return nil
	})
}

// Again reports whether the person has to sign in although they may have a session: here, and then at a provider as well.
func (f *Flow) Again() bool { return f.Kind == "login" && (f.Fresh || f.Session != uuid.Nil) }

// Federated accepts a sign-in that an identity provider has confirmed. level 2 is given only when
// the connection is trusted for it.
func (s *Service) Federated(ctx context.Context, tx *db.Tx, f *Flow, user directory.User, connection uuid.UUID, level int, since *time.Time) error {
	if err := s.accept(ctx, tx, f, user); err != nil {
		return err
	}
	f.Connection, f.Upstream = &connection, nil
	f.add(level, "fed")
	f.Since = since
	return nil
}

// ChangePassword sets the password that the flow's current step asks for.
func (s *Service) ChangePassword(ctx context.Context, t uuid.UUID, token, password string) (finished bool, err error) {
	if err := s.CheckBreached(ctx, password); err != nil {
		return false, err
	}
	err = s.With(ctx, t, token, func(tx *db.Tx, f *Flow) error {
		st, err := s.next(ctx, tx, *f)
		if err != nil {
			return err
		}
		if st.Name != "password" {
			return ErrFlow
		}
		if err := s.SetPassword(ctx, tx, st.User, password, false); err != nil {
			return err
		}
		if err := s.Notify(ctx, tx, st.User, "The password of your account was changed."); err != nil {
			return err
		}
		finished = f.Kind != "login"
		return s.settled(ctx, tx, f, st.User)
	})
	return finished, err
}

// settled completes a recovery or invitation: the account becomes active and every old session
// ends. Signing in follows as usual, so this alone gives nobody a session.
func (s *Service) settled(ctx context.Context, tx *db.Tx, f *Flow, user directory.User) error {
	if f.Kind == "login" {
		// Also what was given for when nobody is there: whoever knew the old password may have got it.
		return session.EndUserBut(ctx, tx, user.ID, "password_changed", f.Session, f.hash)
	}
	if user.Status == "invited" {
		user.Status, user.EmailVerified = "active", user.Email != nil
		if _, err := s.Dir.UpdateUser(authz.AsSystem(ctx), tx, user); err != nil {
			return err
		}
	}
	if err := session.EndUserBut(ctx, tx, user.ID, f.Kind, uuid.Nil, f.hash); err != nil {
		return err
	}
	if err := voidLinks(ctx, tx, user.ID, "recover", "invite"); err != nil { // others that were asked for
		return err
	}
	keys := []string{"pw:" + user.ID.String()}
	for _, kind := range codes {
		keys = append(keys, "code:"+kind+":"+user.ID.String())
	}
	if err := clear(ctx, tx, keys...); err != nil {
		return err
	}
	*f = Flow{Kind: "login", ReturnTo: f.ReturnTo, Hint: user.Username, Device: f.Device, Own: f.Own, Want: f.Want, Client: f.Client, App: f.App, MinAAL: f.MinAAL, Fresh: f.Fresh}
	return nil
}

// EnrollTOTP and the functions after it add the first second factor during sign-in, when a rule
// requires one and the account has none.
func (s *Service) EnrollTOTP(ctx context.Context, t uuid.UUID, token string, site Site) (key, uri string, err error) {
	err = s.enroll(ctx, t, token, false, func(tx *db.Tx, f *Flow, u directory.User) error {
		_, key, uri, err = s.BeginTOTP(ctx, tx, u, site.Name)
		return err
	})
	return key, uri, err
}

func (s *Service) enroll(ctx context.Context, t uuid.UUID, token string, passkey bool, fn func(*db.Tx, *Flow, directory.User) error) error {
	return s.With(ctx, t, token, func(tx *db.Tx, f *Flow) error {
		st, err := s.next(ctx, tx, *f)
		if err != nil {
			return err
		}
		if st.Name != "enroll" && !(passkey && st.Name == "password" && f.Kind != "login") { // new and recovered accounts may choose a passkey instead of a password
			return ErrFlow
		}
		return fn(tx, f, st.User)
	})
}

func (s *Service) EnrollTOTPFinish(ctx context.Context, t uuid.UUID, token, code string) (codes []string, err error) {
	err = s.enroll(ctx, t, token, false, func(tx *db.Tx, f *Flow, u directory.User) error {
		if err := s.ConfirmTOTP(ctx, tx, u, "", code); err != nil {
			return err
		}
		f.add(2, "otp")
		codes, err = s.NewRecoveryCodes(ctx, tx, u)
		return err
	})
	return codes, err
}

func (s *Service) EnrollPasskey(ctx context.Context, t uuid.UUID, token string, site Site) (opt any, err error) {
	err = s.enroll(ctx, t, token, true, func(tx *db.Tx, f *Flow, u directory.User) error {
		opt, f.Challenge, err = s.BeginPasskey(ctx, tx, site, u)
		return err
	})
	return opt, err
}

func (s *Service) EnrollPasskeyFinish(ctx context.Context, t uuid.UUID, token string, site Site, name string, response []byte) (codes []string, finished bool, err error) {
	err = s.enroll(ctx, t, token, true, func(tx *db.Tx, f *Flow, u directory.User) error {
		challenge := f.Challenge
		f.Challenge = nil
		if challenge == nil {
			return ErrWrong
		}
		if _, err := s.FinishPasskey(ctx, tx, site, u, challenge, name, response); err != nil {
			return err
		}
		if codes, err = s.NewRecoveryCodes(ctx, tx, u); err != nil {
			return err
		}
		if f.Kind != "login" {
			finished = true
			have, err := GetFactors(ctx, tx, u.ID)
			if err == nil && have.Password { // it is forgotten, or known to someone else
				err = s.RemovePassword(ctx, tx, u)
			}
			if err != nil {
				return err
			}
			return s.settled(ctx, tx, f, u)
		}
		f.add(2, "hwk")
		return nil
	})
	return codes, finished, err
}

// Finish turns a completed flow into a session, once.
func (s *Service) Finish(ctx context.Context, t uuid.UUID, token string) (sess session.Session, cookie, returnTo string, err error) {
	return s.FinishThen(ctx, t, token, nil)
}

// FinishThen does more in the same transaction.
func (s *Service) FinishThen(ctx context.Context, t uuid.UUID, token string, then func(*db.Tx, Flow, session.Session) error) (sess session.Session, cookie, returnTo string, err error) {
	err = s.DB.InTenant(ctx, t, func(tx *db.Tx) (err error) {
		var f Flow
		var version int
		defer func() {
			if err == nil && then != nil {
				err = then(tx, f, sess)
			}
		}()
		f, version, err = load(ctx, tx, token)
		if err != nil {
			return err
		}
		if err := trusted(ctx, tx, f, true); err != nil {
			return err
		}
		st, err := s.next(ctx, tx, f)
		if err != nil {
			return err
		}
		if st.Name != "done" {
			return ErrFlow
		}
		c, err := tx.Exec(ctx, `DELETE FROM login_flows WHERE tenant_id = $1 AND hash = $2 AND version = $3`, tx.Tenant, secret.Hash(token), version)
		if err != nil {
			return err
		}
		if c.RowsAffected() == 0 {
			return ErrFlow
		}
		returnTo = f.ReturnTo
		if f.Session != uuid.Nil {
			// The same person signing in again keeps the session, under a new token.
			if sess, cookie, err = session.Renew(ctx, tx, f.Session, f.User, f.AMR, f.AAL, f.Risk); err == nil {
				if f.Connection != nil {
					if err := session.From(ctx, tx, sess.ID, *f.Connection, f.UpstreamSession); err != nil {
						return err
					}
				}
				return audit.Record(ctx, tx, audit.Event{Type: "login.renewed", Actor: "user:" + f.User.String(), Target: "session:" + sess.ID.String(), Data: map[string]any{"amr": f.AMR, "aal": f.AAL}})
			} else if !errors.Is(err, db.ErrNotFound) {
				return err
			}
			if err := session.End(ctx, tx, "replaced", f.Session); err != nil {
				return err
			}
		}
		set := st.Tenant.Settings
		sess, cookie, err = session.Create(ctx, tx, session.New{UserID: f.User, AMR: f.AMR, AAL: f.AAL, Risk: f.Risk, Idle: set.Idle(), Max: set.Max(), Concurrent: set.Session.MaxConcurrent, Connection: f.Connection, Upstream: f.UpstreamSession, AuthTime: f.Since})
		if err != nil {
			return err
		}
		if err := s.remember(ctx, tx, st.User, f); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET last_login_at = now() WHERE tenant_id = $1 AND id = $2`, tx.Tenant, f.User); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{Type: "login.succeeded", Actor: "user:" + f.User.String(), Target: "session:" + sess.ID.String(),
			Data: map[string]any{"amr": f.AMR, "aal": f.AAL, "risk": f.Risk, "signals": f.Signals}})
	})
	return sess, cookie, returnTo, err
}

func (s *Service) remember(ctx context.Context, tx *db.Tx, user directory.User, f Flow) error {
	hash, err := hex.DecodeString(f.Device)
	if err != nil || len(hash) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO devices (tenant_id, user_id, hash, label, network) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (tenant_id, user_id, hash) DO UPDATE SET last_seen = now(), network = $5, label = $4`, tx.Tenant, user.ID, hash, audit.Agent(ctx), network(audit.IP(ctx))); err != nil {
		return err
	}
	if slices.Contains(f.Signals, "new_device") {
		return s.Notify(ctx, tx, user, "Your account was used to sign in on a new device.")
	}
	return nil
}

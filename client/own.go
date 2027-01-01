package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"
)

// Browser is what the application knows about the browser that it serves. Limits, risk rules, mails and
// the audit log go by it.
type Browser struct {
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	Device    string `json:"device,omitempty"` // a random value of at least 20 characters that the application keeps in a cookie of this browser
	Languages string `json:"-"`                // its header Accept-Language, or the language of the application's pages: reasons and mails come in it
}

type languages struct{} // key of a context

// Attempt is a sign-in on the application's own pages. Keep it on the server, or in an encrypted
// cookie, for this one browser.
type Attempt struct {
	Flow     string `json:"flow"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Strong   bool   `json:"strong,omitempty"`
}

// String leaves out the secrets, which do not belong in a log.
func (Attempt) String() string { return "Attempt[]" }

// Stage is where such a sign-in stands, for the application's page to show.
type Stage struct {
	Attempt       Attempt    `json:"-"`
	Step          string     `json:"step"`    // identify, second, confirm_email, password, enroll, blocked, done or linked
	Methods       []string   `json:"methods"` // what Answer takes now: password, passkey, email, provider, totp, sms, recovery, new_password, enroll_passkey, enroll_totp
	Kind          string     `json:"kind"`    // login, invite or recover
	User          *StageUser `json:"user"`    // once it is known who it is
	Providers     []Provider `json:"providers"`
	SignUp        bool       `json:"sign_up"` // people can register themselves
	MinPassword   int        `json:"min_password"`
	RecoveryCodes []string   `json:"recovery_codes"` // of a new second factor: show them once
	Person        *Person    `json:"-"`              // when it is done
}

type StageUser struct {
	Username string `json:"username"`
	Name     string `json:"name"`
}

// Provider is an account elsewhere that people can sign in with.
type Provider struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
	// Provider says whose sign it is, for an icon: google, github, microsoft, okta, oidc for any other …
	Provider string `json:"provider"`
}

// Person is who signed in, with their tokens.
type Person struct {
	Identity
	Tokens Tokens
}

// Wanted says what a sign-in is for.
type Wanted struct {
	Scope       string // default "openid profile email"
	Strong      bool   // with two factors
	Resource    string // the API that the access token is for, if not the application's own
	Hint        string // for Begin: a username or email address
	AccessToken string // for Begin: of somebody who is signed in. They confirm that it is them, and their session goes on
}

// Answer answers a step with one of its methods.
type Answer struct {
	Method   string            `json:"method"`
	Login    string            `json:"login,omitempty"`
	Password string            `json:"password,omitempty"` // for password and new_password
	Code     string            `json:"code,omitempty"`
	Response json.RawMessage   `json:"response,omitempty"` // for passkeys: what the browser returned
	Name     string            `json:"name,omitempty"`     // of a new passkey
	Query    map[string]string `json:"query,omitempty"`    // for provider: what came to the return address
}

// SignIn signs people in, registers them and gets them back in on the application's own pages. All of
// this happens on the application's server; the browser sees only what the application shows. The client
// needs the scope login, in its registration and in Options.Scopes. Of the refusals (*Error), the code
// "wrong" means that the answer was, "too_many_attempts" that there were too many, and "login_expired" that the
// person has to begin again.
type SignIn struct {
	c *Client
	b Browser
}

// SignIn is for one browser.
func (c *Client) SignIn(b Browser) SignIn { return SignIn{c, b} }

func (s SignIn) post(ctx context.Context, path string, in map[string]any, out any) error {
	in["browser"] = s.b
	_, err := s.c.Do(context.WithValue(ctx, languages{}, s.b.Languages), http.MethodPost, "/api/v1/login"+path, in, out)
	return err
}

func (w Wanted) begin() (Attempt, map[string]any) {
	at := Attempt{Nonce: random(), Verifier: random(), Strong: w.Strong}
	if w.Scope == "" {
		w.Scope = "openid profile email"
	}
	in := map[string]any{"scope": w.Scope, "nonce": at.Nonce, "code_challenge": challenge(at.Verifier)}
	for k, v := range map[string]string{"resource": w.Resource, "login_hint": w.Hint, "access_token": w.AccessToken} {
		if v != "" {
			in[k] = v
		}
	}
	if w.Strong {
		in["acr_values"] = "aal2"
	}
	return at, in
}

type rawStage struct {
	Stage
	Flow string `json:"flow"`
	Code string `json:"code"`
}

func (s SignIn) stage(ctx context.Context, at Attempt, r rawStage) (Stage, error) {
	switch r.Step {
	case "linked":
	case "done":
		t, err := s.c.Grant(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {r.Code}, "code_verifier": {at.Verifier}})
		if err != nil {
			return Stage{}, err
		}
		if at.Nonce == "" {
			return Stage{}, errors.New("wardreeve: the attempt has no nonce")
		}
		id, err := s.c.person(ctx, t, at.Nonce, at.Strong, time.Time{})
		if err != nil {
			return Stage{}, err
		}
		r.Person = &Person{id, t}
	default:
		if r.Attempt = at; r.Flow != "" {
			r.Attempt.Flow = r.Flow
		}
	}
	return r.Stage, nil
}

func (s SignIn) step(ctx context.Context, at Attempt, path string, in map[string]any) (Stage, error) {
	var r rawStage
	if err := s.post(ctx, path, in, &r); err != nil {
		return Stage{}, err
	}
	return s.stage(ctx, at, r)
}

// Begin begins. Keep Stage.Attempt for this browser, show Stage.Methods, and give what comes to Answer.
func (s SignIn) Begin(ctx context.Context, w Wanted) (Stage, error) {
	at, in := w.begin()
	return s.step(ctx, at, "", in)
}

// Step says where it stands, for a page that was loaded again.
func (s SignIn) Step(ctx context.Context, at Attempt) (Stage, error) {
	return s.step(ctx, at, "/step", map[string]any{"flow": at.Flow})
}

// Prepared is what a method needs before it can be answered. Only its own fields are set.
type Prepared struct {
	Options  json.RawMessage `json:"options"`  // for passkeys, to be given to the browser
	Key      string          `json:"key"`      // of an authenticator app
	URI      string          `json:"uri"`      // the same as an address
	QR       string          `json:"qr"`       // and as an image
	Location string          `json:"location"` // of a provider: send the browser there
}

// Prepare begins a method that needs it: passkey, enroll_passkey, enroll_totp, email and sms, which send
// a code, and provider. login is for email, and for provider without a slug: it finds the one of that
// domain, or returns no Location. returnTo is a redirect address of the client.
func (s SignIn) Prepare(ctx context.Context, at Attempt, method, login, provider, returnTo string) (out Prepared, err error) {
	err = s.post(ctx, "/prepare", map[string]any{"flow": at.Flow, "method": method, "login": login, "provider": provider, "return_to": returnTo}, &out)
	return out, err
}

// Answer answers a step.
func (s SignIn) Answer(ctx context.Context, at Attempt, a Answer) (Stage, error) {
	in := map[string]any{"flow": at.Flow}
	raw, err := json.Marshal(a)
	if err != nil {
		return Stage{}, err
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(raw, &fields)
	for k, v := range fields {
		in[k] = v
	}
	return s.step(ctx, at, "/answer", in)
}

// Register registers somebody. A link to finish it goes to their address; the answer is the same if they
// already have an account. name may be empty.
func (s SignIn) Register(ctx context.Context, username, email, name, password string) error {
	return s.post(ctx, "/register", map[string]any{"username": username, "email": email, "name": name, "password": password}, nil)
}

// Recover sends a recovery link, if there is such an account. The answer does not say.
func (s SignIn) Recover(ctx context.Context, login string) error {
	return s.post(ctx, "/recover", map[string]any{"login": login}, nil)
}

// Look says what a link from a mail is for: invite, recover, signup or verify. Ask this when the page
// opens, and Open the link after a click: mail scanners visit links too.
func (s SignIn) Look(ctx context.Context, token string) (string, error) {
	var out struct{ Purpose string }
	err := s.post(ctx, "/link", map[string]any{"token": token}, &out)
	return out.Purpose, err
}

// Opened is what became of a link.
type Opened struct {
	Purpose string
	Done    string // what happened, for the person
	Stage   *Stage // how it goes on, if it does
}

// Open opens a link from a mail, once.
func (s SignIn) Open(ctx context.Context, token string, w Wanted) (Opened, error) {
	at, in := w.begin()
	in["token"], in["open"] = token, true
	var r struct {
		Purpose, Done string
		Login         *rawStage
	}
	if err := s.post(ctx, "/link", in, &r); err != nil {
		return Opened{}, err
	}
	out := Opened{Purpose: r.Purpose, Done: r.Done}
	if r.Login != nil {
		st, err := s.stage(ctx, at, *r.Login)
		if err != nil {
			return Opened{}, err
		}
		out.Stage = &st
	}
	return out, nil
}

// End signs out: it ends the session (Identity.Session), here and in other applications.
func (s SignIn) End(ctx context.Context, session string) error {
	return s.post(ctx, "/end", map[string]any{"session": session}, nil)
}

// Account is somebody's own account, for the application's own pages about it. Reading needs the scope
// account of the person's token, changing how they sign in account.manage and a sign-in within the last
// hour, with their second factor if they have one; see Confirm.
type Account struct {
	c *Client
	b Browser
}

// Account is that of the person whose access token this is.
func (c *Client) Account(token string, b Browser) Account {
	return Account{&Client{issuer: c.issuer, browser: b, o: Options{HTTP: c.o.HTTP, Attempts: c.o.Attempts, RequestID: c.o.RequestID, Observe: c.o.Observe,
		Source: func(context.Context) (string, error) { return token, nil }}}, b}
}

// Confirm reports whether the error of a change means that the person must first confirm that it is them,
// and whether with two factors: SignIn.Begin with their access token, and then the change again.
func Confirm(err error) (strong, needed bool) {
	var e *Error
	if !errors.As(err, &e) || e.Code != "step_up_required" {
		return false, false
	}
	return slices.ContainsFunc(e.Required, func(o Obligation) bool { return o.Kind == "require_aal" }), true
}

// Me is somebody and how they sign in.
type Me struct {
	User        User            `json:"user"`
	Factors     Factors         `json:"factors"`
	MinPassword int             `json:"min_password"`
	Session     *AccountSession `json:"session"` // this one

	PendingEmail  string `json:"pending_email"`  // a new address, until its link was opened
	PasskeyDomain string `json:"passkey_domain"` // to which the passkeys belong
}

type User struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
}

type Factors struct {
	Password     bool     `json:"password"`
	Passkeys     []Factor `json:"passkeys"`
	TOTPs        []Factor `json:"totps"`
	RecoveryLeft int      `json:"recovery_codes_left"`
}

type Factor struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

type AccountSession struct {
	ID         string    `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
}

// Linked is an account elsewhere that signs the person in.
type Linked struct {
	Connection string    `json:"connection_id"` // for Unlink
	Name       string    `json:"connection"`
	Subject    string    `json:"subject"`
	CreatedAt  time.Time `json:"created_at"`
}

// Do sends any other request of the API as this person.
func (a Account) Do(ctx context.Context, method, path string, in, out any) error {
	_, err := a.c.Do(ctx, method, path, in, out)
	return err
}

func (a Account) me(ctx context.Context, method, path string, in, out any) error {
	return a.Do(ctx, method, "/api/v1/me"+path, in, out)
}

type object = map[string]any

func (a Account) Get(ctx context.Context) (out Me, err error) {
	err = a.me(ctx, "GET", "", nil, &out)
	return out, err
}
func (a Account) Rename(ctx context.Context, name string) error {
	return a.me(ctx, "PATCH", "", object{"name": name}, nil)
}

// SetEmail sends a link to a new address. Once it was opened, the account has that address; until then the old one
// stays, and Get names both.
func (a Account) SetEmail(ctx context.Context, email string) error {
	return a.me(ctx, "PUT", "/email", object{"email": email}, nil)
}

// VerifyEmail sends that link again.
func (a Account) VerifyEmail(ctx context.Context) error {
	return a.me(ctx, "POST", "/email/verify", object{}, nil)
}

// SetPassword also ends all other sessions.
func (a Account) SetPassword(ctx context.Context, password string) error {
	return a.me(ctx, "PUT", "/password", object{"password": password}, nil)
}

// RemovePassword needs a passkey to remain.
func (a Account) RemovePassword(ctx context.Context) error {
	return a.me(ctx, "DELETE", "/password", nil, nil)
}

// BeginPasskey returns the options for the browser, and what AddPasskey needs.
func (a Account) BeginPasskey(ctx context.Context) (ceremony string, options json.RawMessage, err error) {
	var out struct {
		Ceremony string
		Options  json.RawMessage
	}
	err = a.me(ctx, "POST", "/passkeys/options", object{}, &out)
	return out.Ceremony, out.Options, err
}

type codes struct {
	RecoveryCodes []string `json:"recovery_codes"`
}

// AddPasskey takes what the browser returned. The first second factor brings recovery codes, to be shown once.
func (a Account) AddPasskey(ctx context.Context, ceremony, name string, response json.RawMessage) ([]string, error) {
	var out codes
	err := a.me(ctx, "POST", "/passkeys", object{"ceremony": ceremony, "name": name, "response": response}, &out)
	return out.RecoveryCodes, err
}
func (a Account) RemovePasskey(ctx context.Context, id string) error {
	return a.me(ctx, "DELETE", "/passkeys/"+url.PathEscape(id), nil, nil)
}

// BeginTOTP returns the key for an authenticator app, also as an address and as an image.
func (a Account) BeginTOTP(ctx context.Context) (out Prepared, err error) {
	err = a.me(ctx, "POST", "/totp", object{}, &out)
	return out, err
}

// AddTOTP takes the app's first code. The first second factor brings recovery codes, to be shown once.
func (a Account) AddTOTP(ctx context.Context, name, code string) ([]string, error) {
	var out codes
	err := a.me(ctx, "POST", "/totp/confirm", object{"name": name, "code": code}, &out)
	return out.RecoveryCodes, err
}
func (a Account) RemoveTOTP(ctx context.Context, id string) error {
	return a.me(ctx, "DELETE", "/totp/"+url.PathEscape(id), nil, nil)
}

// NewRecoveryCodes replaces them.
func (a Account) NewRecoveryCodes(ctx context.Context) ([]string, error) {
	var out codes
	err := a.me(ctx, "POST", "/recovery-codes", object{}, &out)
	return out.RecoveryCodes, err
}

func (a Account) Sessions(ctx context.Context) ([]AccountSession, error) {
	var out struct{ Items []AccountSession }
	err := a.me(ctx, "GET", "/sessions", nil, &out)
	return out.Items, err
}
func (a Account) EndSession(ctx context.Context, id string) error {
	return a.me(ctx, "DELETE", "/sessions/"+url.PathEscape(id), nil, nil)
}

// EndOtherSessions ends every session and token but this one.
func (a Account) EndOtherSessions(ctx context.Context) error {
	return a.me(ctx, "DELETE", "/sessions", nil, nil)
}

// Linked returns the accounts elsewhere that sign this person in.
func (a Account) Linked(ctx context.Context) ([]Linked, error) {
	var out struct{ Items []Linked }
	err := a.me(ctx, "GET", "/identities", nil, &out)
	return out.Items, err
}

// Providers returns those that can be connected.
func (a Account) Providers(ctx context.Context) ([]Provider, error) {
	var out struct{ Items []Provider }
	err := a.me(ctx, "GET", "/connections", nil, &out)
	return out.Items, err
}

// Link begins connecting an account elsewhere: keep the attempt, send the browser to location, and give
// what comes back to SignIn.Answer with the method provider.
func (a Account) Link(ctx context.Context, provider, returnTo string) (at Attempt, location string, err error) {
	var out struct{ Flow, Location string }
	err = a.me(ctx, "POST", "/identities", object{"provider": provider, "return_to": returnTo, "browser": a.b}, &out)
	return Attempt{Flow: out.Flow}, out.Location, err
}

// Unlink takes Linked.Connection.
func (a Account) Unlink(ctx context.Context, connection string) error {
	return a.me(ctx, "DELETE", "/identities/"+url.PathEscape(connection), nil, nil)
}

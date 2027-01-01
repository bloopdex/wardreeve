package api

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/google/uuid"
)

// Browser is what an application tells about the browser that it serves. Limits, risk rules and the audit log go by it.
type Browser struct {
	IP        string `json:"ip,omitempty"`         // default: the address of the application, which all its people then share
	UserAgent string `json:"user_agent,omitempty"` //
	Device    string `json:"device,omitempty"`     // a random value that the application keeps in a cookie of this browser
}

// LoginBegin asks for a sign-in. The parameters are those of the authorization endpoint.
type LoginBegin struct {
	Scope         string `json:"scope"`
	Resource      string `json:"resource,omitempty"`
	CodeChallenge string `json:"code_challenge"` // S256
	Nonce         string `json:"nonce,omitempty"`
	ACR           string `json:"acr_values,omitempty"` // aal2: with a second factor
}

func (b LoginBegin) values() url.Values {
	v := url.Values{"scope": {b.Scope}, "code_challenge": {b.CodeChallenge}, "nonce": {b.Nonce}, "acr_values": {b.ACR}}
	if b.Resource != "" {
		v.Set("resource", b.Resource)
	}
	return v
}

// LoginStep is where a sign-in stands.
type LoginStep struct {
	Flow          string     `json:"flow,omitempty"` // secret; keep it on the server, or in a cookie that scripts cannot read
	Step          string     `json:"step"`           // identify, second, confirm_email, password, enroll, blocked, done, or linked
	Methods       []string   `json:"methods"`        // what /login/answer takes now
	Kind          string     `json:"kind,omitempty"` // login, invite or recover
	User          *LoginUser `json:"user,omitempty"` // once it is known who it is
	Providers     []Provider `json:"providers,omitempty"`
	SignUp        bool       `json:"sign_up,omitempty"` // registration is open
	MinPassword   int        `json:"min_password,omitempty"`
	RecoveryCodes []string   `json:"recovery_codes,omitempty"` // shown once
	Code          string     `json:"code,omitempty"`           // when done: for the token endpoint, for one minute
}

type LoginUser struct {
	Username string `json:"username"`
	Name     string `json:"name,omitempty"`
}

// LoginPrepared is what a method needs before it can be answered. Only its own fields are set.
type LoginPrepared struct {
	Options  any    `json:"options,omitempty"`  // for navigator.credentials
	Key      string `json:"key,omitempty"`      // of an authenticator app
	URI      string `json:"uri,omitempty"`      // the same as an address
	QR       string `json:"qr,omitempty"`       // and as an image
	Location string `json:"location,omitempty"` // of a provider: send the browser there
}

type LinkStart struct {
	Flow     string `json:"flow"`
	Location string `json:"location"`
}

// LinkOpened is what became of a link in a mail.
type LinkOpened struct {
	Purpose string     `json:"purpose"`         // invite, recover, signup or verify
	Done    string     `json:"done,omitempty"`  // what was done, for the person
	Login   *LoginStep `json:"login,omitempty"` // how it goes on
}

// first makes sure that the client itself calls, and that it may sign people in on its own pages.
// From here on, what happens is recorded as done by the client for the browser that it names.
func (c *Call) first(b Browser) (cl oauth.Client, err error) {
	// Browsers send this and servers do not: a page that calls here holds the secret, which everybody can read there.
	if c.r.Header.Get("Origin") != "" {
		return cl, problem(403, "not_for_browsers", "The application's server asks here, never the browser: the token of the application must not leave the server.")
	}
	if err = c.OAuth.DB.InTenant(c, c.Site.Tenant.ID, func(tx *db.Tx) error {
		if c.Caller.Client == "" {
			return db.ErrNotFound
		}
		cl, err = oauth.GetClient(c, tx, c.Caller.Client)
		return err
	}); err != nil && !errors.Is(err, db.ErrNotFound) {
		return cl, err
	}
	if err != nil || !slices.Contains(c.Caller.Scopes, oauth.ScopeLogin) || !cl.FirstParty() || cl.UserID == nil || *cl.UserID != c.Caller.User {
		return cl, problem(403, "insufficient_scope", "Only an application of the organization itself can do this, with a token of its own that has the scope "+oauth.ScopeLogin+".")
	}
	return cl, c.serving(cl.ID, b)
}

func (c *Call) serving(client string, b Browser) error {
	ip := b.IP
	if ip != "" {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			return bad("browser.ip is not an address")
		}
		ip = a.Unmap().WithZone("").String()
	}
	if b.Device != "" && len(b.Device) < 20 || len(b.Device) > 200 {
		return bad("browser.device is a random value of 20 to 200 characters")
	}
	c.Context = audit.WithOrigin(audit.Via(c.Context), "client:"+client, ip, b.UserAgent)
	return nil
}

func (b Browser) device() string {
	if b.Device == "" {
		return ""
	}
	return hex.EncodeToString(secret.Hash(b.Device))
}

// passkeySite is where the caller's pages ask for passkeys.
func (c *Call) passkeySite(tx *db.Tx) (authn.Site, error) {
	if c.Caller.Client == "" {
		return c.Site.Site, nil
	}
	cl, err := oauth.GetClient(c, tx, c.Caller.Client)
	if err == nil && len(cl.Settings.LoginOrigins) == 0 {
		err = bad("passkeys need login_origins in the settings of the client: the addresses of its own pages")
	}
	return cl.Site(c.Site), err
}

func (s *Server) login() []Route {
	return []Route{
		route("POST", "/api/v1/login", "", "Begin a sign-in on the application's own pages, or confirm a session again", func(c *Call, in struct {
			LoginBegin
			LoginHint   string  `json:"login_hint,omitempty"`
			AccessToken string  `json:"access_token,omitempty"` // of the person who is signed in, to confirm it is them and go on with the same session
			Browser     Browser `json:"browser"`
		}) (out LoginStep, err error) {
			cl, err := c.first(in.Browser)
			if err != nil {
				return out, err
			}
			f := authn.Flow{Kind: "login", Own: true, Client: cl.ID, App: cl.AppName, Hint: in.LoginHint, Device: in.Browser.device()}
			err = c.OAuth.DB.InTenant(c, c.Site.Tenant.ID, func(tx *db.Tx) (err error) {
				if f.Want, f.MinAAL, err = c.OAuth.Want(c, tx, c.Site, cl, in.values()); err != nil {
					return err
				}
				if in.AccessToken != "" {
					t, err := c.OAuth.Inspect(c, tx, c.Site, in.AccessToken)
					if errors.Is(err, oauth.ErrToken) {
						return problem(400, "invalid", "The access token of the person is not valid.")
					} else if err != nil {
						return err
					}
					sid, _ := uuid.Parse(t.Session)
					if t.Client != cl.ID || sid == uuid.Nil {
						return bad("access_token does not come from a session of this client")
					}
					f.Session, f.Fixed = sid, true
					if f.User, err = uuid.Parse(t.Subject); err != nil {
						return err
					}
				}
				out.Flow, err = c.OAuth.Authn.Begin(c, tx, f)
				return err
			})
			if err != nil {
				return out, err
			}
			return c.loginStep(cl, out.Flow, nil)
		}, scope(oauth.ScopeLogin), noTx),

		route("POST", "/api/v1/login/step", "", "What comes next in a sign-in", func(c *Call, in struct {
			Flow    string  `json:"flow"`
			Browser Browser `json:"browser"`
		}) (LoginStep, error) {
			cl, err := c.first(in.Browser)
			if err != nil {
				return LoginStep{}, err
			}
			return c.loginStep(cl, in.Flow, nil)
		}, scope(oauth.ScopeLogin), noTx),

		route("POST", "/api/v1/login/prepare", "", "What a method needs first: passkey options, a key for an authenticator app, a code by mail or SMS, or the address of a provider", func(c *Call, in struct {
			Flow     string  `json:"flow"`
			Method   string  `json:"method"`              // passkey, email, sms, enroll_passkey, enroll_totp or provider
			Login    string  `json:"login,omitempty"`     // of someone not yet known: for email, or to find the provider of their domain
			Provider string  `json:"provider,omitempty"`  // short name of the connection
			ReturnTo string  `json:"return_to,omitempty"` // for a provider: a redirect address of the client, which gets the answer
			Browser  Browser `json:"browser"`
		}) (out LoginPrepared, err error) {
			cl, err := c.first(in.Browser)
			if err != nil {
				return out, err
			}
			a, t, key, at := c.OAuth.Authn, c.Site.Tenant.ID, authn.OwnKey(cl.ID, in.Flow), cl.Site(c.Site)
			if strings.HasSuffix(in.Method, "passkey") && len(at.Origins) == 0 {
				return out, bad("passkeys need login_origins in the settings of the client: the addresses of its own pages")
			}
			switch in.Method {
			case "passkey":
				out.Options, err = a.PasskeyOptions(c, t, key, at)
			case "enroll_passkey":
				out.Options, err = a.EnrollPasskey(c, t, key, at)
			case "enroll_totp":
				if out.Key, out.URI, err = a.EnrollTOTP(c, t, key, at); err == nil {
					out.QR = authn.QR(out.URI)
				}
			case "email", "sms":
				err = a.SendCode(c, t, key, in.Method, strings.TrimSpace(in.Login))
			case "provider":
				out.Location, err = c.toProvider(cl, key, in.Provider, strings.TrimSpace(in.Login), in.ReturnTo)
			default:
				err = bad("method is passkey, email, sms, enroll_passkey, enroll_totp or provider")
			}
			return out, err
		}, scope(oauth.ScopeLogin), noTx),

		route("POST", "/api/v1/login/answer", "", "Answer a step. The last answer brings the authorization code", func(c *Call, in struct {
			Flow     string            `json:"flow"`
			Method   string            `json:"method"` // one of the methods of the step
			Login    string            `json:"login,omitempty"`
			Password string            `json:"password,omitempty"` // for password and new_password
			Code     string            `json:"code,omitempty"`     // for totp, recovery, email, sms and enroll_totp
			Response json.RawMessage   `json:"response,omitempty"` // for passkey and enroll_passkey: what the browser gave
			Name     string            `json:"name,omitempty"`     // of a new passkey
			Query    map[string]string `json:"query,omitempty"`    // for provider: the parameters that came to return_to
			Browser  Browser           `json:"browser"`
		}) (LoginStep, error) {
			cl, err := c.first(in.Browser)
			if err != nil {
				return LoginStep{}, err
			}
			a, t, key, at := c.OAuth.Authn, c.Site.Tenant.ID, authn.OwnKey(cl.ID, in.Flow), cl.Site(c.Site)
			var codes []string
			switch in.Method {
			case "password":
				var st authn.Step
				if err = c.OAuth.DB.InTenant(c, t, func(tx *db.Tx) (err error) { st, err = a.Next(c, tx, key); return err }); err != nil {
					break
				}
				if in.Login = strings.TrimSpace(in.Login); st.Flow.Fixed {
					in.Login = st.User.Username
				}
				err = a.Password(c, t, key, in.Login, in.Password)
			case "passkey":
				err = a.Passkey(c, t, key, at, in.Response)
			case "totp", "recovery", "email", "sms":
				err = a.Code(c, t, key, in.Method, in.Code)
			case "new_password":
				_, err = a.ChangePassword(c, t, key, in.Password)
			case "enroll_passkey":
				codes, _, err = a.EnrollPasskeyFinish(c, t, key, at, in.Name, in.Response)
			case "enroll_totp":
				codes, err = a.EnrollTOTPFinish(c, t, key, in.Code)
			case "provider":
				q := url.Values{}
				for k, v := range in.Query {
					q.Set(k, v)
				}
				var linked bool
				if linked, err = c.Fed.Callback(c, t, key, "", q, c.Site.Site); err == nil && linked {
					return LoginStep{Step: "linked", Methods: []string{}}, nil
				}
			default:
				err = bad("the method is not one of those that the step names")
			}
			if err != nil {
				return LoginStep{}, err
			}
			return c.loginStep(cl, in.Flow, codes)
		}, scope(oauth.ScopeLogin), noTx),

		route("POST", "/api/v1/login/register", "", "Register a new person. A link to finish it goes to their address; the answer is the same if they have an account", func(c *Call, in struct {
			Username string  `json:"username"`
			Email    string  `json:"email"`
			Name     string  `json:"name,omitempty"`
			Password string  `json:"password"`
			Browser  Browser `json:"browser"`
		}) (none, error) {
			cl, err := c.first(in.Browser)
			if err != nil {
				return none{}, err
			}
			return none{}, c.OAuth.Authn.SignUp(c, c.Site.Tenant.ID, c.Site.Site, strings.TrimSpace(in.Username), strings.TrimSpace(in.Email), strings.TrimSpace(in.Name), in.Password, cl.ID)
		}, scope(oauth.ScopeLogin), noTx),

		route("POST", "/api/v1/login/recover", "", "Send a recovery link, if the account exists and has a confirmed address. The answer does not say", func(c *Call, in struct {
			Login   string  `json:"login"`
			Browser Browser `json:"browser"`
		}) (none, error) {
			cl, err := c.first(in.Browser)
			if err != nil {
				return none{}, err
			}
			return none{}, c.OAuth.Authn.Recover(c, c.Site.Tenant.ID, c.Site.Site, strings.TrimSpace(in.Login), cl.ID)
		}, scope(oauth.ScopeLogin), noTx),

		route("POST", "/api/v1/login/link", "", "Look at a link from a mail, or open it, once", func(c *Call, in struct {
			LoginBegin
			Token   string  `json:"token"`
			Open    bool    `json:"open,omitempty"` // only after a click: mail scanners visit links too
			Browser Browser `json:"browser"`
		}) (out LinkOpened, err error) {
			cl, err := c.first(in.Browser)
			if err != nil {
				return out, err
			}
			f := authn.Flow{Own: true, Client: cl.ID, App: cl.AppName, Device: in.Browser.device()}
			if err := c.OAuth.DB.InTenant(c, c.Site.Tenant.ID, func(tx *db.Tx) (err error) {
				if out.Purpose, _, err = authn.PeekLink(c, tx, in.Token); err != nil || !in.Open || out.Purpose == "verify" {
					return err
				}
				f.Want, f.MinAAL, err = c.OAuth.Want(c, tx, c.Site, cl, in.values())
				return err
			}); err != nil || !in.Open {
				return out, err
			}
			flow, done, err := c.OAuth.Authn.OpenLink(c, c.Site.Tenant.ID, in.Token, f)
			if out.Done = done; err != nil || flow == "" {
				return out, err
			}
			st, err := c.loginStep(cl, flow, nil)
			out.Login = &st
			return out, err
		}, scope(oauth.ScopeLogin), noTx),

		route("POST", "/api/v1/login/end", "", "Sign out: end a session in which this application signed somebody in", func(c *Call, in struct {
			Session uuid.UUID `json:"session"` // sid of the ID token
			Browser Browser   `json:"browser"`
		}) (none, error) {
			cl, err := c.first(in.Browser)
			if err != nil {
				return none{}, err
			}
			return none{}, c.OAuth.DB.InTenant(c, c.Site.Tenant.ID, func(tx *db.Tx) error {
				ids, err := db.Column[uuid.UUID](c, tx, `SELECT DISTINCT session_id FROM grants WHERE tenant_id = $1 AND session_id = $2 AND client_id = $3`, tx.Tenant, in.Session, cl.ID)
				if err != nil {
					return err
				}
				// Access while the person is away ends here as well: they are leaving this application.
				if _, err := session.TakeBack(c, tx, "g.session_id = $2 AND g.client_id = $3", in.Session, cl.ID); err != nil {
					return err
				}
				return session.End(c, tx, "signed_out", ids...)
			})
		}, scope(oauth.ScopeLogin), noTx),
	}
}

// loginStep says what comes next, and finishes if nothing does.
func (c *Call) loginStep(cl oauth.Client, flow string, codes []string) (LoginStep, error) {
	key := authn.OwnKey(cl.ID, flow)
	var st authn.Step
	var buttons []federation.Connection
	if err := c.OAuth.DB.InTenant(c, c.Site.Tenant.ID, func(tx *db.Tx) (err error) {
		if st, err = c.OAuth.Authn.Next(c, tx, key); err != nil {
			return err
		}
		buttons, err = federation.Buttons(c, tx)
		return err
	}); err != nil {
		return LoginStep{}, err
	}
	set := st.Tenant.Settings.Login
	out := LoginStep{Flow: flow, Step: st.Name, Kind: st.Flow.Kind, Methods: []string{}, RecoveryCodes: codes}
	if st.User.ID != uuid.Nil {
		out.User = &LoginUser{st.User.Username, st.User.Name}
	}
	offer := func(ok bool, m string) {
		if ok {
			out.Methods = append(out.Methods, m)
		}
	}
	keys, fixed, fresh := len(cl.Settings.LoginOrigins) > 0, st.Flow.Fixed, st.Flow.Kind != "login"
	switch st.Name {
	case "identify":
		password := !set.NoPassword && (!fixed || st.Factors.Password)
		if !set.NoPassword && !password {
			known, err := c.hasDirectory()
			if err != nil {
				return out, err
			}
			password = known
		}
		offer(password, "password")
		offer(keys && (!fixed || len(st.Factors.Passkeys) > 0), "passkey")
		offer(st.EmailCode, "email")
		offer(len(buttons) > 0, "provider")
		out.SignUp = set.SignUp && !fixed
		for _, b := range buttons {
			out.Providers = append(out.Providers, Provider{b.ID, b.Slug, b.Name, b.Provider()})
		}
	case "second":
		offer(keys && len(st.Factors.Passkeys) > 0, "passkey")
		offer(len(st.Factors.TOTPs) > 0, "totp")
		offer(st.SMSCode, "sms")
		offer(st.Factors.RecoveryLeft > 0, "recovery")
	case "confirm_email":
		offer(true, "email")
	case "password":
		out.MinPassword = st.MinPassword
		offer(true, "new_password")
		offer(keys && fresh, "enroll_passkey")
	case "enroll":
		offer(keys, "enroll_passkey")
		offer(!fresh && !set.NoPassword, "enroll_totp")
	case "done":
		out.Flow = ""
		var refused error
		_, _, _, err := c.OAuth.Authn.FinishThen(c, c.Site.Tenant.ID, key, func(tx *db.Tx, f authn.Flow, sess session.Session) (err error) {
			out.Code, refused, err = c.OAuth.Answer(c, tx, c.Site, cl, f.Want, sess)
			return err
		})
		if err == nil {
			err = refused
		}
		return out, err
	}
	return out, nil
}

// hasDirectory reports whether a password may be one that a directory knows.
func (c *Call) hasDirectory() (ok bool, err error) {
	err = c.OAuth.DB.InTenant(c, c.Site.Tenant.ID, func(tx *db.Tx) error {
		return tx.QueryRow(c, `SELECT EXISTS (SELECT 1 FROM connections WHERE tenant_id = $1 AND kind = 'ldap' AND enabled)`, tx.Tenant).Scan(&ok)
	})
	return ok, err
}

// toProvider returns the address of a provider, or nothing if none speaks for the domain of login.
func (c *Call) toProvider(cl oauth.Client, key, slug, login, to string) (string, error) {
	var state string
	if err := c.OAuth.DB.InTenant(c, c.Site.Tenant.ID, func(tx *db.Tx) (err error) {
		if slug == "" {
			p, err := federation.ForEmail(c, tx, login)
			if err != nil || p == nil {
				return err
			}
			slug = p.Slug
		}
		state, err = oauth.Away(c, tx, cl, slug, to)
		return err
	}); err != nil || slug == "" {
		return "", err
	}
	if login != "" {
		if err := c.OAuth.Authn.With(c, c.Site.Tenant.ID, key, func(_ *db.Tx, f *authn.Flow) error { f.Hint = login; return nil }); err != nil {
			return "", err
		}
	}
	return c.Fed.Start(c, c.Site.Tenant.ID, key, slug, c.Site.Site, state)
}

// linkAccount begins connecting an account elsewhere to the person whose token this is.
func (c *Call) linkAccount(slug, to string, b Browser) (out LinkStart, err error) {
	var cl oauth.Client
	if err := c.OAuth.DB.InTenant(c, c.Site.Tenant.ID, func(tx *db.Tx) (err error) {
		if cl, err = oauth.GetClient(c, tx, c.Caller.Client); errors.Is(err, db.ErrNotFound) || err == nil && !slices.Contains(cl.Settings.Scopes, oauth.ScopeLogin) {
			return problem(403, "insufficient_scope", "This is for applications with their own sign-in pages; others lead people to the account page.")
		} else if err != nil {
			return err
		}
		c.Tx = tx
		defer func() { c.Tx = nil }()
		if _, err := c.strong(); err != nil {
			return err
		}
		if err := c.serving(cl.ID, b); err != nil {
			return err
		}
		out.Flow, err = c.OAuth.Authn.Begin(c, tx, authn.Flow{Kind: "link", Own: true, Client: cl.ID, User: c.Caller.User, Fixed: true, Session: c.Caller.From, Device: b.device()})
		return err
	}); err != nil {
		return out, err
	}
	out.Location, err = c.toProvider(cl, authn.OwnKey(cl.ID, out.Flow), slug, "", to)
	if err == nil && out.Location == "" {
		err = bad("provider is missing")
	}
	return out, err
}

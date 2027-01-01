package api

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/governance"
	"github.com/bloopdex/wardreeve/internal/mail"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/ops"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/google/uuid"
)

// Me is the signed-in caller.
type Me struct {
	User        directory.User   `json:"user"`
	Tenant      TenantInfo       `json:"tenant"`
	Session     *session.Session `json:"session,omitempty"`
	Factors     *authn.Factors   `json:"factors,omitempty"`
	Roles       []Held           `json:"roles"`
	MinPassword int              `json:"min_password"`
	SelfDelete  bool             `json:"self_delete"` // DELETE /api/v1/me is allowed

	PendingEmail  string `json:"pending_email,omitempty"` // a new address, until its link was opened
	PasskeyDomain string `json:"passkey_domain"`          // to which the passkeys belong, for the signal methods of WebAuthn
}

// Changing is an account whose address is about to change.
type Changing struct {
	directory.User
	Pending string `json:"pending_email"`
}

type TenantInfo struct {
	ID   uuid.UUID `json:"id"`
	Slug string    `json:"slug"`
	Name string    `json:"name"`
	Base string    `json:"base"`
}

// Held is a role somebody has, directly or through a group.
type Held struct {
	Role        string    `json:"role"`
	Scope       authz.Ref `json:"scope"`
	Permissions []string  `json:"permissions"`
}

func held(gs []authz.Grant, err error) ([]Held, error) {
	out := make([]Held, len(gs))
	for i, g := range gs {
		out[i] = Held{g.Role, g.Scope, g.Effective}
	}
	return out, err
}

func (c *Call) me() (directory.User, error) { return directory.GetUser(c, c.Tx, c.Caller.User) }

type byID struct {
	ID uuid.UUID `path:"id"`
}

type codes struct {
	RecoveryCodes []string `json:"recovery_codes,omitempty"` // shown once
}

func (s *Server) me() []Route {
	return []Route{
		route("GET", "/api/v1/me", "", "The caller, with roles and sign-in methods", func(c *Call, _ none) (out Me, err error) {
			if out.User, err = c.me(); err != nil {
				return out, err
			}
			t := c.Site.Tenant
			out.SelfDelete = t.Settings.Lifecycle.SelfDelete && out.User.ManagedBy == ""
			out.Tenant, out.Session = TenantInfo{t.ID, t.Slug, t.Name, c.Site.Base}, c.Caller.Sess
			f, err := authn.GetFactors(c, c.Tx, c.Caller.User)
			if err != nil {
				return out, err
			}
			if out.PendingEmail, err = authn.PendingEmail(c, c.Tx, c.Caller.User); err != nil {
				return out, err
			}
			out.PasskeyDomain = c.Site.PasskeyDomain()
			if at, err := c.passkeySite(c.Tx); err == nil { // that of the application that asks, if it has pages of its own
				out.PasskeyDomain = at.PasskeyDomain()
			}
			out.Factors, out.MinPassword = &f, authn.MinPassword(t.Settings, f)
			out.Roles, err = held(authz.Grants(c, c.Tx, authz.Node{Ref: authz.Ref{Type: "user", ID: c.Caller.User.String()}}))
			return out, err
		}, scope(oauth.ScopeAccount)),
		route("PATCH", "/api/v1/me", "", "Change your name, or the language you read; empty: that of the browser", func(c *Call, in struct {
			Name     *string `json:"name,omitempty"`
			Language *string `json:"language,omitempty"`
		}) (directory.User, error) {
			u, err := c.me()
			if err != nil {
				return u, err
			}
			if in.Name != nil {
				u.Name = *in.Name
			}
			if in.Language != nil {
				u.Language = *in.Language
			}
			return c.OAuth.Authn.Dir.UpdateUser(c, c.Tx, u)
		}, scope(oauth.ScopeAccount)),
		route("GET", "/api/v1/me/export", "", "Everything that is kept about you, as one JSON document. Sign-in secrets are not in it", func(c *Call, _ none) (stream, error) {
			if _, err := c.strong(); err != nil {
				return nil, err
			}
			raw, err := ops.PersonalData(c, c.Tx, c.Caller.User)
			if err != nil {
				return nil, err
			}
			if err := audit.Record(c, c.Tx, audit.Event{Type: "user.data_exported", Target: "user:" + c.Caller.User.String()}); err != nil {
				return nil, err
			}
			return func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Disposition", `attachment; filename="my-data.json"`)
				w.Header().Set("Cache-Control", "no-store")
				w.Write(raw)
			}, nil
		}, manage, snap),
		route("DELETE", "/api/v1/me", "", "Delete your account for good, if the organization allows it", func(c *Call, _ none) (none, error) {
			u, err := c.strong()
			if err != nil {
				return none{}, err
			}
			if !c.Site.Tenant.Settings.Lifecycle.SelfDelete {
				return none{}, problem(403, "not_allowed", "Accounts are managed by your organization. Ask an administrator to delete yours.")
			}
			if u.ManagedBy != "" {
				return none{}, problem(403, "not_allowed", "Your account comes from your organization's directory, which would make it again. Ask an administrator.")
			}
			if u.Email != nil && u.EmailVerified {
				if err := mail.Queue(c, c.Tx, c.OAuth.Authn.Box, "email", *u.Email, u.Reads(c), "deleted", map[string]string{"Tenant": c.Site.Tenant.Name, "Username": u.Username, "Time": time.Now().UTC().Format("2006-01-02 15:04 UTC")}); err != nil {
					return none{}, err
				}
			}
			// Everybody may give up what they hold, whatever it is. The last owner still cannot.
			c.gone = true
			return none{}, c.OAuth.Authn.Dir.DeleteUser(authz.AsSystem(c), c.Tx, u.ID)
		}, manage, fresh),
		route("PUT", "/api/v1/me/email", "", "Change your address. It counts once the link that is sent there was opened; until then the old one stays", func(c *Call, in struct {
			Email string `json:"email"`
		}) (out Changing, err error) {
			if _, err := directory.EmailKey(in.Email); err != nil {
				return out, err
			}
			if err := c.OAuth.Authn.RoomForMail(c, c.Site.Tenant.ID, c.Caller.User, in.Email); err != nil {
				return out, err
			}
			return out, c.begin(func() (err error) {
				if out.User, err = c.strong(); err != nil {
					return err
				}
				out.Pending = in.Email
				return c.OAuth.Authn.ChangeEmail(c, c.Tx, c.Site.Site, out.User, c.Caller.Client, in.Email)
			})
		}, manage, noTx),
		route("POST", "/api/v1/me/email/verify", "", "Send the link again", func(c *Call, _ none) (none, error) {
			if err := c.OAuth.Authn.RoomForMail(c, c.Site.Tenant.ID, c.Caller.User, c.Caller.User.String()); err != nil {
				return none{}, err
			}
			return none{}, c.begin(func() error {
				u, err := c.me()
				if err != nil {
					return err
				}
				return c.OAuth.Authn.VerifyEmail(c, c.Tx, c.Site.Site, u, c.Caller.Client)
			})
		}, manage, noTx),

		route("PUT", "/api/v1/me/password", "", "Set a new password and end all other sessions", func(c *Call, in struct {
			Password string `json:"password"`
		}) (none, error) {
			if err := c.OAuth.Authn.CheckBreached(c, in.Password); err != nil {
				return none{}, err
			}
			return none{}, c.begin(func() error {
				u, err := c.strong()
				if err != nil {
					return err
				}
				if err := c.OAuth.Authn.SetPassword(c, c.Tx, u, in.Password, false); err != nil {
					return err
				}
				if err := session.EndUser(c, c.Tx, u.ID, "password_changed", c.keep()); err != nil {
					return err
				}
				return c.OAuth.Authn.Notify(c, c.Tx, u, "The password of your account was changed.")
			})
		}, manage, noTx),
		route("DELETE", "/api/v1/me/password", "", "Remove your password; a passkey must remain", func(c *Call, _ none) (none, error) {
			u, err := c.strong()
			if err != nil {
				return none{}, err
			}
			return none{}, c.OAuth.Authn.RemovePassword(c, c.Tx, u)
		}, manage),
		route("POST", "/api/v1/me/passkeys/options", "", "Begin adding a passkey", func(c *Call, _ none) (out PasskeyStart, err error) {
			u, err := c.strong()
			if err != nil {
				return out, err
			}
			at, err := c.passkeySite(c.Tx)
			if err != nil {
				return out, err
			}
			opt, sess, err := c.OAuth.Authn.BeginPasskey(c, c.Tx, at, u)
			if err != nil {
				return out, err
			}
			out.Options = opt
			out.Ceremony, err = authn.Issue(c, c.Tx, "passkey", u.ID, sess, 5*time.Minute)
			return out, err
		}, manage),
		route("POST", "/api/v1/me/passkeys", "", "Finish adding a passkey", func(c *Call, in struct {
			Ceremony string          `json:"ceremony"`
			Name     string          `json:"name"`
			Response json.RawMessage `json:"response"`
		}) (codes, error) {
			u, err := c.strong()
			if err != nil {
				return codes{}, err
			}
			t, err := authn.Redeem(c, c.Tx, in.Ceremony)
			if err != nil {
				return codes{}, err
			}
			if t.Purpose != "passkey" || t.UserID == nil || *t.UserID != u.ID {
				return codes{}, bad("the ceremony has expired; begin again")
			}
			at, err := c.passkeySite(c.Tx)
			if err != nil {
				return codes{}, err
			}
			if _, err := c.OAuth.Authn.FinishPasskey(c, c.Tx, at, u, t.Data, in.Name, in.Response); err != nil {
				return codes{}, err
			}
			return c.firstCodes(u)
		}, manage),
		route("DELETE", "/api/v1/me/passkeys/{id}", "", "Remove a passkey", func(c *Call, in struct {
			ID authn.KeyID `path:"id"`
		}) (none, error) {
			return none{}, c.removeFactor("passkey", in.ID)
		}, manage),
		route("POST", "/api/v1/me/totp", "", "Begin adding an authenticator app", func(c *Call, _ none) (out TOTPStart, err error) {
			u, err := c.strong()
			if err != nil {
				return out, err
			}
			_, out.Key, out.URI, err = c.OAuth.Authn.BeginTOTP(c, c.Tx, u, c.Site.Tenant.Name)
			out.QR = authn.QR(out.URI)
			return out, err
		}, manage),
		route("POST", "/api/v1/me/totp/confirm", "", "Finish adding an authenticator app with its first code", func(c *Call, in struct {
			Name string `json:"name"`
			Code string `json:"code"`
		}) (codes, error) {
			u, err := c.strong()
			if err != nil {
				return codes{}, err
			}
			if err := c.OAuth.Authn.ConfirmTOTP(c, c.Tx, u, in.Name, in.Code); err != nil {
				return codes{}, err
			}
			return c.firstCodes(u)
		}, manage),
		route("DELETE", "/api/v1/me/totp/{id}", "", "Remove an authenticator app", func(c *Call, in byID) (none, error) {
			return none{}, c.removeFactor("totp", in.ID[:])
		}, manage),
		route("POST", "/api/v1/me/recovery-codes", "", "Replace your recovery codes", func(c *Call, _ none) (codes, error) {
			u, err := c.strong()
			if err != nil {
				return codes{}, err
			}
			list, err := c.OAuth.Authn.NewRecoveryCodes(c, c.Tx, u)
			if err != nil {
				return codes{}, err
			}
			return codes{list}, c.OAuth.Authn.Notify(c, c.Tx, u, "The recovery codes of your account were replaced. The old ones no longer work.")
		}, manage),

		route("GET", "/api/v1/me/sessions", "", "Your sessions", func(c *Call, _ none) (Page[session.Session], error) {
			return all(session.List(c, c.Tx, c.Caller.User))
		}, scope(oauth.ScopeAccount)),
		route("DELETE", "/api/v1/me/sessions/{id}", "", "End one of your sessions", func(c *Call, in byID) (none, error) {
			return none{}, c.endSession(c.Caller.User, in.ID)
		}, scope(oauth.ScopeAccount)),
		route("DELETE", "/api/v1/me/sessions", "", "End all your other sessions and every token", func(c *Call, _ none) (none, error) {
			return none{}, session.EndUser(c, c.Tx, c.Caller.User, "signed_out_everywhere", c.keep())
		}, scope(oauth.ScopeAccount)),
		route("GET", "/api/v1/me/applications", "", "The organization's own applications that you may sign in to, with where to go", func(c *Call, _ none) (Page[MyApplication], error) {
			return all(c.myApplications(s.OAuth.Authz))
		}, scope(oauth.ScopeAccount)),
		route("GET", "/api/v1/me/consents", "", "Applications you have allowed to act for you", func(c *Call, _ none) (Page[oauth.Consented], error) {
			return all(oauth.Consents(c, c.Tx, c.Caller.User))
		}, scope(oauth.ScopeAccount)),
		route("DELETE", "/api/v1/me/consents/{client}", "", "Withdraw an application's access", func(c *Call, in struct {
			Client string `path:"client"`
		}) (none, error) {
			return none{}, oauth.WithdrawConsent(c, c.Tx, c.Caller.User, in.Client)
		}),
		route("GET", "/api/v1/me/clients/{client}", "", "Name and home page of an application, to lead back to it", func(c *Call, in struct {
			Client string `path:"client"`
		}) (Home, error) {
			cl, err := oauth.GetClient(c, c.Tx, in.Client)
			if err == nil && !cl.Enabled {
				err = db.ErrNotFound
			}
			return Home{cl.Settings.Name, cl.Settings.URI}, err
		}),
		route("GET", "/api/v1/me/identities", "", "Accounts elsewhere that sign you in", func(c *Call, _ none) (Page[federation.Link], error) {
			return all(federation.Links(c, c.Tx, c.Caller.User))
		}, scope(oauth.ScopeAccount)),
		route("POST", "/api/v1/me/identities", "", "For applications with their own account pages: begin connecting an account elsewhere. The answer goes to /login/answer", func(c *Call, in struct {
			Provider string  `json:"provider"`  // short name of the connection
			ReturnTo string  `json:"return_to"` // a redirect address of the client
			Browser  Browser `json:"browser"`
		}) (LinkStart, error) {
			return c.linkAccount(in.Provider, in.ReturnTo, in.Browser)
		}, manage, noTx),
		route("GET", "/api/v1/me/connections", "", "Providers whose accounts can be connected to yours, from the sign-in pages", func(c *Call, _ none) (Page[Provider], error) {
			cs, err := federation.Buttons(c, c.Tx)
			out := make([]Provider, len(cs))
			for i, x := range cs {
				out[i] = Provider{x.ID, x.Slug, x.Name, x.Provider()}
			}
			return Page[Provider]{Items: out}, err
		}, manage),
		route("DELETE", "/api/v1/me/identities/{id}", "", "Disconnect an account elsewhere", func(c *Call, in byID) (none, error) {
			if _, err := c.strong(); err != nil {
				return none{}, err
			}
			if err := federation.Unlink(c, c.Tx, c.Caller.User, in.ID); err != nil {
				return none{}, err
			}
			return none{}, c.Notify("An account at another provider was disconnected from your account.")
		}, manage),
		route("GET", "/api/v1/me/activity", "", "What happened to your account", func(c *Call, in struct {
			After uuid.UUID `query:"after"`
			Limit int       `query:"limit"`
		}) (Page[audit.Row], error) {
			n := limited(in.Limit)
			rows, err := audit.List(c, c.Tx, audit.Filter{Target: "user:" + c.Caller.User.String(), Before: in.After, Limit: n, Personal: true})
			if err != nil {
				return Page[audit.Row]{}, err
			}
			for i := range rows {
				if rows[i].Actor != "user:"+c.Caller.User.String() {
					rows[i].Personal = nil // the address of an administrator is not theirs to see
				}
			}
			return page(rows, n, func(r audit.Row) string { return r.ID.String() }), nil
		}, scope(oauth.ScopeAccount)),

		route("GET", "/api/v1/me/tokens", "", "Your API tokens", func(c *Call, _ none) (Page[APIToken], error) {
			return all(apiTokens(c, c.Caller.User))
		}),
		route("POST", "/api/v1/me/tokens", "", "Make an API token", func(c *Call, in NewToken) (APIToken, error) {
			if _, err := c.strong(); err != nil {
				return APIToken{}, err
			}
			t, err := makeToken(c, c.Caller.User, in)
			if err != nil {
				return t, err
			}
			return t, c.Notify("The API token “" + t.Name + "” was made for your account.")
		}, browser, created),
		route("DELETE", "/api/v1/me/tokens/{id}", "", "Revoke an API token", func(c *Call, in byID) (none, error) {
			return none{}, revokeToken(c, c.Caller.User, in.ID)
		}),

		route("GET", "/api/v1/me/delegations", "", "Authority you gave to others, or received", func(c *Call, _ none) (MyDelegations, error) {
			ds, err := authz.Delegations(c, c.Tx, c.Caller.User)
			if err != nil {
				return MyDelegations{}, err
			}
			var who []authz.Ref
			for _, d := range ds {
				who = append(who, authz.Ref{Type: "user", ID: d.DelegatorID.String()})
				if d.DelegateeID != nil {
					who = append(who, authz.Ref{Type: "user", ID: d.DelegateeID.String()})
				}
			}
			names, err := c.names(who, true)
			if err != nil {
				return MyDelegations{}, err
			}
			// What an object is called is for those who may use it, so ask for whoever let somebody act.
			var asked []authz.Request
			for _, d := range ds {
				if d.ObjectID != "*" && d.DelegatorID == c.Caller.User && len(asked) < maxQuestions {
					asked = append(asked, authz.Request{Principal: d.DelegatorID.String(), Action: d.Actions[0], Resource: authz.Resource{Ref: authz.Ref{Type: d.ObjectType, ID: d.ObjectID}}, Session: c.Caller.Auth})
				}
			}
			if len(asked) > 0 {
				answers, err := c.OAuth.Authz.CheckTx(c, c.Tx, asked, authz.Options{})
				if err != nil {
					return MyDelegations{}, err
				}
				var mine []authz.Ref
				for i, a := range answers {
					if a.Allowed {
						mine = append(mine, asked[i].Resource.Ref)
					}
				}
				more, err := c.names(mine, true)
				if err != nil {
					return MyDelegations{}, err
				}
				maps.Copy(names, more)
			}
			return MyDelegations{append([]authz.Delegation{}, ds...), names}, nil
		}, scope(oauth.ScopeAccount)),
		route("POST", "/api/v1/me/delegations", "", "Let someone else, or the holder of a token, use part of your authority", func(c *Call, in struct {
			authz.Delegation
			Delegatee string `json:"delegatee,omitempty"` // username or confirmed address, instead of delegatee_id
		}) (out NewDelegation, err error) {
			in.DelegatorID, in.RevokedAt = c.Caller.User, nil
			if in.Delegatee != "" {
				u, err := directory.FindLogin(c, c.Tx, in.Delegatee)
				if errors.Is(err, db.ErrNotFound) || err == nil && in.DelegateeID != nil {
					return out, bad("delegatee is not a username or confirmed address, or delegatee_id is given too")
				} else if err != nil {
					return out, err
				}
				in.DelegateeID = &u.ID
			}
			if out.Delegation, out.Token, err = c.OAuth.Authz.Delegate(c, c.Tx, in.Delegation); err != nil {
				return out, err
			}
			if out.Token != "" {
				return out, c.Notify("A token was made that lets its holder use part of your access.")
			}
			return out, c.Notify("Somebody else may now use part of your access.")
		}, scope(oauth.ScopeManage), fresh, created),
		route("DELETE", "/api/v1/me/delegations/{id}", "", "End a delegation you gave", func(c *Call, in byID) (none, error) {
			return none{}, c.OAuth.Authz.RevokeDelegation(c, c.Tx, in.ID, c.Caller.User)
		}, scope(oauth.ScopeAccount)),

		route("GET", "/api/v1/me/places", "", "Where you can ask for a role, and the objects of applications that you can let others act on, by name", func(c *Call, in struct {
			Q string `query:"q"` // part of the name of an object
		}) (Places, error) {
			return c.places(in.Q)
		}, scope(oauth.ScopeAccount)),
		route("GET", "/api/v1/me/roles", "", "Roles that can be requested", func(c *Call, _ none) (Page[authz.Role], error) {
			rs, err := authz.Roles(c, c.Tx)
			return all(slices.DeleteFunc(rs, func(r authz.Role) bool { return !r.Settings.Requestable && !r.Settings.Emergency }), err)
		}),
		route("GET", "/api/v1/me/requests", "", "Your requests for access, newest first", func(c *Call, in struct {
			After uuid.UUID `query:"after"`
			Limit int       `query:"limit"`
		}) (Page[governance.Request], error) {
			n := limited(cmp.Or(in.Limit, 200))
			rs, err := governance.Requests(c, c.Tx, governance.RequestFilter{Requester: c.Caller.User, Before: in.After, Limit: n})
			return page(rs, n, func(r governance.Request) string { return r.ID.String() }), err
		}),
		route("POST", "/api/v1/me/requests", "", "Ask for access, or take emergency access", func(c *Call, in Ask) (governance.Request, error) {
			return c.Gov.Ask(c, c.Tx, governance.Request{Kind: in.Kind, RequesterID: c.Caller.User, Role: in.Role, Action: in.Action, ObjectType: in.Object.Type, ObjectID: in.Object.ID, Details: in.Details, Reason: in.Reason, Minutes: in.Minutes})
		}, fresh, created),
	}
}

// Ask is a request for access.
type Ask struct {
	Kind    string        `json:"kind"` // role, operation or emergency
	Role    string        `json:"role,omitempty"`
	Action  string        `json:"action,omitempty"`
	Object  authz.Ref     `json:"object"`
	Details authz.Details `json:"details,omitzero"` // for an operation: the values it is asked for; the approval counts only for the same
	Reason  string        `json:"reason"`
	Minutes int           `json:"minutes,omitempty"`
}

type PasskeyStart struct {
	Ceremony string `json:"ceremony"`
	Options  any    `json:"options"`
}

type TOTPStart struct {
	Key string `json:"key"`
	URI string `json:"uri"`
	QR  string `json:"qr,omitempty"` // the address as an image, for a page to show
}

type NewDelegation struct {
	authz.Delegation
	Token string `json:"token,omitempty"` // of a delegation without delegatee; shown once
}

// MyDelegations are given and received; Names are the usernames of both sides, by ID.
type MyDelegations struct {
	Items []authz.Delegation `json:"items"`
	Names map[string]string  `json:"names"`
}

// Places are what a person can choose from without a right to look around.
type Places struct {
	Roles   []Object    `json:"roles"`   // the organization, applications that are open to everybody or that they hold something in, and their groups
	Objects []OwnObject `json:"objects"` // at most 50
}

// OwnObject is an object of an application on which somebody may do something.
type OwnObject struct {
	Type    string   `json:"type"` // application.type
	ID      string   `json:"id"`
	Name    string   `json:"name"` // empty: the application did not say
	Actions []string `json:"actions"`
}

// around finds what a person is related to, directly or through groups, unless it is over.
const around = `WITH RECURSIVE who AS (SELECT 'user' AS type, $2::text AS id
	UNION SELECT t.object_type, t.object_id FROM who JOIN tuples t ON t.tenant_id = $1 AND t.subject_type = who.type AND t.subject_id = who.id AND t.object_type = 'group' AND t.relation = 'member' AND (t.expires_at IS NULL OR t.expires_at > now()))
	, mine AS (SELECT DISTINCT t.object_type AS type, t.object_id AS id FROM who JOIN tuples t ON t.tenant_id = $1 AND t.subject_type = who.type AND t.subject_id = who.id AND t.relation NOT IN ('denied', 'parent') AND (t.expires_at IS NULL OR t.expires_at > now())) `

func (c *Call) places(q string) (out Places, err error) {
	t, me := c.Tx.Tenant, c.Caller.User.String()
	if out.Roles, err = db.All[Object](c, c.Tx, around+`SELECT * FROM (SELECT 'tenant' AS type, id::text AS id, name FROM tenants WHERE id = $1
		UNION ALL SELECT 'application', id::text, name FROM applications WHERE tenant_id = $1 AND (settings->>'require_assignment' IS DISTINCT FROM 'true' OR id::text IN (SELECT id FROM mine WHERE type = 'application'))
		UNION ALL SELECT 'group', id::text, name FROM groups WHERE tenant_id = $1 AND id::text IN (SELECT id FROM mine WHERE type = 'group')) x ORDER BY type = 'tenant' DESC, type, name`, t, me); err != nil {
		return out, err
	}
	out.Objects = []OwnObject{}
	found, err := db.All[Object](c, c.Tx, around+`SELECT m.type, m.id, coalesce(o.name, '') AS name FROM mine m LEFT JOIN object_names o ON o.tenant_id = $1 AND o.object_type = m.type AND o.object_id = m.id
		WHERE strpos(m.type, '.') > 0 AND ($3 = '' OR strpos(lower(o.name), lower($3)) > 0) ORDER BY o.name IS NULL, lower(o.name), m.type, m.id LIMIT 50`, t, me, q)
	if err != nil {
		return out, err
	}
	// What they may really do: a relationship can be blocked, and a policy can refuse.
	actions, asked := map[string][]string{}, []authz.Request{}
	for _, o := range found {
		slug, typ, _ := strings.Cut(o.Type, ".")
		if _, known := actions[o.Type]; !known {
			m, err := c.model(slug)
			if err != nil {
				return out, err
			}
			actions[o.Type] = slices.Sorted(maps.Keys(m.Types[typ].Actions))
		}
		for _, a := range actions[o.Type] {
			asked = append(asked, authz.Request{Principal: me, Action: a, Resource: authz.Resource{Ref: authz.Ref{Type: o.Type, ID: o.ID}}, Session: c.Caller.Auth})
		}
	}
	may := map[authz.Ref][]string{}
	for part := range slices.Chunk(asked, maxQuestions) {
		answers, err := c.OAuth.Authz.CheckTx(c, c.Tx, part, authz.Options{})
		if err != nil {
			return out, err
		}
		for i, a := range answers {
			if a.Allowed {
				may[part[i].Resource.Ref] = append(may[part[i].Resource.Ref], part[i].Action)
			}
		}
	}
	for _, o := range found {
		if as := may[authz.Ref{Type: o.Type, ID: o.ID}]; as != nil {
			out.Objects = append(out.Objects, OwnObject{o.Type, o.ID, o.Name, as})
		}
	}
	return out, nil
}

// model is the active one of an application; without one it is empty.
func (c *Call) model(slug string) (m authz.Model, err error) {
	app, err := findApp(c, c.Tx, slug)
	if errors.Is(err, db.ErrNotFound) || err == nil && app.ActiveVersion == nil {
		return m, nil
	} else if err != nil {
		return m, err
	}
	v, err := authz.GetVersion(c, c.Tx, app.ID, *app.ActiveVersion)
	if err != nil {
		return m, err
	}
	return authz.UnmarshalModel(v.Model)
}

// Home is where an application lives.
type Home struct {
	Name string `json:"name"`
	URI  string `json:"client_uri,omitempty"`
}

// MyApplication is a place to go for somebody who is signed in.
type MyApplication struct {
	Client string `json:"client_id"`
	Name   string `json:"name"`
	URI    string `json:"uri"` // where it begins a sign-in, else its home page
}

// myApplications are the organization's own applications that the caller may sign in to. Others are left out, since
// whoever registers a client could otherwise put an address of theirs before everybody.
func (c *Call) myApplications(e *authz.Engine) ([]MyApplication, error) {
	found, err := db.All[struct {
		MyApplication
		App  uuid.UUID
		Some bool
	}](c, c.Tx, `SELECT c.id AS client, c.settings->>'client_name' AS name, coalesce(nullif(c.settings->>'initiate_login_uri', ''), c.settings->>'client_uri') AS uri, a.id AS app, coalesce((a.settings->>'require_assignment')::boolean, false) AS some
		FROM clients c JOIN applications a ON a.tenant_id = c.tenant_id AND a.id = c.app_id
		WHERE c.tenant_id = $1 AND c.enabled AND (c.settings->>'trusted')::boolean AND coalesce(nullif(c.settings->>'initiate_login_uri', ''), c.settings->>'client_uri', '') <> '' ORDER BY lower(c.settings->>'client_name'), c.id LIMIT 500`, c.Tx.Tenant)
	if err != nil {
		return nil, err
	}
	var asked []authz.Request
	for _, x := range found {
		if x.Some {
			asked = append(asked, authz.Request{Principal: c.Caller.User.String(), Action: "use", Resource: authz.Resource{Ref: authz.Ref{Type: "application", ID: x.App.String()}}, Session: c.Caller.Auth})
		}
	}
	d, err := e.CheckTx(c, c.Tx, asked, authz.Options{})
	if err != nil {
		return nil, err
	}
	var out []MyApplication
	for _, x := range found {
		if x.Some {
			ok := d[0].Allowed
			if d = d[1:]; !ok {
				continue
			}
		}
		out = append(out, x.MyApplication)
	}
	return out, nil
}

// Provider is an identity provider as everybody may see it.
type Provider struct {
	ID   uuid.UUID `json:"id"`
	Slug string    `json:"slug"`
	Name string    `json:"name"`
	Kind string    `json:"provider"` // its entry in the catalog, such as google: for an icon
}

// keep is the session that the caller is in, which stays when the others end.
func (c *Call) keep() uuid.UUID {
	if c.Caller.Sess != nil {
		return c.Caller.Sess.ID
	}
	return c.Caller.From
}

// strong is for changing how one signs in: that needs a sign-in as strong as the account allows,
// so that a stolen password alone cannot replace the second factor (AN-07).
func (c *Call) strong() (directory.User, error) {
	u, err := c.me()
	if err != nil {
		return u, err
	}
	f, err := authn.GetFactors(c, c.Tx, u.ID)
	if err != nil {
		return u, err
	}
	if f.Second() && c.Caller.Auth.AAL < 2 {
		p := problem(403, "step_up_required", "Confirm that it is you with your second factor.")
		p.Required = []authz.Obligation{{Kind: "require_aal", Args: []string{"2"}}}
		return u, p
	}
	return u, nil
}

// firstCodes hands out recovery codes together with the first second factor.
func (c *Call) firstCodes(u directory.User) (codes, error) {
	f, err := authn.GetFactors(c, c.Tx, u.ID)
	if err != nil || f.RecoveryLeft > 0 {
		return codes{}, err
	}
	list, err := c.OAuth.Authn.NewRecoveryCodes(c, c.Tx, u)
	return codes{list}, err
}

func (c *Call) removeFactor(kind string, id []byte) error {
	u, err := c.strong()
	if err != nil {
		return err
	}
	return c.OAuth.Authn.RemoveFactor(c, c.Tx, u, kind, id)
}

func (c *Call) endSession(user, id uuid.UUID) error {
	n, err := db.Column[uuid.UUID](c, c.Tx, `SELECT id FROM sessions WHERE tenant_id = $1 AND user_id = $2 AND id = $3 AND revoked_at IS NULL`, c.Tx.Tenant, user, id)
	if err != nil {
		return err
	}
	if len(n) == 0 {
		return db.ErrNotFound
	}
	return session.Expel(c, c.Tx, "ended", id)
}

// ---------------------------------------------------------------- API tokens

type APIToken struct {
	ID         uuid.UUID  `json:"id"`
	Name       string     `json:"name"`
	Scopes     []string   `json:"scopes"`
	ExpiresAt  time.Time  `json:"expires_at"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Networks   []string   `json:"networks,omitempty"`     // from where it works; absent: anywhere
	Token      string     `json:"token,omitempty" db:"-"` // shown once
}

type NewToken struct {
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"` // admin, authz.check, authz.write, scim, clients.register
	Days   int      `json:"days"`

	Networks []string `json:"networks,omitempty"` // from where it works, such as 192.0.2.0/24; empty: anywhere
}

const tokenColumns = `id, name, scopes, expires_at, created_at, last_used_at, networks::text[] AS networks`

const scopeSCIM, scopeRegister = "scim", "clients.register"

var tokenScopes = []string{oauth.ScopeAdmin, oauth.ScopeCheck, oauth.ScopeWrite, scopeSCIM, scopeRegister}

func apiTokens(c *Call, user uuid.UUID) ([]APIToken, error) {
	return db.All[APIToken](c, c.Tx, `SELECT `+tokenColumns+` FROM api_tokens WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now() ORDER BY created_at`, c.Tx.Tenant, user)
}

// Notify sends a mail about the caller's own account to them.
func (c *Call) Notify(text string) error {
	u, err := directory.GetUser(c, c.Tx, c.Caller.User)
	if err != nil {
		return err
	}
	return c.OAuth.Authn.Notify(c, c.Tx, u, text)
}

func makeToken(c *Call, user uuid.UUID, in NewToken) (APIToken, error) {
	if in.Name == "" || len(in.Name) > 100 {
		return APIToken{}, bad("a token needs a name of at most 100 bytes")
	}
	if in.Days < 1 || in.Days > 366 {
		return APIToken{}, bad("a token lasts 1 to 366 days")
	}
	if len(in.Scopes) == 0 {
		return APIToken{}, bad("a token needs scopes")
	}
	for _, s := range in.Scopes {
		if !slices.Contains(tokenScopes, s) {
			return APIToken{}, bad("scope %q is not one of %v", s, tokenScopes)
		}
	}
	var from []string // NULL
	ps, err := tenant.Networks(in.Networks)
	if err != nil {
		return APIToken{}, err
	}
	for _, p := range ps {
		from = append(from, p.String())
	}
	plain := "agt_" + secret.Token()
	t, err := db.One[APIToken](c, c.Tx, `INSERT INTO api_tokens (tenant_id, hash, user_id, name, scopes, expires_at, networks) VALUES ($1,$2,$3,$4,$5, now() + make_interval(days => $6), $7::text[]::cidr[])
		RETURNING `+tokenColumns, c.Tx.Tenant, secret.Hash(plain), user, in.Name, in.Scopes, in.Days, from)
	if err != nil {
		return t, err
	}
	t.Token = plain
	return t, audit.Record(c, c.Tx, audit.Event{Type: "token.created", Target: "user:" + user.String(), Data: map[string]any{"token": t.ID, "name": t.Name, "scopes": t.Scopes, "expires_at": t.ExpiresAt.UTC()}})
}

func revokeToken(c *Call, user, id uuid.UUID) error {
	n, err := c.Tx.Exec(c, `UPDATE api_tokens SET revoked_at = now() WHERE tenant_id = $1 AND user_id = $2 AND id = $3 AND revoked_at IS NULL`, c.Tx.Tenant, user, id)
	if err != nil {
		return err
	}
	if n.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return audit.Record(c, c.Tx, audit.Event{Type: "token.revoked", Target: "user:" + user.String(), Data: map[string]any{"token": id}})
}

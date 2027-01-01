package api

import (
	"time"

	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/google/uuid"
)

// IDs are made here (ID-01), so that nobody can take over what an earlier object left behind.
var errOwnID = bad("the id cannot be chosen; use external_id for an ID of your own")

func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

type userID struct {
	User uuid.UUID `path:"user"`
}

type userItem struct {
	User uuid.UUID `path:"user"`
	ID   uuid.UUID `path:"id"`
}

// UserAccess is what a user holds.
type UserAccess struct {
	Roles  []Held            `json:"roles"`
	Tuples []authz.Tuple     `json:"relations"` // stated directly about the user
	Links  []federation.Link `json:"identities"`
}

type userPatch struct {
	User uuid.UUID `path:"user"`
	Merge[directory.User]
}

type groupPatch struct {
	Group uuid.UUID `path:"group"`
	Merge[directory.Group]
}

// control loads a user whom the caller may take over: only someone who holds everything the user
// holds may reset their credentials.
func (c *Call) control(id uuid.UUID) (directory.User, error) {
	u, err := directory.GetUser(c, c.Tx, id)
	if err != nil {
		return u, err
	}
	return u, c.OAuth.Authz.MayControl(c, c.Tx, id)
}

func (s *Server) directory() []Route {
	d := s.OAuth.Authn.Dir
	return []Route{
		route("GET", "/api/v1/users", "tenant:users.read", "List users", func(c *Call, in struct {
			Search string    `query:"search"`
			Status string    `query:"status"`
			Kind   string    `query:"kind"`
			After  uuid.UUID `query:"after"`
			Limit  int       `query:"limit"`
		}) (Page[directory.User], error) {
			n := limited(in.Limit)
			us, err := directory.ListUsers(c, c.Tx, directory.UserFilter{Search: in.Search, Status: in.Status, Kind: in.Kind, After: in.After, Limit: n})
			return page(us, n, func(u directory.User) string { return u.ID.String() }), err
		}),
		route("POST", "/api/v1/users", "tenant:users.write", "Create a user or service account; an invited person gets a link", func(c *Call, in directory.User) (out NewUser, err error) {
			if in.ID != uuid.Nil {
				return out, errOwnID
			}
			if len(in.Attributes) > 0 {
				if err := c.may("tenant:users.attributes", c.tenant()); err != nil {
					return out, err
				}
			}
			if out.User, err = d.CreateUser(c, c.Tx, in); err != nil {
				return out, err
			}
			if out.User.Status == "invited" {
				out.Link, err = c.OAuth.Authn.Invite(c, c.Tx, c.Site.Site, out.User)
			}
			return out, err
		}, created),
		route("POST", "/api/v1/users/import", "tenant:users.write", "Bring up to 200 accounts from another system, with the hashes of their passwords. What is wrong with one does not stop the others", func(c *Call, in UserImport) (UserImported, error) {
			return c.importUsers(in)
		}, fresh),
		route("GET", "/api/v1/users/{user}", "tenant:users.read", "Read a user", func(c *Call, in userID) (directory.User, error) {
			return directory.GetUser(c, c.Tx, in.User)
		}),
		route("PATCH", "/api/v1/users/{user}", "tenant:users.write", "Change a user; suspension ends all sessions and tokens", func(c *Call, in userPatch) (directory.User, error) {
			old, err := directory.GetUser(c, c.Tx, in.User)
			if err != nil {
				return old, err
			}
			u, err := in.Into(old)
			if err != nil {
				return u, err
			}
			u.ID, u.UpdatedAt = in.User, old.UpdatedAt
			if in.has("attributes") {
				if err := c.may("tenant:users.attributes", c.tenant()); err != nil {
					return u, err
				}
			}
			// A new address is not confirmed because the old one was.
			if !in.has("email_verified") && value(u.Email) != value(old.Email) {
				u.EmailVerified = false
			}
			if !in.has("phone_verified") && value(u.Phone) != value(old.Phone) {
				u.PhoneVerified = false
			}
			// Links and codes lead into the account, as an invitation does.
			if c.Caller.Sess != nil && (value(u.Email) != value(old.Email) || value(u.Phone) != value(old.Phone) || u.EmailVerified && !old.EmailVerified || u.PhoneVerified && !old.PhoneVerified) {
				if err := c.recent(); err != nil {
					return u, err
				}
			}
			if u, err = d.UpdateUser(c, c.Tx, u); err != nil {
				return u, err
			}
			if err := c.readdressed(old, u); err != nil {
				return u, err
			}
			if u.PhoneVerified && (!old.PhoneVerified || value(u.Phone) != value(old.Phone)) {
				to := old
				if !old.EmailVerified {
					to = u
				}
				return u, c.OAuth.Authn.Notify(c, c.Tx, to, "The phone number of your account was changed to "+value(u.Phone)+".")
			}
			return u, nil
		}),
		route("DELETE", "/api/v1/users/{user}", "tenant:users.write", "Delete a user and erase their personal data", func(c *Call, in userID) (none, error) {
			c.gone = in.User == c.Caller.User
			return none{}, d.DeleteUser(c, c.Tx, in.User)
		}, fresh),
		route("POST", "/api/v1/users/{user}/invite", "tenant:users.write", "Send an invitation or recovery link; without an address the link is returned", func(c *Call, in userID) (Link, error) {
			u, err := c.control(in.User)
			if err != nil {
				return Link{}, err
			}
			l, err := c.OAuth.Authn.Invite(c, c.Tx, c.Site.Site, u)
			return Link{l}, err
		}, fresh),
		route("PUT", "/api/v1/users/{user}/password", "tenant:users.write", "Set a temporary password and end all sessions", func(c *Call, in struct {
			User     uuid.UUID `path:"user"`
			Password string    `json:"password"`
		}) (none, error) {
			if err := c.OAuth.Authn.CheckBreached(c, in.Password); err != nil {
				return none{}, err
			}
			return none{}, c.begin(func() error {
				u, err := c.control(in.User)
				if err != nil {
					return err
				}
				if err := c.OAuth.Authn.SetPassword(c, c.Tx, u, in.Password, true); err != nil {
					return err
				}
				if err := session.EndUser(c, c.Tx, u.ID, "password_reset", uuid.Nil); err != nil {
					return err
				}
				return c.OAuth.Authn.Notify(c, c.Tx, u, "An administrator set a temporary password for your account.")
			})
		}, noTx, fresh),
		route("GET", "/api/v1/users/{user}/factors", "tenant:users.read", "What a user can sign in with", func(c *Call, in userID) (authn.Factors, error) {
			if _, err := directory.GetUser(c, c.Tx, in.User); err != nil {
				return authn.Factors{}, err
			}
			return authn.GetFactors(c, c.Tx, in.User)
		}),
		route("DELETE", "/api/v1/users/{user}/factors", "tenant:users.write", "Remove all passkeys and second factors of someone who lost them", func(c *Call, in userID) (none, error) {
			u, err := c.control(in.User)
			if err != nil {
				return none{}, err
			}
			return none{}, c.OAuth.Authn.ResetFactors(c, c.Tx, u)
		}, fresh),
		route("GET", "/api/v1/users/{user}/sessions", "tenant:users.read", "Sessions of a user", func(c *Call, in userID) (Page[session.Session], error) {
			return all(session.List(c, c.Tx, in.User))
		}),
		route("DELETE", "/api/v1/users/{user}/sessions", "tenant:users.write", "End all sessions and tokens of a user", func(c *Call, in userID) (none, error) {
			if _, err := directory.GetUser(c, c.Tx, in.User); err != nil {
				return none{}, err
			}
			return none{}, session.EndUser(c, c.Tx, in.User, "ended_by_administrator", uuid.Nil)
		}),
		route("DELETE", "/api/v1/users/{user}/sessions/{id}", "tenant:users.write", "End one session", func(c *Call, in userItem) (none, error) {
			return none{}, c.endSession(in.User, in.ID)
		}),
		route("GET", "/api/v1/users/{user}/access", "tenant:access.read", "Everything a user holds: roles, through groups too, and direct relationships", func(c *Call, in userID) (out UserAccess, err error) {
			ref := authz.Ref{Type: "user", ID: in.User.String()}
			if _, err = directory.GetUser(c, c.Tx, in.User); err != nil {
				return out, err
			}
			if out.Roles, err = held(authz.Grants(c, c.Tx, authz.Node{Ref: ref})); err != nil {
				return out, err
			}
			if out.Tuples, err = authz.Find(c, c.Tx, authz.Filter{Subject: ref, Limit: 500}); err != nil {
				return out, err
			}
			out.Links, err = federation.Links(c, c.Tx, in.User)
			return out, err
		}),
		route("GET", "/api/v1/users/{user}/tokens", "tenant:users.read", "API tokens of a user or service account", func(c *Call, in userID) (Page[APIToken], error) {
			return all(apiTokens(c, in.User))
		}),
		route("POST", "/api/v1/users/{user}/tokens", "tenant:users.write", "Make an API token for a service account", func(c *Call, in struct {
			User uuid.UUID `path:"user"`
			NewToken
		}) (APIToken, error) {
			u, err := c.control(in.User)
			if err != nil {
				return APIToken{}, err
			}
			if u.Kind != "service" {
				return APIToken{}, bad("people make their own tokens")
			}
			if c.Caller.Token != uuid.Nil {
				return APIToken{}, problem(403, "forbidden", "An API token cannot make further API tokens.")
			}
			return makeToken(c, u.ID, in.NewToken)
		}, fresh, created),
		route("DELETE", "/api/v1/users/{user}/tokens/{id}", "tenant:users.write", "Revoke an API token", func(c *Call, in userItem) (none, error) {
			return none{}, revokeToken(c, in.User, in.ID)
		}),

		route("GET", "/api/v1/groups", "tenant:groups.read", "List groups, organizations, departments and teams", func(c *Call, in struct {
			Search string    `query:"search"`
			After  uuid.UUID `query:"after"`
			Limit  int       `query:"limit"`
		}) (Page[directory.Group], error) {
			n := limited(in.Limit)
			gs, err := directory.ListGroups(c, c.Tx, in.Search, in.After, n)
			return page(gs, n, func(g directory.Group) string { return g.ID.String() }), err
		}),
		route("POST", "/api/v1/groups", "tenant:groups.write", "Create a group", func(c *Call, in directory.Group) (directory.Group, error) {
			if in.ID != uuid.Nil {
				return in, errOwnID
			}
			return d.SaveGroup(c, c.Tx, in)
		}, created),
		route("GET", "/api/v1/groups/{group}", "tenant:groups.read|group:read", "Read a group", func(c *Call, _ struct {
			Group uuid.UUID `path:"group"`
		}) (directory.Group, error) {
			return c.Group, nil
		}),
		route("PATCH", "/api/v1/groups/{group}", "tenant:groups.write", "Change a group", func(c *Call, in groupPatch) (directory.Group, error) {
			g, err := in.Into(c.Group)
			if err != nil {
				return g, err
			}
			g.ID = in.Group
			return d.SaveGroup(c, c.Tx, g)
		}),
		route("DELETE", "/api/v1/groups/{group}", "tenant:groups.write", "Delete a group", func(c *Call, in struct {
			Group uuid.UUID `path:"group"`
		}) (none, error) {
			return none{}, d.DeleteGroup(c, c.Tx, in.Group)
		}, fresh),
		route("GET", "/api/v1/groups/{group}/members", "tenant:groups.read|group:read", "Direct members of a group", func(c *Call, in struct {
			Group uuid.UUID `path:"group"`
			After string    `query:"after"`
			Limit int       `query:"limit"`
		}) (Page[directory.Member], error) {
			n := limited(in.Limit)
			ms, err := directory.Members(c, c.Tx, in.Group, in.After, n)
			return page(ms, n, directory.Member.Cursor), err
		}),
		route("PUT", "/api/v1/groups/{group}/members/{type}/{id}", "tenant:groups.write|group:members.write", "Add a member: a user, or a group whose members join too", func(c *Call, in struct {
			Group     uuid.UUID  `path:"group"`
			Type      string     `path:"type"`
			ID        string     `path:"id"`
			Relation  string     `json:"relation"` // member or manager
			ExpiresAt *time.Time `json:"expires_at,omitempty"`
		}) (none, error) {
			return none{}, c.member(in.Group, in.Relation, in.Type, in.ID, in.ExpiresAt, true)
		}),
		route("DELETE", "/api/v1/groups/{group}/members/{type}/{id}", "tenant:groups.write|group:members.write", "Remove a member", func(c *Call, in struct {
			Group    uuid.UUID `path:"group"`
			Type     string    `path:"type"`
			ID       string    `path:"id"`
			Relation string    `query:"relation"`
		}) (none, error) {
			return none{}, c.member(in.Group, in.Relation, in.Type, in.ID, nil, false)
		}),
	}
}

type NewUser struct {
	directory.User
	Link string `json:"link,omitempty"` // when there is no address to send it to
}

type Link struct {
	Link string `json:"link,omitempty"`
}

func (c *Call) member(group uuid.UUID, relation, typ, id string, until *time.Time, add bool) error {
	if relation == "" {
		relation = "member"
	}
	t, err := directory.MemberTuple(group, relation, typ, id)
	if err != nil {
		return err
	}
	if t.ExpiresAt = until; add {
		return c.OAuth.Authz.Write(c, c.Tx, "", []authz.Tuple{t}, nil)
	}
	found, err := authz.Find(c, c.Tx, authz.Filter{Object: t.Object, Relation: relation, Subject: t.Subject.Ref, Limit: 1})
	if err != nil {
		return err
	}
	if len(found) == 0 {
		return db.ErrNotFound
	}
	return c.OAuth.Authz.Write(c, c.Tx, "", nil, []authz.Tuple{t})
}

// readdressed tells the old address of an account about a new one: links and codes go there from now on, and it may not
// have been the person who asked for it.
func (c *Call) readdressed(old, now directory.User) error {
	switch {
	case value(now.Email) == value(old.Email):
		return nil
	case now.Email == nil:
		return c.OAuth.Authn.Notify(c, c.Tx, old, "The email address of your account was removed.")
	}
	return c.OAuth.Authn.Notify(c, c.Tx, old, "The email address of your account was changed to "+*now.Email+".")
}

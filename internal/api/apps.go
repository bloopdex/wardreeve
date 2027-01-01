package api

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

type appID struct {
	App string `path:"app"`
}

type appClient struct {
	App string `path:"app"`
	ID  string `path:"client"`
}

type appVersion struct {
	App string `path:"app"`
	N   int    `path:"n"`
}

type appPatch struct {
	App string `path:"app"`
	Merge[authz.App]
}

type clientPatch struct {
	App string `path:"app"`
	ID  string `path:"client"`
	Merge[ClientChange]
}

// ClientChange is what can be changed about a client.
type ClientChange struct {
	Enabled  bool           `json:"enabled"`
	Settings oauth.Settings `json:"settings"`
}

// NewClient carries the secret of a new client, shown once.
type NewClient struct {
	oauth.Client
	Secret string `json:"client_secret,omitempty"`
}

// Registration is client metadata as RFC 7591 and the OpenID Connect registration define it. What
// Wardreeve has no use for is ignored, as the standard asks.
type Registration struct {
	Name            string              `json:"client_name,omitempty"`
	LogoURI         string              `json:"logo_uri,omitempty"`
	URI             string              `json:"client_uri,omitempty"`
	LoginURI        string              `json:"initiate_login_uri,omitempty"`
	RedirectURIs    []string            `json:"redirect_uris,omitempty"`
	PostLogoutURIs  []string            `json:"post_logout_redirect_uris,omitempty"`
	BackchannelURI  string              `json:"backchannel_logout_uri,omitempty"`
	FrontchannelURI string              `json:"frontchannel_logout_uri,omitempty"`
	Auth            string              `json:"token_endpoint_auth_method,omitempty"`
	Grants          []string            `json:"grant_types,omitempty"`
	ResponseTypes   []string            `json:"response_types,omitempty"`
	Scope           string              `json:"scope,omitempty"`
	JWKS            *jose.JSONWebKeySet `json:"jwks,omitempty"`
	JWKSURI         string              `json:"jwks_uri,omitempty"`
	IDTokenAlg      string              `json:"id_token_signed_response_alg,omitempty"`
	RequirePAR      bool                `json:"require_pushed_authorization_requests,omitempty"`
}

type registration Registration

func (r *Registration) UnmarshalJSON(b []byte) error { return json.Unmarshal(b, (*registration)(r)) }

func (r Registration) settings() oauth.Settings {
	if r.Name == "" {
		r.Name = "Unnamed client"
	}
	return oauth.Settings{Name: r.Name, LogoURI: r.LogoURI, URI: r.URI, LoginURI: r.LoginURI, Auth: r.Auth, RedirectURIs: r.RedirectURIs, PostLogoutURIs: r.PostLogoutURIs, BackchannelURI: r.BackchannelURI, FrontchannelURI: r.FrontchannelURI,
		Grants: r.Grants, Scopes: strings.Fields(r.Scope), JWKS: r.JWKS, JWKSURI: r.JWKSURI, IDTokenAlg: r.IDTokenAlg, RequirePAR: r.RequirePAR}
}

type Registered struct {
	ClientID  string `json:"client_id"`
	Secret    string `json:"client_secret,omitempty"`
	IssuedAt  int64  `json:"client_id_issued_at"`
	ExpiresAt int64  `json:"client_secret_expires_at"` // 0: never
	Registration
}

// Draft is a version to be.
type Draft struct {
	Model     json.RawMessage `json:"model"`
	Policies  string          `json:"policies"`
	Scenarios json.RawMessage `json:"scenarios,omitempty"`
	Note      string          `json:"note,omitempty"`
}

// Findings are the results of checking a version.
type Findings struct {
	OK       bool               `json:"ok"`
	Problems []authz.Problem    `json:"problems"`
	Outcomes []authz.Outcome    `json:"outcomes"`
	Hints    []authz.Problem    `json:"hints"` // what no scenario shows, and what has no effect
	Policies []authz.PolicyInfo `json:"policies"`
	Schema   string             `json:"schema"` // the model as a Cedar schema, for other tools
}

func inspect(app string, n int, d Draft) (Findings, *authz.Set) {
	if len(d.Scenarios) == 0 {
		d.Scenarios = json.RawMessage(`{"tests":[]}`)
	}
	set, outcomes, problems := authz.Inspect(app, n, d.Model, d.Policies, d.Scenarios)
	f := Findings{OK: len(problems) == 0, Problems: problems, Outcomes: outcomes, Hints: []authz.Problem{}, Policies: []authz.PolicyInfo{}}
	if f.Problems == nil {
		f.Problems = []authz.Problem{}
	}
	if f.Outcomes == nil {
		f.Outcomes = []authz.Outcome{}
	}
	for _, o := range outcomes {
		f.OK = f.OK && o.Passed
	}
	if set != nil {
		f.Hints, f.Policies, f.Schema = set.Hints(outcomes), set.Policies(), set.Model.CedarSchema()
	}
	return f, set
}

// client finds a client of the application in the path.
func (c *Call) client(id string) (oauth.Client, error) {
	cl, err := oauth.GetClient(c, c.Tx, id)
	if err == nil && cl.AppID != c.App.ID {
		err = db.ErrNotFound
	}
	for i := range cl.Secrets {
		cl.Secrets[i].Hash = nil
	}
	return cl, err
}

func (c *Call) compiled(n int) (*authz.Set, error) {
	v, err := authz.GetVersion(c, c.Tx, c.App.ID, n)
	if err != nil {
		return nil, err
	}
	f, set := inspect(c.App.Slug, n, Draft{Model: v.Model, Policies: v.Policies, Scenarios: v.Scenarios})
	if set == nil {
		p := problem(422, "policy_rejected", "The version does not compile.")
		p.Findings = f
		return nil, p
	}
	return set, nil
}

func (s *Server) applications() []Route {
	e := s.OAuth.Authz
	return []Route{
		route("GET", "/api/v1/applications", "", "The applications you may see", func(c *Call, _ none) (Page[authz.App], error) {
			apps, err := authz.Apps(c, c.Tx)
			if err != nil {
				return Page[authz.App]{}, err
			}
			out := []authz.App{}
			for _, a := range apps {
				ok, err := c.can("application:read", authz.Ref{Type: "application", ID: a.ID.String()})
				if err != nil {
					return Page[authz.App]{}, err
				}
				if ok {
					out = append(out, a)
				}
			}
			return Page[authz.App]{Items: out}, nil
		}),
		route("POST", "/api/v1/applications", "tenant:applications.write", "Register an application", func(c *Call, in authz.App) (authz.App, error) {
			if in.ID != uuid.Nil {
				return in, errOwnID
			}
			return c.saveApp(in)
		}, created),
		route("GET", "/api/v1/applications/{app}", "application:read", "Read an application, by ID or short name", func(c *Call, _ appID) (authz.App, error) {
			return c.App, nil
		}),
		route("PATCH", "/api/v1/applications/{app}", "application:write", "Change an application", func(c *Call, in appPatch) (authz.App, error) {
			a, err := in.Into(c.App)
			if err != nil {
				return a, err
			}
			if a.Slug != c.App.Slug {
				return a, bad("the short name cannot be changed: policies and relationships use it")
			}
			if c.App.Settings.FourEyes && !a.Settings.FourEyes {
				if err := c.may("tenant:applications.write", c.tenant()); err != nil {
					return a, err
				}
			}
			a.ID = c.App.ID
			return c.saveApp(a)
		}),
		route("DELETE", "/api/v1/applications/{app}", "tenant:applications.write", "Delete an application with its clients, policies and relationships", func(c *Call, _ appID) (none, error) {
			return none{}, s.OAuth.DeleteApp(c, c.Tx, c.App.ID)
		}, fresh),

		route("GET", "/api/v1/applications/{app}/clients", "application:read", "Clients of an application", func(c *Call, _ appID) (Page[oauth.Client], error) {
			cs, err := oauth.Clients(c, c.Tx, c.App.ID)
			for i := range cs {
				for j := range cs[i].Secrets {
					cs[i].Secrets[j].Hash = nil
				}
			}
			return all(cs, err)
		}),
		route("POST", "/api/v1/applications/{app}/clients", "application:clients.write", "Register a client", func(c *Call, in struct {
			App string `path:"app"`
			oauth.Settings
		}) (out NewClient, err error) {
			if out.Client, out.Secret, err = s.OAuth.SaveClient(c, c.Tx, "", c.App.ID, in.Settings, true); err != nil {
				return out, err
			}
			out.Client, err = c.client(out.Client.ID)
			return out, err
		}, created),
		route("POST", "/api/v1/applications/{app}/register", "application:clients.write", "Register a client with the metadata of RFC 7591. There is no open registration", func(c *Call, in struct {
			App string `path:"app"`
			Registration
		}) (out Registered, err error) {
			set := in.settings()
			var n NewClient
			if n.Client, n.Secret, err = s.OAuth.SaveClient(c, c.Tx, "", c.App.ID, set, true); err != nil {
				return out, err
			}
			out.Registration = in.Registration
			out.Auth, out.Grants, out.Scope = n.Settings.Auth, n.Settings.Grants, strings.Join(n.Settings.Scopes, " ")
			out.ResponseTypes = []string{"code"}
			out.ClientID, out.Secret, out.IssuedAt = n.ID, n.Secret, n.CreatedAt.Unix()
			return out, nil
		}, scope(scopeRegister), created),
		route("GET", "/api/v1/applications/{app}/clients/{client}", "application:read", "Read a client", func(c *Call, in appClient) (oauth.Client, error) {
			return c.client(in.ID)
		}),
		route("PATCH", "/api/v1/applications/{app}/clients/{client}", "application:clients.write", "Change a client; disabling it ends its tokens", func(c *Call, in clientPatch) (oauth.Client, error) {
			old, err := c.client(in.ID)
			if err != nil {
				return old, err
			}
			n, err := in.Into(ClientChange{old.Enabled, old.Settings})
			if err != nil {
				return old, err
			}
			// Another key or platform is another way in, just as a new secret is.
			if c.Caller.Sess != nil && !oauth.Same(old.Settings.Proof(), n.Settings.Proof()) {
				if err := c.recent(); err != nil {
					return old, err
				}
			}
			if _, _, err := s.OAuth.SaveClient(c, c.Tx, in.ID, c.App.ID, n.Settings, n.Enabled); err != nil {
				return old, err
			}
			return c.client(in.ID)
		}),
		route("DELETE", "/api/v1/applications/{app}/clients/{client}", "application:clients.write", "Delete a client", func(c *Call, in appClient) (none, error) {
			if _, err := c.client(in.ID); err != nil {
				return none{}, err
			}
			return none{}, s.OAuth.DeleteClient(c, c.Tx, in.ID)
		}, fresh),
		route("POST", "/api/v1/applications/{app}/clients/{client}/secret", "application:clients.write", "Make a new client secret; the old one keeps working for a while", func(c *Call, in struct {
			App     string `path:"app"`
			ID      string `path:"client"`
			Overlap int    `json:"overlap_minutes"`
			Method  string `json:"token_endpoint_auth_method,omitempty"` // for a client that proves itself otherwise: from now on with the secret, and nothing else
		}) (out struct {
			Secret string `json:"client_secret"`
		}, err error) {
			if in.Overlap < 0 || in.Overlap > 7*24*60 {
				return out, bad("overlap_minutes is at most a week")
			}
			if err := c.lock("/api/v1/applications/" + c.App.ID.String() + "/clients/" + in.ID); err != nil { // a change of the client may be under way
				return out, err
			}
			old, err := c.client(in.ID)
			if err != nil {
				return out, err
			}
			if in.Method != "" {
				set := old.Settings
				if set.Auth, set.JWKS, set.JWKSURI, set.TLSSubject, set.TLSSAN, set.Workloads = in.Method, nil, "", "", "", nil; !strings.HasPrefix(in.Method, "client_secret") {
					return out, bad("token_endpoint_auth_method is client_secret_basic or client_secret_post here")
				}
				if _, _, err := s.OAuth.SaveClient(c, c.Tx, in.ID, c.App.ID, set, old.Enabled); err != nil {
					return out, err
				}
			}
			out.Secret, err = s.OAuth.RotateSecret(c, c.Tx, in.ID, time.Duration(in.Overlap)*time.Minute)
			return out, err
		}, fresh),

		route("POST", "/api/v1/applications/{app}/validate", "application:read", "Compile a model and policies and run their scenarios, without storing anything", func(c *Call, in struct {
			App string `path:"app"`
			Draft
		}) (Findings, error) {
			f, _ := inspect(c.App.Slug, 0, in.Draft)
			return f, nil
		}),
		route("GET", "/api/v1/applications/{app}/versions", "application:read", "Versions of the model and policies, newest first", func(c *Call, in struct {
			App   string `path:"app"`
			After int    `query:"after"`
			Limit int    `query:"limit"`
		}) (Page[authz.Version], error) {
			n := limited(cmp.Or(in.Limit, 500))
			vs, err := authz.Versions(c, c.Tx, c.App.ID, in.After, n)
			return page(vs, n, func(v authz.Version) string { return itoa(v.Version) }), err
		}),
		route("POST", "/api/v1/applications/{app}/versions", "application:policies.write", "Store a new draft", func(c *Call, in struct {
			App string `path:"app"`
			Draft
		}) (authz.Version, error) {
			return c.draft(0, in.Draft)
		}, created),
		route("GET", "/api/v1/applications/{app}/versions/{n}", "application:read", "Read a version", func(c *Call, in appVersion) (authz.Version, error) {
			return authz.GetVersion(c, c.Tx, c.App.ID, in.N)
		}),
		route("PUT", "/api/v1/applications/{app}/versions/{n}", "application:policies.write", "Replace a draft", func(c *Call, in struct {
			App string `path:"app"`
			N   int    `path:"n"`
			Draft
		}) (authz.Version, error) {
			if in.N < 1 {
				return authz.Version{}, db.ErrNotFound
			}
			return c.draft(in.N, in.Draft)
		}),
		route("DELETE", "/api/v1/applications/{app}/versions/{n}", "application:policies.write", "Discard a draft, or reject a version in review", func(c *Call, in appVersion) (none, error) {
			return none{}, authz.Discard(c, c.Tx, c.App.ID, in.N)
		}),
		route("POST", "/api/v1/applications/{app}/versions/{n}/submit", "application:policies.write", "Freeze a draft for review; it must compile and pass its scenarios", func(c *Call, in appVersion) (none, error) {
			return none{}, authz.Submit(c, c.Tx, c.App.ID, in.N)
		}),
		route("POST", "/api/v1/applications/{app}/versions/{n}/approve", "application:policies.approve", "Approve a version someone else wrote", func(c *Call, in appVersion) (none, error) {
			return none{}, authz.Approve(c, c.Tx, c.App.ID, in.N)
		}, fresh),
		route("POST", "/api/v1/applications/{app}/versions/{n}/activate", "application:policies.publish", "Publish a reviewed version, or roll back to an older one", func(c *Call, in appVersion) (none, error) {
			return none{}, e.Activate(c, c.Tx, c.App.ID, in.N)
		}, fresh),
		route("GET", "/api/v1/applications/{app}/versions/{n}/compare", "application:read", "What changed since another version", func(c *Call, in struct {
			App  string `path:"app"`
			N    int    `path:"n"`
			With int    `query:"with"`
		}) (authz.Diff, error) {
			a, err := c.compiled(in.With)
			if err != nil {
				return authz.Diff{}, err
			}
			b, err := c.compiled(in.N)
			if err != nil {
				return authz.Diff{}, err
			}
			return authz.Compare(a, b), nil
		}),
		route("GET", "/api/v1/applications/{app}/versions/{n}/impact", "application:decisions.explain", "How the version would answer recorded questions differently", func(c *Call, in appVersion) (authz.Impact, error) {
			set, err := c.compiled(in.N)
			if err != nil {
				return authz.Impact{}, err
			}
			return e.Preview(c, c.Tx, set, 2000)
		}),

		route("GET", "/api/v1/applications/{app}/relations", "body", "Relationships about an application's objects", func(c *Call, in struct {
			App         string `path:"app"`
			ObjectType  string `query:"object_type"`
			ObjectID    string `query:"object_id"`
			Relation    string `query:"relation"`
			SubjectType string `query:"subject_type"`
			SubjectID   string `query:"subject_id"`
			After       string `query:"after"`
			Limit       int    `query:"limit"`
		}) (Page[authz.Tuple], error) {
			if err := c.appRight(oauth.ScopeWrite, "application:relations.read", c.App); err != nil {
				return Page[authz.Tuple]{}, err
			}
			if in.ObjectType == "" {
				in.ObjectType = c.App.Slug + ".*"
			} else if !strings.HasPrefix(in.ObjectType, c.App.Slug+".") {
				return Page[authz.Tuple]{}, bad("object_type must be a type of this application, such as %s.document", c.App.Slug)
			}
			n := limited(in.Limit)
			ts, err := authz.Find(c, c.Tx, authz.Filter{Object: authz.Ref{Type: in.ObjectType, ID: in.ObjectID}, Relation: in.Relation, Subject: authz.Ref{Type: in.SubjectType, ID: in.SubjectID}, After: in.After, Limit: n})
			return page(ts, n, authz.Tuple.Cursor), err
		}, scope(oauth.ScopeWrite)),
		route("POST", "/api/v1/applications/{app}/relations", "body", "Add and remove relationships in one step", func(c *Call, in struct {
			App    string        `path:"app"`
			Add    []authz.Tuple `json:"add,omitempty"`
			Remove []authz.Tuple `json:"remove,omitempty"`
		}) (none, error) {
			if err := c.appRight(oauth.ScopeWrite, "application:relations.write", c.App); err != nil {
				return none{}, err
			}
			if len(in.Add)+len(in.Remove) > 1000 {
				return none{}, bad("at most 1000 relationships at a time")
			}
			for i := range in.Add {
				in.Add[i].Source = "" // only Wardreeve itself says where a relationship comes from
			}
			return none{}, e.Write(c, c.Tx, c.App.Slug, in.Add, in.Remove)
		}, scope(oauth.ScopeWrite)),
		route("DELETE", "/api/v1/applications/{app}/objects/{type}/{id}", "body", "Forget an object that was deleted, with all its relationships", func(c *Call, in struct {
			App  string `path:"app"`
			Type string `path:"type"`
			ID   string `path:"id"`
		}) (none, error) {
			if err := c.appRight(oauth.ScopeWrite, "application:relations.write", c.App); err != nil {
				return none{}, err
			}
			if strings.Contains(in.Type, ".") {
				return none{}, bad("write the type without the application's name")
			}
			return none{}, e.RemoveObject(c, c.Tx, authz.Ref{Type: c.App.Slug + "." + in.Type, ID: in.ID})
		}, scope(oauth.ScopeWrite)),
	}
}

func (c *Call) saveApp(a authz.App) (authz.App, error) {
	if strings.HasPrefix(a.Audience, c.Site.Base) {
		return a, bad("the audience is the address of your application, not of Wardreeve")
	}
	return authz.SaveApp(c, c.Tx, a)
}

func (c *Call) draft(n int, d Draft) (authz.Version, error) {
	n, err := authz.SaveDraft(c, c.Tx, c.App.ID, n, authz.Version{Model: d.Model, Policies: d.Policies, Scenarios: d.Scenarios, Note: d.Note})
	if err != nil {
		return authz.Version{}, err
	}
	return authz.GetVersion(c, c.Tx, c.App.ID, n)
}

// appRight checks a right within one application. A service that authenticated as a client has it
// for its own application through the scope it was given at registration; people need the
// permission, and a token with only this scope never reaches other applications.
func (c *Call) appRight(scope, permission string, app authz.App) error {
	who := c.Caller
	if who.Client != "" {
		own := who.App == app.Slug
		if own && !who.Auth.Present && slices.Contains(who.Scopes, scope) {
			return nil // also with the scope admin beside it: more scopes never mean less
		}
		if !own && !slices.Contains(who.Scopes, oauth.ScopeAdmin) {
			return problem(403, "forbidden", "This client belongs to another application.")
		}
	}
	return c.may(permission, authz.Ref{Type: "application", ID: app.ID.String()})
}

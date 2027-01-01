package api

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/governance"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/google/uuid"
)

func itoa(n int) string { return strconv.Itoa(n) }

// Question is one decision to make.
type Question struct {
	// Token is the access token the person sent to the application. With it, their identity and what
	// Wardreeve knows about the sign-in (assurance, time, risk) come from Wardreeve itself. Without it,
	// policies that depend on the sign-in refuse.
	Token      string         `json:"token,omitempty"`
	Principal  string         `json:"principal,omitempty"` // ID of the user or service, instead of a token
	Action     string         `json:"action"`
	Resource   authz.Resource `json:"resource"`
	Context    map[string]any `json:"context,omitempty"`
	Supports   []string       `json:"supports,omitempty"` // obligation kinds the application carries out
	Capability string         `json:"capability,omitempty"`
	OnBehalfOf string         `json:"on_behalf_of,omitempty"`
	Explain    bool           `json:"explain,omitempty"`
}

// subject is who a token stands for, and for a token for this API the application whose client got it.
type subject struct {
	oauth.Claims
	app uuid.UUID
}

const maxQuestions = 200

// errType is a type of objects that nothing defines.
type errType struct{ name string }

func (e errType) Error() string { return "no application owns the type " + strconv.Quote(e.name) }

// ask turns a question into a request for the engine, after checking that the caller may ask it.
func (c *Call) ask(q Question, apps map[string]authz.App) (authz.Request, error) {
	r := authz.Request{Principal: q.Principal, Action: q.Action, Resource: q.Resource, Context: q.Context, Supports: q.Supports, Capability: q.Capability, OnBehalfOf: q.OnBehalfOf, Explain: q.Explain,
		Session: authz.Session{Client: c.Caller.Client}}
	slug, _, owned := strings.Cut(q.Resource.Type, ".")
	app, known := apps[slug]
	if owned && !known {
		var err error
		if app, err = findApp(c, c.Tx, slug); errors.Is(err, db.ErrNotFound) {
			return r, errType{q.Resource.Type}
		} else if err != nil {
			return r, err
		}
		if err := c.appRight(oauth.ScopeCheck, "application:decisions.check", app); err != nil {
			return r, err
		}
		apps[slug] = app
	}
	if !owned {
		if !slices.Contains([]string{"tenant", "application", "group", "user"}, slug) {
			return r, errType{slug}
		}
		if err := c.may("tenant:access.read", c.tenant()); err != nil {
			return r, err
		}
	}
	if q.Explain {
		// An explanation reveals names, roles and attributes (AZ-08), so the scope is not enough.
		on, need := c.tenant(), "tenant:access.read"
		if owned {
			on, need = authz.Ref{Type: "application", ID: app.ID.String()}, "application:decisions.explain"
		}
		if err := c.may(need, on); err != nil {
			return r, err
		}
	}
	if q.Token == "" {
		if q.Principal == "" && q.Capability == "" {
			return r, bad("a question names a principal, a token or a capability")
		}
		return r, nil
	}
	t, known := c.people[q.Token]
	if !known {
		var err error
		if t.Claims, err = c.OAuth.Inspect(c, c.Tx, c.Site, q.Token); err == nil && t.Audience == c.Site.API() && slices.Contains(strings.Fields(t.Scope), oauth.ScopeAccount) {
			err = c.Tx.QueryRow(c, `SELECT app_id FROM clients WHERE tenant_id = $1 AND id = $2`, c.Tx.Tenant, t.Client).Scan(&t.app)
		}
		if err != nil && !errors.Is(err, oauth.ErrToken) {
			return r, err
		}
		if c.people == nil {
			c.people = map[string]subject{}
		}
		c.people[q.Token] = t // a list of 200 questions about one person is one look
	}
	// A token for another application is refused, so that it cannot pretend to have the person there. One
	// for this API counts if a client of the application got it to show people their account: it needs only one.
	if t.Subject == "" || owned && t.Audience != app.Audience && t.app != app.ID {
		return r, problem(400, "invalid_subject_token", "The person's token is not valid for this application.")
	}
	if q.Principal != "" && q.Principal != t.Subject {
		return r, bad("the token belongs to another principal")
	}
	r.Principal = t.Subject
	r.Session = authz.Session{Client: t.Client}
	if t.AuthTime > 0 {
		r.Session = authz.Session{AAL: t.AAL(), AMR: t.AMR, AuthAt: time.Unix(t.AuthTime, 0), Client: t.Client, Present: true}
		if id, err := uuid.Parse(t.Session); err == nil {
			risk, err := db.Column[int](c, c.Tx, `SELECT risk FROM sessions WHERE tenant_id = $1 AND id = $2`, c.Tx.Tenant, id)
			if err != nil {
				return r, err
			}
			if len(risk) > 0 {
				r.Session.Risk = risk[0]
			}
		}
	}
	return r, nil
}

func (c *Call) check(qs []Question, minRevision string) ([]authz.Decision, error) {
	if len(qs) == 0 || len(qs) > maxQuestions {
		return nil, bad("ask between 1 and %d questions at a time", maxQuestions)
	}
	apps := map[string]authz.App{}
	reqs := make([]authz.Request, len(qs))
	for i, q := range qs {
		var err error
		if reqs[i], err = c.ask(q, apps); err != nil {
			return nil, err
		}
	}
	ds, err := c.OAuth.Authz.Decide(c, c.Tx, reqs, authz.Options{MinRevision: minRevision})
	if err != nil {
		return nil, err
	}
	set := c.Site.Tenant.Settings.Decisions
	c.OAuth.Authz.Log(c.Tx.Tenant, reqs, ds, set.LogPermits, set.LogInputs)
	return ds, nil
}

// LoggedDecision is an entry of the decision log.
type LoggedDecision struct {
	ID        uuid.UUID      `json:"id"`
	At        time.Time      `json:"at"`
	ClientID  string         `json:"client_id"`
	Principal string         `json:"principal"`
	Action    string         `json:"action"`
	Object    string         `json:"object"`
	Result    string         `json:"result"`
	Reason    string         `json:"reason"`
	Version   *int           `json:"policy_version,omitempty"`
	Request   map[string]any `json:"request,omitempty"`
}

// operation finds a request for an operation of the application in the path.
func (c *Call) operation(id uuid.UUID) (governance.Request, error) {
	if err := c.appRight(oauth.ScopeCheck, "application:decisions.check", c.App); err != nil {
		return governance.Request{}, err
	}
	r, err := governance.GetRequest(c, c.Tx, id)
	if err == nil && (r.Kind != "operation" || !strings.HasPrefix(r.ObjectType, c.App.Slug+".")) {
		err = db.ErrNotFound
	}
	return r, err
}

func (s *Server) decisions() []Route {
	return []Route{
		route("POST", "/api/v1/check", "body", "Decide up to 200 questions from one consistent state", func(c *Call, in struct {
			Requests    []Question `json:"requests"`
			MinRevision string     `json:"min_revision,omitempty"` // refuse as stale if the data is older
		}) (out struct {
			Decisions []authz.Decision `json:"decisions"`
		}, err error) {
			out.Decisions, err = c.check(in.Requests, in.MinRevision)
			return out, err
		}, scope(oauth.ScopeCheck), snap),
		route("POST", "/api/v1/list-objects", "body", "Which objects of a type may someone act on? The answer can filter the application's own query", func(c *Call, in Question) (authz.ObjectList, error) {
			in.Resource.ID = "*"
			r, err := c.ask(in, map[string]authz.App{})
			if err != nil {
				return authz.ObjectList{}, err
			}
			return s.OAuth.Authz.ListObjects(c, c.Tx, r)
		}, scope(oauth.ScopeCheck), snap),
		route("POST", "/api/v1/list-subjects", "body", "Who may do this to an object?", func(c *Call, in struct {
			Action   string         `json:"action"`
			Resource authz.Resource `json:"resource"`
			Context  map[string]any `json:"context,omitempty"`
			Limit    int            `json:"limit,omitempty"`
		}) (authz.SubjectList, error) {
			r, err := c.ask(Question{Principal: "*", Action: in.Action, Resource: in.Resource, Context: in.Context}, map[string]authz.App{})
			if err != nil {
				return authz.SubjectList{}, err
			}
			return s.OAuth.Authz.ListSubjects(c, c.Tx, r, limited(in.Limit), true)
		}, scope(oauth.ScopeCheck), snap),
		route("GET", "/api/v1/applications/{app}/permissions", "body", "The actions someone may do on one object", func(c *Call, in struct {
			App       string `path:"app"`
			Principal string `query:"principal"`
			Type      string `query:"type"`
			ID        string `query:"id"`
		}) (out struct {
			Actions map[string]authz.Decision `json:"actions"`
		}, err error) {
			out.Actions = map[string]authz.Decision{}
			if err := c.appRight(oauth.ScopeCheck, "application:decisions.check", c.App); err != nil {
				return out, err
			}
			if c.App.ActiveVersion == nil {
				return out, bad("the application has no active policy version")
			}
			set, err := c.compiled(*c.App.ActiveVersion)
			if err != nil {
				return out, err
			}
			typ, ok := set.Model.Types[strings.TrimPrefix(in.Type, c.App.Slug+".")]
			if !ok {
				return out, bad("the model has no type %q", in.Type)
			}
			var reqs []authz.Request
			for a := range typ.Actions {
				reqs = append(reqs, authz.Request{Principal: in.Principal, Action: a, Resource: authz.Resource{Ref: authz.Ref{Type: c.App.Slug + "." + strings.TrimPrefix(in.Type, c.App.Slug+"."), ID: in.ID}}, Session: authz.Session{Client: c.Caller.Client}})
			}
			ds, err := s.OAuth.Authz.CheckTx(c, c.Tx, reqs, authz.Options{})
			for i, d := range ds {
				out.Actions[reqs[i].Action] = d
			}
			return out, err
		}, scope(oauth.ScopeCheck), snap),
		route("POST", "/api/v1/applications/{app}/requests", "body", "Ask for the approval of an operation, for the person whose token the application has", func(c *Call, in struct {
			App      string        `path:"app"`
			Token    string        `json:"token"` // the access token the person sent to the application: nobody asks in the name of somebody who is not there
			Action   string        `json:"action"`
			Resource authz.Ref     `json:"resource"`
			Details  authz.Details `json:"details,omitzero"` // the values it is asked for; the approval counts only for the same
			Reason   string        `json:"reason"`           // for those who decide
			Minutes  int           `json:"minutes,omitempty"`
		}) (governance.Request, error) {
			if !strings.HasPrefix(in.Resource.Type, c.App.Slug+".") {
				return governance.Request{}, bad("the resource must be of a type of this application, such as %s.document", c.App.Slug)
			}
			if in.Token == "" {
				return governance.Request{}, bad("token is missing: send the person's access token")
			}
			r, err := c.ask(Question{Token: in.Token, Action: in.Action, Resource: authz.Resource{Ref: in.Resource}}, map[string]authz.App{})
			if err != nil {
				return governance.Request{}, err
			}
			who, err := uuid.Parse(r.Principal)
			if err != nil {
				return governance.Request{}, bad("the token is not a person's")
			}
			return s.Gov.Ask(c, c.Tx, governance.Request{Kind: "operation", RequesterID: who, Action: in.Action, ObjectType: in.Resource.Type, ObjectID: in.Resource.ID, Details: in.Details, Reason: in.Reason, Minutes: in.Minutes})
		}, scope(oauth.ScopeCheck), created),
		route("GET", "/api/v1/applications/{app}/requests/{id}", "body", "What became of a request for an operation", func(c *Call, in struct {
			App string    `path:"app"`
			ID  uuid.UUID `path:"id"`
		}) (governance.Request, error) {
			return c.operation(in.ID)
		}, scope(oauth.ScopeCheck)),
		route("POST", "/api/v1/applications/{app}/requests/{id}/use", "body", "Use up an approval, just before doing what was approved. Send the same question as to check. It works once, and only for that: whoever gets 409 must not do it", func(c *Call, in struct {
			App       string         `path:"app"`
			ID        uuid.UUID      `path:"id"`
			Token     string         `json:"token,omitempty"`     // the person's access token
			Principal string         `json:"principal,omitempty"` // or their ID
			Action    string         `json:"action"`
			Resource  authz.Resource `json:"resource"`
			Context   map[string]any `json:"context,omitempty"`
		}) (none, error) {
			if _, err := c.operation(in.ID); err != nil {
				return none{}, err
			}
			r, err := c.ask(Question{Token: in.Token, Principal: in.Principal, Action: in.Action, Resource: in.Resource, Context: in.Context}, map[string]authz.App{})
			if err != nil {
				return none{}, err
			}
			return none{}, s.Gov.Use(c, c.Tx, in.ID, r)
		}, scope(oauth.ScopeCheck)),
		route("GET", "/api/v1/applications/{app}/decisions", "application:decisions.explain", "The decision log: refusals, and permits if the tenant records them", func(c *Call, in struct {
			App       string    `path:"app"`
			Principal string    `query:"principal"`
			Object    string    `query:"object"`
			Result    string    `query:"result"`
			After     uuid.UUID `query:"after"`
			Limit     int       `query:"limit"`
		}) (Page[LoggedDecision], error) {
			n := limited(in.Limit)
			who := `$3::text IS NOT NULL`
			if in.Principal != "" {
				who = `principal = $3` // so that PostgreSQL sees that the index helps
			}
			rows, err := db.All[LoggedDecision](c, c.Tx, `SELECT id, at, client_id, principal, action, object, result, reason, version, request FROM decision_log
				WHERE tenant_id = $1 AND starts_with(object, $2) AND `+who+` AND ($4 = '' OR object = $4) AND ($5 = '' OR result = $5)
				  AND ($6 = '00000000-0000-0000-0000-000000000000'::uuid OR id < $6) ORDER BY id DESC LIMIT $7`, c.Tx.Tenant, c.App.Slug+".", in.Principal, in.Object, in.Result, in.After, n)
			return page(rows, n, func(r LoggedDecision) string { return r.ID.String() }), err
		}),
	}
}

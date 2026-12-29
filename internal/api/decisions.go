package api

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bloopdex/aegis/internal/authz"
	"github.com/bloopdex/aegis/internal/db"
	"github.com/bloopdex/aegis/internal/oauth"
	"github.com/google/uuid"
)

func itoa(n int) string { return strconv.Itoa(n) }

// Question is one decision to make.
type Question struct {
	// Token is the access token the person sent to the application. With it, their identity and what
	// Aegis knows about the sign-in (assurance, time, risk) come from Aegis itself. Without it,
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

const maxQuestions = 200

// ask turns a question into a request for the engine, after checking that the caller may ask it.
func (c *Call) ask(q Question, apps map[string]authz.App) (authz.Request, error) {
	r := authz.Request{Principal: q.Principal, Action: q.Action, Resource: q.Resource, Context: q.Context, Supports: q.Supports, Capability: q.Capability, OnBehalfOf: q.OnBehalfOf, Explain: q.Explain,
		Session: authz.Session{Client: c.Caller.Client}}
	slug, _, owned := strings.Cut(q.Resource.Type, ".")
	app, known := apps[slug]
	if owned && !known {
		var err error
		if app, err = findApp(c, c.Tx, slug); errors.Is(err, db.ErrNotFound) {
			return r, bad("no application owns the type %q", q.Resource.Type)
		} else if err != nil {
			return r, err
		}
		if err := c.appRight(oauth.ScopeCheck, "application:decisions.check", app); err != nil {
			return r, err
		}
		apps[slug] = app
	}
	if !owned {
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
	t, err := c.OAuth.Inspect(c, c.Tx, c.Site, q.Token)
	if errors.Is(err, oauth.ErrToken) || err == nil && owned && t.Audience != app.Audience {
		return r, problem(400, "invalid_subject_token", "The person's token is not valid for this application.")
	} else if err != nil {
		return r, err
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
			return s.OAuth.Authz.ListSubjects(c, c.Tx, r, limited(in.Limit))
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
		route("GET", "/api/v1/applications/{app}/decisions", "application:decisions.explain", "The decision log: refusals, and permits if the tenant records them", func(c *Call, in struct {
			App       string    `path:"app"`
			Principal string    `query:"principal"`
			Object    string    `query:"object"`
			Result    string    `query:"result"`
			After     uuid.UUID `query:"after"`
			Limit     int       `query:"limit"`
		}) (Page[LoggedDecision], error) {
			n := limited(in.Limit)
			rows, err := db.All[LoggedDecision](c, c.Tx, `SELECT id, at, client_id, principal, action, object, result, reason, version, request FROM decision_log
				WHERE tenant_id = $1 AND starts_with(object, $2) AND ($3 = '' OR principal = $3) AND ($4 = '' OR object = $4) AND ($5 = '' OR result = $5)
				  AND ($6 = '00000000-0000-0000-0000-000000000000'::uuid OR id < $6) ORDER BY id DESC LIMIT $7`, c.Tx.Tenant, c.App.Slug+".", in.Principal, in.Object, in.Result, in.After, n)
			return page(rows, n, func(r LoggedDecision) string { return r.ID.String() }), err
		}),

		// AuthZEN Authorization API 1.0
		route("POST", "/access/v1/evaluation", "body", "AuthZEN access evaluation", func(c *Call, in zenRequest) (zenDecision, error) {
			q, err := in.question(zenRequest{})
			if err != nil {
				return zenDecision{}, err
			}
			ds, err := c.check([]Question{q}, "")
			if err != nil {
				return zenDecision{}, err
			}
			return zen(ds[0]), nil
		}, scope(oauth.ScopeCheck), snap),
		route("POST", "/access/v1/evaluations", "body", "AuthZEN access evaluations", func(c *Call, in struct {
			zenRequest
			Evaluations []zenRequest `json:"evaluations"`
			Options     struct {
				Semantic string `json:"evaluations_semantic,omitempty"`
			} `json:"options,omitzero"`
		}) (out struct {
			Evaluations []zenDecision `json:"evaluations"`
		}, err error) {
			sem := in.Options.Semantic
			if !slices.Contains([]string{"", "execute_all", "deny_on_first_deny", "permit_on_first_permit"}, sem) {
				return out, bad("unknown evaluations_semantic %q", sem)
			}
			if len(in.Evaluations) == 0 {
				in.Evaluations = []zenRequest{{}}
			}
			qs := make([]Question, len(in.Evaluations))
			for i, e := range in.Evaluations {
				if qs[i], err = e.question(in.zenRequest); err != nil {
					return out, err
				}
			}
			ds, err := c.check(qs, "")
			if err != nil {
				return out, err
			}
			for _, d := range ds {
				out.Evaluations = append(out.Evaluations, zen(d))
				if sem == "deny_on_first_deny" && !d.Allowed || sem == "permit_on_first_permit" && d.Allowed {
					break
				}
			}
			return out, nil
		}, scope(oauth.ScopeCheck), snap),
		route("POST", "/access/v1/search/resource", "body", "AuthZEN resource search", func(c *Call, in zenRequest) (out zenResults, err error) {
			in.Resource.ID = "*"
			q, err := in.question(zenRequest{})
			if err != nil {
				return out, err
			}
			r, err := c.ask(q, map[string]authz.App{})
			if err != nil {
				return out, err
			}
			l, err := s.OAuth.Authz.ListObjects(c, c.Tx, r)
			if err != nil {
				return out, err
			}
			out.Results = []zenEntity{}
			for _, id := range l.IDs {
				out.Results = append(out.Results, zenEntity{Type: in.Resource.Type, ID: id})
			}
			// The standard has no words for "everything", so the caller learns that the list is partial.
			out.Context = map[string]any{"complete": l.Complete && !l.All && !l.AllIf && len(l.Under)+len(l.UnderIf)+len(l.Conditional) == 0, "revision": l.Revision}
			return out, nil
		}, scope(oauth.ScopeCheck), snap),
		route("POST", "/access/v1/search/subject", "body", "AuthZEN subject search", func(c *Call, in zenRequest) (out zenResults, err error) {
			in.Subject.ID = "*"
			q, err := in.question(zenRequest{})
			if err != nil {
				return out, err
			}
			r, err := c.ask(q, map[string]authz.App{})
			if err != nil {
				return out, err
			}
			l, err := s.OAuth.Authz.ListSubjects(c, c.Tx, r, 500)
			if err != nil {
				return out, err
			}
			out.Results = []zenEntity{}
			for _, u := range l.Users {
				if !u.Conditional {
					out.Results = append(out.Results, zenEntity{Type: "user", ID: u.ID})
				}
			}
			out.Context = map[string]any{"complete": l.Complete && !l.Everyone && len(l.Policies) == 0, "revision": l.Revision}
			return out, nil
		}, scope(oauth.ScopeCheck), snap),
	}
}

func zenMetadata(base string) map[string]string {
	return map[string]string{"policy_decision_point": base, "access_evaluation_endpoint": base + "/access/v1/evaluation", "access_evaluations_endpoint": base + "/access/v1/evaluations",
		"search_resource_endpoint": base + "/access/v1/search/resource", "search_subject_endpoint": base + "/access/v1/search/subject"}
}

// zenEntity is a subject or resource of AuthZEN.
type zenEntity struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

type zenRequest struct {
	Subject zenEntity `json:"subject,omitzero"`
	Action  struct {
		Name       string         `json:"name"`
		Properties map[string]any `json:"properties,omitempty"`
	} `json:"action,omitzero"`
	Resource zenEntity      `json:"resource,omitzero"`
	Context  map[string]any `json:"context,omitempty"`
}

type zenDecision struct {
	Decision bool           `json:"decision"`
	Context  map[string]any `json:"context,omitempty"`
}

type zenResults struct {
	Results []zenEntity    `json:"results"`
	Context map[string]any `json:"context,omitempty"`
}

// question fills what is missing from the defaults of a batch. Attributes of a subject come from
// the directory, never from the caller, so stating them is an error rather than silently ignored.
func (z zenRequest) question(def zenRequest) (Question, error) {
	if z.Subject.Type == "" && z.Subject.ID == "" {
		z.Subject = def.Subject
	}
	if z.Action.Name == "" {
		z.Action = def.Action
	}
	if z.Resource.Type == "" && z.Resource.ID == "" {
		z.Resource = def.Resource
	}
	if z.Context == nil {
		z.Context = def.Context
	}
	if z.Subject.Type != "user" || z.Subject.ID == "" || z.Action.Name == "" || z.Resource.Type == "" || z.Resource.ID == "" {
		return Question{}, bad("subject (of type user), action and resource are required")
	}
	if len(z.Subject.Properties)+len(z.Action.Properties) > 0 {
		return Question{}, bad("properties of the subject and action are not accepted: subjects are described by the directory, and what a request is about belongs in context")
	}
	q := Question{Principal: z.Subject.ID, Action: z.Action.Name, Resource: authz.Resource{Ref: authz.Ref{Type: z.Resource.Type, ID: z.Resource.ID}, Attributes: z.Resource.Properties}, Context: z.Context}
	return q, nil
}

func zen(d authz.Decision) zenDecision {
	out := zenDecision{Decision: d.Allowed, Context: map[string]any{"reason": d.Reason, "revision": d.Revision}}
	if d.Message != "" {
		out.Context["message"] = d.Message
	}
	if len(d.Required) > 0 {
		out.Context["required"] = d.Required
	}
	if len(d.Obligations) > 0 {
		out.Context["obligations"] = d.Obligations
	}
	return out
}

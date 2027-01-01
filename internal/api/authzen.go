package api

import (
	"errors"
	"slices"
	"strings"

	"github.com/bloopdex/wardreeve/internal/authz"
)

// AuthZEN Authorization API 1.0, for applications and gateways that speak it. Types are written
// app.type, and a subject is the ID of a user or service.

// zenEntity is a subject or resource of AuthZEN.
type zenEntity struct {
	Type       string         `json:"type"`
	ID         string         `json:"id,omitempty"`
	Properties map[string]any `json:"properties,omitempty"`
}

type zenAction struct {
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties,omitempty"`
}

type zenRequest struct {
	Subject  *zenEntity     `json:"subject,omitempty"`
	Action   *zenAction     `json:"action,omitempty"`
	Resource *zenEntity     `json:"resource,omitempty"`
	Context  map[string]any `json:"context,omitempty"`
}

type zenDecision struct {
	Decision bool           `json:"decision"`
	Context  map[string]any `json:"context,omitempty"`
}

type zenResults[T any] struct {
	Results []T            `json:"results"`
	Context map[string]any `json:"context,omitempty"`
}

func zenMetadata(base string) map[string]string {
	return map[string]string{"policy_decision_point": base, "access_evaluation_endpoint": base + "/access/v1/evaluation", "access_evaluations_endpoint": base + "/access/v1/evaluations",
		"search_resource_endpoint": base + "/access/v1/search/resource", "search_subject_endpoint": base + "/access/v1/search/subject", "search_action_endpoint": base + "/access/v1/search/action"}
}

// or fills what is missing from the defaults of a batch.
func (z zenRequest) or(def zenRequest) zenRequest {
	if z.Subject == nil {
		z.Subject = def.Subject
	}
	if z.Action == nil {
		z.Action = def.Action
	}
	if z.Resource == nil {
		z.Resource = def.Resource
	}
	if z.Context == nil {
		z.Context = def.Context
	}
	return z
}

func (z zenRequest) question() (Question, error) {
	if z.Subject == nil || z.Subject.Type == "" || z.Subject.ID == "" || z.Action == nil || z.Action.Name == "" || z.Resource == nil || z.Resource.Type == "" || z.Resource.ID == "" {
		return Question{}, bad("subject (type and id), action (name) and resource (type and id) are required")
	}
	who := z.Subject.ID
	if z.Subject.Type != "user" {
		who = z.Subject.Type + ":" + who // nobody has such an ID, so the engine refuses
	}
	return Question{Principal: who, Action: z.Action.Name, Resource: authz.Resource{Ref: authz.Ref{Type: z.Resource.Type, ID: z.Resource.ID}, Attributes: z.Resource.Properties}, Context: z.Context}, nil
}

// ignored names what the caller said and Wardreeve does not use: a subject is described by the
// directory, never by who asks, and what a request is about belongs in context. The standard wants
// such properties accepted, so the answer says that they had no part in it.
func (z zenRequest) ignored() (out []string) {
	if z.Subject != nil && len(z.Subject.Properties) > 0 {
		out = append(out, "subject.properties")
	}
	if z.Action != nil && len(z.Action.Properties) > 0 {
		out = append(out, "action.properties")
	}
	return out
}

func (z zenRequest) answer(d authz.Decision) zenDecision {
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
	if i := z.ignored(); i != nil {
		out.Context["ignored"] = i
	}
	return out
}

// search asks for everything that can stand in place of one part of the question. A search for
// something that does not exist has no results; it is not an error.
func (c *Call) search(z zenRequest) (r authz.Request, set *authz.Set, none bool, err error) {
	q, err := z.question()
	if err != nil {
		return r, nil, false, err
	}
	apps := map[string]authz.App{}
	r, err = c.ask(q, apps)
	if errors.As(err, new(errType)) {
		return r, nil, true, nil
	} else if err != nil {
		return r, nil, false, err
	}
	slug, name, owned := strings.Cut(r.Resource.Type, ".")
	if !owned {
		return r, nil, false, bad("searches work on the types of applications, written app.type")
	}
	if apps[slug].ActiveVersion == nil {
		return r, nil, false, bad("the application has no active policy version")
	}
	c.App = apps[slug]
	if set, err = c.compiled(*apps[slug].ActiveVersion); err != nil {
		return r, nil, false, err
	}
	typ, ok := set.Model.Types[name]
	if _, known := typ.Actions[r.Action]; !ok || !known && r.Action != "*" {
		return r, nil, true, nil
	}
	return r, set, false, nil
}

func (s *Server) authzen() []Route {
	return []Route{
		route("POST", "/access/v1/evaluation", "body", "AuthZEN access evaluation", func(c *Call, in zenRequest) (zenDecision, error) {
			q, err := in.question()
			if err != nil {
				return zenDecision{}, err
			}
			ds, err := c.check([]Question{q}, "")
			if err != nil {
				return zenDecision{}, err
			}
			return in.answer(ds[0]), nil
		}, authzen),
		route("POST", "/access/v1/evaluations", "body", "AuthZEN access evaluations. Without evaluations, the answer is that of a single evaluation", func(c *Call, in struct {
			zenRequest
			Evaluations []zenRequest `json:"evaluations"`
			Options     struct {
				Semantic string `json:"evaluations_semantic,omitempty"`
			} `json:"options,omitzero"`
		}) (out struct {
			Evaluations []zenDecision  `json:"evaluations,omitempty"`
			Decision    *bool          `json:"decision,omitempty"`
			Context     map[string]any `json:"context,omitempty"`
		}, err error) {
			sem := in.Options.Semantic
			if !slices.Contains([]string{"", "execute_all", "deny_on_first_deny", "permit_on_first_permit"}, sem) {
				return out, bad("unknown evaluations_semantic %q", sem)
			}
			each := in.Evaluations
			if len(each) == 0 {
				each = []zenRequest{{}}
			}
			qs := make([]Question, len(each))
			for i := range each {
				each[i] = each[i].or(in.zenRequest)
				if qs[i], err = each[i].question(); err != nil {
					return out, err
				}
			}
			ds, err := c.check(qs, "")
			if err != nil {
				return out, err
			}
			if len(in.Evaluations) == 0 {
				one := each[0].answer(ds[0])
				out.Decision, out.Context = &one.Decision, one.Context
				return out, nil
			}
			for i, d := range ds {
				out.Evaluations = append(out.Evaluations, each[i].answer(d))
				if sem == "deny_on_first_deny" && !d.Allowed || sem == "permit_on_first_permit" && d.Allowed {
					break
				}
			}
			return out, nil
		}, authzen),
		route("POST", "/access/v1/search/resource", "body", "AuthZEN resource search", func(c *Call, in zenRequest) (zenResults[zenEntity], error) {
			out := zenResults[zenEntity]{Results: []zenEntity{}}
			if in.Resource != nil {
				in.Resource.ID = "*"
			}
			r, _, none, err := c.search(in)
			if err != nil || none {
				return out, err
			}
			l, err := s.OAuth.Authz.ListObjects(c, c.Tx, r)
			if err != nil {
				return out, err
			}
			for _, id := range l.IDs {
				out.Results = append(out.Results, zenEntity{Type: in.Resource.Type, ID: id})
			}
			// The standard has no words for "everything", so the caller learns that the list is partial.
			out.Context = map[string]any{"complete": l.Complete && !l.All && !l.AllIf && len(l.Under)+len(l.UnderIf)+len(l.Conditional) == 0, "revision": l.Revision}
			return out, nil
		}, authzen),
		route("POST", "/access/v1/search/subject", "body", "AuthZEN subject search", func(c *Call, in zenRequest) (zenResults[zenEntity], error) {
			out := zenResults[zenEntity]{Results: []zenEntity{}}
			if in.Subject != nil {
				in.Subject.ID = "*"
			}
			r, _, none, err := c.search(in)
			if err != nil || none || in.Subject.Type != "user" {
				return out, err
			}
			l, err := s.OAuth.Authz.ListSubjects(c, c.Tx, r, 500, false)
			if err != nil {
				return out, err
			}
			sure := true
			for _, u := range l.Users {
				if u.Conditional {
					sure = false
				} else {
					out.Results = append(out.Results, zenEntity{Type: "user", ID: u.ID})
				}
			}
			out.Context = map[string]any{"complete": l.Complete && sure && !l.Everyone && len(l.Policies) == 0, "revision": l.Revision}
			return out, nil
		}, authzen),
		route("POST", "/access/v1/search/action", "body", "AuthZEN action search", func(c *Call, in zenRequest) (zenResults[zenAction], error) {
			out := zenResults[zenAction]{Results: []zenAction{}}
			in.Action = &zenAction{Name: "*"}
			r, set, none, err := c.search(in)
			if err != nil || none {
				return out, err
			}
			_, name, _ := strings.Cut(r.Resource.Type, ".")
			var each []authz.Request
			for a := range set.Model.Types[name].Actions {
				r.Action = a
				each = append(each, r)
			}
			ds, err := s.OAuth.Authz.CheckTx(c, c.Tx, each, authz.Options{})
			for i, d := range ds {
				if d.Allowed {
					out.Results = append(out.Results, zenAction{Name: each[i].Action})
				}
			}
			slices.SortFunc(out.Results, func(a, b zenAction) int { return strings.Compare(a.Name, b.Name) })
			return out, err
		}, authzen),
	}
}

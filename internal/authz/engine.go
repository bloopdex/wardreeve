package authz

import (
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"
	"time"

	cedar "github.com/cedar-policy/cedar-go"
)

// Session is what Wardreeve knows about the sign-in behind a request. It never comes from the caller's
// own statement: the API fills it from a verified access token or browser session.
type Session struct {
	AAL     int       `json:"aal"`
	AMR     []string  `json:"amr,omitempty"`
	AuthAt  time.Time `json:"auth_at,omitzero"`
	Risk    int       `json:"risk"`
	Client  string    `json:"client,omitempty"`
	Present bool      `json:"present"` // false: no session known, as for a service or an unattended job
}

// Resource is the object of a question with the attributes the application supplies for it.
type Resource struct {
	Ref
	Attributes map[string]any `json:"attributes,omitempty"`
	Parents    []Ref          `json:"parents,omitempty"` // containers Wardreeve has not been told about by a stored relationship
}

// Request is one question: may Principal do Action on Resource?
type Request struct {
	Principal string         `json:"principal"`
	Action    string         `json:"action"`
	Resource  Resource       `json:"resource"`
	Context   map[string]any `json:"context,omitempty"`
	Session   Session        `json:"session"`
	Supports  []string       `json:"supports,omitempty"` // obligation kinds the application carries out

	Capability string `json:"-"` // a capability token: act with the authority of whoever issued it
	OnBehalfOf string `json:"on_behalf_of,omitempty"`

	Explain bool `json:"explain,omitempty"`
}

// Results.
const (
	Allow         = "allow"
	Deny          = "deny"
	Indeterminate = "indeterminate" // could not tell; refuses like a denial
	conditional   = "conditional"   // lists only: depends on attributes that are not known here
)

// Reason codes. They are safe to show to applications.
const (
	ReasonGranted      = "granted"
	ReasonForbidden    = "forbidden"
	ReasonNoMatch      = "no_match"
	ReasonUnknown      = "unknown_principal"
	ReasonDisabled     = "disabled"
	ReasonUnsupported  = "unsupported_obligation"
	ReasonStepUp       = "step_up_required"
	ReasonReauth       = "reauthentication_required"
	ReasonApproval     = "approval_required"
	ReasonPolicyError  = "policy_error"
	ReasonInvalid      = "invalid_input"
	ReasonLimit        = "limit_exceeded"
	ReasonNoPolicy     = "no_active_policy"
	ReasonStale        = "stale"
	ReasonDelegation   = "delegation_invalid"
	ReasonNotDelegated = "not_delegated"
	ReasonUnreachable  = "center_unreachable" // from an agent that needs the server for this
)

// Decision is the answer. Only Allowed permits anything.
type Decision struct {
	Allowed     bool         `json:"allowed"`
	Result      string       `json:"result"`
	Reason      string       `json:"reason"`
	Message     string       `json:"message,omitempty"`  // from @message of the refusing policy
	Required    []Obligation `json:"required,omitempty"` // what would turn a refusal into a permit
	Obligations []Obligation `json:"obligations,omitempty"`
	Revision    string       `json:"revision,omitempty"`
	Version     int          `json:"policy_version,omitempty"`
	Explanation *Explanation `json:"explanation,omitempty"`

	audit    bool
	unsure   bool        // in a list: a prohibition depends on what only the application knows
	approval *Obligation // how many approvals the policies want, also if something else is missing before
}

// Approval is how many approvals the policies want for this, and for which values. ok is false if none do.
func (d Decision) Approval() (n int, names []string, ok bool) {
	if d.approval == nil {
		return 0, nil, false
	}
	return atoi(d.approval.Args[0]), d.approval.Args[1:], true
}

// Explanation says why. It can reveal data, so it needs its own permission (AZ-08).
type Explanation struct {
	Detail     string            `json:"detail,omitempty" say:"yes"`
	Policies   []PolicyInfo      `json:"policies,omitempty"` // those that decided
	Errors     map[string]string `json:"errors,omitempty"`   // policies that failed to evaluate
	Relations  []Path            `json:"relations,omitempty"`
	Roles      []Path            `json:"roles,omitempty"`
	Denials    []Path            `json:"denials,omitempty"`
	WouldGrant []string          `json:"would_grant,omitempty"` // relations that give this action
	Principal  *Principal        `json:"principal,omitempty"`
	Context    map[string]any    `json:"context,omitempty"` // context.sys as evaluated
	Delegation []string          `json:"delegation,omitempty"`
	Source     string            `json:"source"` // "central", or the age of a replica
}

// Path shows how the principal came to hold something.
type Path struct {
	Relation string   `json:"relation"`
	On       string   `json:"on"`
	Via      []string `json:"via"` // tuples from the principal to the relation
	Granting bool     `json:"granting"`
	// When the first tuple of the way ends, if one does.
	Until *time.Time `json:"until,omitempty"`
}

// env holds what evaluation needs besides the facts.
type env struct {
	now       time.Time
	zone      *time.Location
	delegated bool
	listing   bool // resource attributes and context are unknown: answer conditional where they matter
	could     bool // obligations that the application has to carry out do not matter
}

func (d Decision) with(result, reason, detail string) Decision {
	d.Result, d.Reason, d.Allowed = result, reason, result == Allow
	if d.Explanation != nil {
		d.Explanation.Detail = detail
	}
	return d
}

// standing is what the relationships and roles alone say.
type standing struct {
	relations map[string]bool // on the resource, after implication and inheritance
	roles     map[string]bool
	granted   bool
	denied    bool
	emergency bool
}

// ancestors lists the resource and everything above it, each once.
func (f *facts) ancestors(q want) []Ref {
	list := slices.Concat([]Ref{q.resource}, q.parents)
	seen := map[Ref]bool{}
	var out []Ref
	for i := 0; i < len(list); i++ {
		if !seen[list[i]] {
			seen[list[i]] = true
			out = append(out, list[i])
			list = append(list, f.parents[list[i]]...)
		}
	}
	for _, r := range q.implicit {
		if !seen[r] {
			out = append(out, r)
		}
	}
	return out
}

// Permits reports whether a role permission such as "billing.*:read" covers type and action.
func Permits(pattern, typ, action string) bool {
	pt, pa, _ := strings.Cut(pattern, ":")
	if pa != "*" && pa != action {
		return false
	}
	if app, ok := strings.CutSuffix(pt, ".*"); ok {
		return strings.HasPrefix(typ, app+".")
	}
	return pt == "*" || pt == typ
}

// standing computes relations by repeating the declared rules until nothing changes. Relations only
// ever get added, so this ends, and cycles in the data do no harm.
func (f *facts) standing(q want) standing {
	s := standing{relations: map[string]bool{}, roles: map[string]bool{}}
	objects := f.ancestors(q)
	on := map[Ref]map[string]bool{}
	for _, o := range objects {
		on[o] = map[string]bool{}
	}
	for _, t := range f.held {
		if on[t.Object] == nil {
			continue
		}
		switch name, isRole := strings.CutPrefix(t.Relation, "role."); {
		case isRole:
			s.roles[name] = true
			for _, p := range f.roles[name] {
				if Permits(p, q.resource.Type, q.action) {
					s.granted = true
					s.emergency = s.emergency || strings.HasPrefix(t.Source, "emergency:")
				}
			}
		case t.Relation == "denied" || t.Relation == "denied."+q.action:
			s.denied = true
		default:
			on[t.Object][t.Relation] = true
		}
	}
	if q.set == nil {
		s.relations = on[q.resource]
		return s
	}
	for changed := true; changed; {
		changed = false
		for _, o := range objects {
			typ, own := strings.CutPrefix(o.Type, q.set.App+".")
			if !own {
				if o.Type == "group" && on[o]["manager"] && !on[o]["member"] {
					on[o]["member"], changed = true, true
				}
				continue
			}
			parents := f.parents[o]
			if o == q.resource {
				parents = slices.Concat(parents, q.parents)
			}
			for name, r := range q.set.Model.Types[typ].Relations {
				if on[o][name] {
					for _, i := range r.Implies {
						if !on[o][i] {
							on[o][i], changed = true, true
						}
					}
					continue
				}
				for _, i := range r.Inherit {
					if slices.ContainsFunc(parents, func(p Ref) bool { return on[p][i] }) {
						on[o][name], changed = true, true
						break
					}
				}
			}
		}
	}
	s.relations = on[q.resource]
	typ := strings.TrimPrefix(q.resource.Type, q.set.App+".")
	for _, r := range q.set.Model.Types[typ].Actions[q.action] {
		s.granted = s.granted || s.relations[r]
	}
	return s
}

// decide evaluates one request against its facts. It is a pure function: the server and remote
// evaluators share it.
func decide(q want, f *facts, r Request, e env) (d Decision) {
	if r.Explain {
		d.Explanation = &Explanation{Principal: f.principal, Source: "central"}
	}
	if q.set != nil {
		d.Version = q.set.Version
	}
	if f.principal == nil {
		return d.with(Deny, ReasonUnknown, "no such principal in this tenant")
	}
	if f.principal.Status != "active" {
		return d.with(Deny, ReasonDisabled, "the principal is "+f.principal.Status)
	}
	if u := f.principal.ValidUntil; u != nil && !e.now.Before(*u) {
		return d.with(Deny, ReasonDisabled, "the principal's account has ended")
	}
	st := f.standing(q)
	if d.Explanation != nil {
		f.explain(q, st, d.Explanation)
	}
	if q.set == nil { // directory objects: roles and denials only, never custom policies
		switch {
		case st.denied:
			return d.with(Deny, ReasonForbidden, "an explicit denial applies")
		case f.overflow != "":
			return d.with(Indeterminate, ReasonLimit, f.overflow)
		case st.granted:
			return d.with(Allow, ReasonGranted, "a role grants this")
		}
		return d.with(Deny, ReasonNoMatch, "no role grants this")
	}
	typ := strings.TrimPrefix(q.resource.Type, q.set.App+".")
	decl, ok := q.set.Model.Types[typ]
	if !ok {
		return d.with(Indeterminate, ReasonInvalid, "the model has no type "+q.resource.Type)
	}
	if _, ok := decl.Actions[q.action]; !ok {
		return d.with(Indeterminate, ReasonInvalid, fmt.Sprintf("type %s has no action %q", q.resource.Type, q.action))
	}
	entities, ctx, sys, err := f.entities(q, r, st, e)
	if d.Explanation != nil {
		d.Explanation.Context = sys
	}
	if err != nil {
		return d.with(Indeterminate, ReasonInvalid, err.Error())
	}
	resource := cedar.NewEntityUID(cedar.EntityType(typ), cedar.String(q.resource.ID))
	if !e.listing {
		if err := q.set.check.Entity(entities[resource]); err != nil {
			return d.with(Indeterminate, ReasonInvalid, err.Error())
		}
	}
	req := cedar.Request{
		Principal: cedar.NewEntityUID("User", cedar.String(q.principal)),
		Action:    cedar.NewEntityUID("Action", cedar.String(q.action)),
		Resource:  resource, Context: ctx}
	if e.listing {
		_, diag := cedar.Authorize(q.set.known, entities, req)
		var unknownForbid, unknownPermit bool
		var with []Obligation
		for id, p := range q.set.scopes.All() {
			if v, x := cedar.Authorize(one{id, p}, entities, req); v == cedar.Allow {
				unknownPermit, with = true, append(with, q.set.info[string(id)].Obligations...)
			} else if len(x.Reasons) > 0 {
				unknownForbid = true
			}
		}
		d = q.set.combine(d, q, f, diag, r, e)
		if unknownForbid && d.Allowed || unknownPermit && d.Reason == ReasonNoMatch {
			d.Obligations = nil
			d = d.with(conditional, "", "")
		}
		d.unsure = unknownForbid
		if d.approval != nil {
			with = append(with, *d.approval)
		}
		for _, o := range combine(with) {
			if o.Kind == "require_approval" {
				d.approval = &o
			}
		}
		return d
	}
	_, diag := cedar.Authorize(q.set.policies, entities, req)
	return q.set.combine(d, q, f, diag, r, e)
}

// combine applies the rule of docs/authorization/README.md: a forbid that is true refuses; a forbid
// that failed, or missing facts, cannot permit; only then does a permit count. Cedar on its own
// would skip a failing forbid, so its verdict is not used.
func (s *Set) combine(d Decision, q want, f *facts, diag cedar.Diagnostic, r Request, e env) Decision {
	// Reasons holds either all forbids that are true or, when there are none, all permits.
	var permits, forbids []string
	var forbidFailed, permitFailed bool
	failed := map[string]string{}
	isForbid := func(id cedar.PolicyID) bool { return s.policies.Get(id).Effect() == cedar.Forbid }
	for _, x := range diag.Reasons {
		if isForbid(x.PolicyID) {
			forbids = append(forbids, string(x.PolicyID))
		} else {
			permits = append(permits, string(x.PolicyID))
		}
	}
	for _, x := range diag.Errors {
		failed[string(x.PolicyID)] = x.Message
		if isForbid(x.PolicyID) {
			forbidFailed = true
		} else {
			permitFailed = true
		}
	}
	slices.Sort(permits)
	slices.Sort(forbids)
	if x := d.Explanation; x != nil {
		if len(failed) > 0 {
			x.Errors = failed
		}
		for _, id := range slices.Concat(forbids, permits) {
			if p, ok := s.info[id]; ok {
				x.Policies = append(x.Policies, p)
			} else {
				x.Policies = append(x.Policies, PolicyInfo{ID: id, Effect: map[bool]string{true: "forbid", false: "permit"}[id == "sys.denied"]})
			}
		}
	}
	if len(forbids) > 0 {
		var hints []Obligation
		for _, id := range forbids {
			d.Message = cmpOr(d.Message, s.info[id].Message)
			hints = append(hints, s.info[id].Obligations...)
		}
		d.Required = combine(hints)
		return d.with(Deny, ReasonForbidden, "forbidden by "+strings.Join(forbids, ", "))
	}
	switch {
	case f.overflow != "":
		return d.with(Indeterminate, ReasonLimit, f.overflow)
	case forbidFailed:
		return d.with(Indeterminate, ReasonPolicyError, "a forbid policy could not be evaluated")
	case len(permits) == 0 && permitFailed:
		return d.with(Indeterminate, ReasonPolicyError, "a permit policy could not be evaluated")
	case len(permits) == 0:
		return d.with(Deny, ReasonNoMatch, "no relationship, role or policy grants this")
	}
	var all []Obligation
	for _, id := range permits {
		all = append(all, s.info[id].Obligations...)
	}
	return settle(d, combine(all), func(names []string) int { return f.approved(q, r, names) }, r, e)
}

// settle checks the obligations Wardreeve can judge itself and hands the others to the application.
func settle(d Decision, all []Obligation, approvals func(names []string) int, r Request, e env) Decision {
	refuse := func(o Obligation, reason, detail string) Decision {
		d.Obligations = nil
		d.Required = []Obligation{o}
		return d.with(Deny, reason, detail)
	}
	if i := slices.IndexFunc(all, func(o Obligation) bool { return o.Kind == "require_approval" }); i >= 0 {
		d.approval = &all[i]
	}
	unsaid := false
	for _, o := range all {
		switch o.Kind {
		case "require_aal":
			if r.Session.AAL < atoi(o.Args[0]) {
				return refuse(o, ReasonStepUp, "the sign-in is not strong enough")
			}
		case "reauthenticate":
			if !r.Session.Present || e.now.Sub(r.Session.AuthAt) > time.Duration(atoi(o.Args[0]))*time.Second {
				return refuse(o, ReasonReauth, "the sign-in is too old")
			}
		case "require_approval":
			if n := approvals(o.Args[1:]); n < atoi(o.Args[0]) {
				return refuse(o, ReasonApproval, fmt.Sprintf("%d of %s approvals", n, o.Args[0]))
			}
		case "audit":
			d.audit = true
		default:
			if !e.could && !slices.Contains(r.Supports, o.Kind) {
				if e.listing { // a check says what is missing
					unsaid = true
					continue
				}
				return refuse(o, ReasonUnsupported, "the application did not say that it carries out "+o.Kind)
			}
			d.Obligations = append(d.Obligations, o)
		}
	}
	if unsaid {
		d.Obligations = nil
		return d.with(conditional, "", "")
	}
	return d.with(Allow, ReasonGranted, "granted")
}

func (f *facts) entities(q want, r Request, st standing, e env) (cedar.EntityMap, cedar.Record, map[string]any, error) {
	var none cedar.Record
	now := e.now.In(e.zone)
	age := int64(1 << 40) // no session: older than any limit
	if r.Session.Present {
		age = int64(e.now.Sub(r.Session.AuthAt) / time.Second)
	}
	sys := map[string]any{
		"granted": st.granted, "denied": st.denied, "emergency": st.emergency, "delegated": e.delegated,
		"relations": slices.Sorted(maps.Keys(st.relations)), "roles": slices.Sorted(maps.Keys(st.roles)),
		"aal": int64(r.Session.AAL), "amr": r.Session.AMR, "auth_age": age, "risk": int64(r.Session.Risk), "client": r.Session.Client,
		"approvals": int64(f.approved(q, r, nil)), "now": e.now.Unix(), "time": e.now.UTC().Format(time.RFC3339Nano), "hour": int64(now.Hour()), "weekday": int64((now.Weekday()+6)%7 + 1),
	}
	if r.Session.AMR == nil {
		sys["amr"] = []string{}
	}
	sysRecord, err := record("context.sys", sysContext, sys)
	if err != nil {
		return nil, none, sys, err
	}
	var ctx cedar.RecordMap
	if _, taken := r.Context["sys"]; taken {
		return nil, none, sys, fmt.Errorf("context.sys is reserved")
	}
	if e.listing {
		ctx = cedar.RecordMap{}
	} else if ctx, err = record("context", q.set.Model.Context, r.Context); err != nil {
		return nil, none, sys, err
	}
	ctx["sys"] = cedar.NewRecord(sysRecord)

	groups, parents := []string{}, []cedar.EntityUID{}
	for n, name := range f.member {
		if n.Type == "group" && n.Rel == "member" {
			parents = append(parents, cedar.NewEntityUID("Group", cedar.String(n.ID)))
			groups = append(groups, name)
		}
	}
	// Directory attributes that the model does not declare are not visible to policies.
	pa := map[string]any{}
	for k := range q.set.Model.Principal {
		if v, ok := f.principal.Attributes[k]; ok {
			pa[k] = v
		}
	}
	user, err := record("principal", q.set.Model.Principal, pa)
	if err != nil {
		return nil, none, sys, err
	}
	base, err := record("principal", builtinUser, map[string]any{"kind": f.principal.Kind, "username": f.principal.Username, "groups": groups})
	if err != nil {
		return nil, none, sys, err
	}
	maps.Copy(user, base)

	em := cedar.EntityMap{}
	for _, p := range parents {
		em[p] = cedar.Entity{UID: p}
	}
	uid := cedar.NewEntityUID("User", cedar.String(q.principal))
	em[uid] = cedar.Entity{UID: uid, Parents: cedar.NewEntityUIDSet(parents...), Attributes: cedar.NewRecord(user)}

	name := func(o Ref) (cedar.EntityUID, bool) {
		if t, own := strings.CutPrefix(o.Type, q.set.App+"."); own {
			return cedar.NewEntityUID(cedar.EntityType(t), cedar.String(o.ID)), true
		}
		return cedar.NewEntityUID("Group", cedar.String(o.ID)), o.Type == "group"
	}
	for _, o := range f.ancestors(q) {
		id, ok := name(o)
		if !ok {
			continue // application and tenant are not Cedar entities
		}
		var up []cedar.EntityUID
		list := f.parents[o]
		if o == q.resource {
			list = slices.Concat(list, q.parents)
		}
		for _, p := range list {
			if pid, ok := name(p); ok {
				up = append(up, pid)
			}
		}
		if o.Type == "group" {
			up = nil
		}
		ent := cedar.Entity{UID: id, Parents: cedar.NewEntityUIDSet(up...)}
		if o == q.resource && !e.listing {
			attrs, err := record("resource", q.set.Model.Types[strings.TrimPrefix(o.Type, q.set.App+".")].Attributes, r.Resource.Attributes)
			if err != nil {
				return nil, none, sys, err
			}
			ent.Attributes = cedar.NewRecord(attrs)
		}
		em[id] = ent
	}
	return em, cedar.NewRecord(ctx), sys, nil
}

func (f *facts) explain(q want, st standing, x *Explanation) {
	came := map[Node]Tuple{} // breadth first: a shortest way to each set
	start := []Node{{Ref{"user", q.principal}, ""}, {Ref{"user", "*"}, ""}}
	seen := map[Node]bool{start[0]: true, start[1]: true}
	next := map[Node][]Tuple{}
	for _, l := range f.links {
		next[l.Subject] = append(next[l.Subject], l)
	}
	_, _, impT, impR, impI := q.set.closure()
	for i := 0; i < len(start); i++ {
		for _, l := range next[start[i]] {
			if n := (Node{l.Object, l.Relation}); !seen[n] {
				seen[n], came[n] = true, l
				start = append(start, n)
			}
		}
		for j := range impT {
			if n := (Node{start[i].Ref, impI[j]}); impT[j] == start[i].Type && impR[j] == start[i].Rel && !seen[n] {
				seen[n], came[n] = true, came[start[i]]
				start = append(start, n)
			}
		}
	}
	path := func(t Tuple) ([]string, *time.Time) {
		via, until := []string{t.String()}, t.ExpiresAt
		for n, guard := t.Subject, 0; guard < 100; guard++ {
			l, ok := came[n]
			if !ok {
				break
			}
			via = append(via, l.String())
			if l.ExpiresAt != nil && (until == nil || l.ExpiresAt.Before(*until)) {
				until = l.ExpiresAt
			}
			n = l.Subject
		}
		slices.Reverse(via)
		return via, until
	}
	above := map[Ref]bool{}
	for _, o := range f.ancestors(q) {
		above[o] = true
	}
	for _, t := range f.held {
		if !above[t.Object] {
			continue
		}
		p := Path{Relation: t.Relation, On: t.Object.String()}
		p.Via, p.Until = path(t)
		if name, ok := strings.CutPrefix(t.Relation, "role."); ok {
			p.Relation = name
			p.Granting = slices.ContainsFunc(f.roles[name], func(s string) bool { return Permits(s, q.resource.Type, q.action) })
			x.Roles = append(x.Roles, p)
		} else if t.Relation == "denied" || strings.HasPrefix(t.Relation, "denied.") {
			p.Granting = t.Relation == "denied" || t.Relation == "denied."+q.action
			x.Denials = append(x.Denials, p)
		} else {
			p.Granting = st.granted && q.set != nil && st.relations[t.Relation]
			x.Relations = append(x.Relations, p)
		}
	}
	for _, l := range [][]Path{x.Roles, x.Denials, x.Relations} {
		slices.SortFunc(l, func(a, b Path) int { return strings.Compare(strings.Join(a.Via, " "), strings.Join(b.Via, " ")) })
	}
	if q.set != nil {
		x.WouldGrant = q.set.Model.Types[strings.TrimPrefix(q.resource.Type, q.set.App+".")].Actions[q.action]
	}
}

// one is a policy set with a single member.
type one struct {
	id cedar.PolicyID
	p  *cedar.Policy
}

func (o one) All() iter.Seq2[cedar.PolicyID, *cedar.Policy] {
	return func(yield func(cedar.PolicyID, *cedar.Policy) bool) { yield(o.id, o.p) }
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

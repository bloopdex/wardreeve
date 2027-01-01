// Package authz decides whether a principal may perform an action on a resource.
//
// Facts (relationships, roles, attributes) and policies (Cedar) meet in one evaluation. A denial
// wins, and an error, a limit or a missing fact is never a permit. See docs/authorization/README.md.
package authz

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	cedar "github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/x/exp/schema"
	"github.com/cedar-policy/cedar-go/x/exp/schema/validate"
	"github.com/google/uuid"
)

// Ref names an object or a principal. Types owned by an application are written "app.type".
type Ref struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

func (r Ref) String() string { return r.Type + ":" + r.ID }

// ParseRef reads "type:id".
func ParseRef(s string) (Ref, error) {
	t, id, ok := strings.Cut(s, ":")
	r := Ref{t, id}
	if !ok {
		return r, fmt.Errorf("%q is not of the form type:id", s)
	}
	return r, r.check()
}

var (
	typeRE  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,38}(\.[a-z][a-z0-9_]{0,38})?$`)
	nameRE  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	relRE   = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,99}$`)
	attrRE  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)
	permRE  = regexp.MustCompile(`^([a-z][a-z0-9_]{0,38}(\.([a-z][a-z0-9_]{0,38}|\*))?|\*):([a-z][a-z0-9_.]{0,62}|\*)$`)
	idBytes = 256
)

func (r Ref) check() error {
	if !typeRE.MatchString(r.Type) {
		return fmt.Errorf("type %q is not valid", r.Type)
	}
	if r.ID == "" || len(r.ID) > idBytes || strings.ContainsFunc(r.ID, func(c rune) bool { return c < ' ' || c == 0x7f || c == 0xfffd }) {
		return fmt.Errorf("object ID %q is empty, longer than %d bytes or contains control characters", r.ID, idBytes)
	}
	if r.ID == "*" && strings.Contains(r.Type, ".") {
		return fmt.Errorf("%s does not mean every object: what counts for all is given at the application", r)
	}
	return nil
}

// unknown is the ID of an object nothing is known about. No object can have it: check refuses it.
const unknown = "\x01"

// Relation declares who can hold it and what it brings with it.
type Relation struct {
	Subjects []string `json:"subjects"`          // "user", "user:*", "group#member", "team", "project#member"
	Implies  []string `json:"implies,omitempty"` // other relations on the same object
	Inherit  []string `json:"inherit,omitempty"` // relations on a parent that give this one here
}

// Type is a kind of resource in one application.
type Type struct {
	Attributes map[string]string   `json:"attributes,omitempty"` // name -> one of attrTypes, "?" = optional
	Relations  map[string]Relation `json:"relations,omitempty"`
	Actions    map[string][]string `json:"actions"`           // action -> relations that grant it; empty: only roles and policies
	Approve    string              `json:"approve,omitempty"` // whoever has this action on an object decides about requests for it, besides the approvers of the application
}

// Model is an application's vocabulary. It is versioned together with the policies that use it.
type Model struct {
	Types     map[string]Type   `json:"types"`
	Principal map[string]string `json:"principal,omitempty"` // attributes of users that policies may read
	Context   map[string]string `json:"context,omitempty"`   // values the application sends with a request
}

var attrTypes = map[string]string{"string": "String", "long": "Long", "bool": "Bool", "user": "User", "set<string>": "Set<String>",
	// With their namespace, because a type of the application may have the same name.
	"decimal": "__cedar::decimal", "datetime": "__cedar::datetime", "ip": "__cedar::ipaddr"}

func checkAttrs(where string, m map[string]string) error {
	for name, typ := range m {
		if !attrRE.MatchString(name) {
			return fmt.Errorf("%s: attribute name %q is not valid", where, name)
		}
		if attrTypes[strings.TrimSuffix(typ, "?")] == "" {
			return fmt.Errorf("%s.%s: type %q is not one of string, long, decimal, bool, datetime, ip, user, set<string>, optionally followed by ?", where, name, typ)
		}
	}
	return nil
}

// builtinUser are attributes Wardreeve itself supplies for every principal.
var builtinUser = map[string]string{"kind": "string", "username": "string", "groups": "set<string>"}

// sysContext is supplied by Wardreeve under context.sys. Applications cannot send that key.
var sysContext = map[string]string{
	"granted": "bool", "denied": "bool", "relations": "set<string>", "roles": "set<string>",
	"aal": "long", "amr": "set<string>", "auth_age": "long", "risk": "long", "approvals": "long",
	"emergency": "bool", "delegated": "bool", "client": "string", "now": "long", "time": "datetime", "hour": "long", "weekday": "long",
}

// Validate reports the first problem in the model.
func (m Model) Validate() error {
	if len(m.Types) == 0 || len(m.Types) > 200 {
		return fmt.Errorf("the model needs between 1 and 200 types")
	}
	if err := checkAttrs("principal", m.Principal); err != nil {
		return err
	}
	for name := range m.Principal {
		if builtinUser[name] != "" {
			return fmt.Errorf("principal.%s is supplied by Wardreeve and cannot be redefined", name)
		}
	}
	if err := checkAttrs("context", m.Context); err != nil {
		return err
	}
	if _, ok := m.Context["sys"]; ok {
		return fmt.Errorf("context.sys is supplied by Wardreeve and cannot be redefined")
	}
	for tn, t := range m.Types {
		if !nameRE.MatchString(tn) || slices.Contains([]string{"user", "group", "tenant", "application"}, tn) {
			return fmt.Errorf("type name %q is not valid or reserved", tn)
		}
		if err := checkAttrs(tn, t.Attributes); err != nil {
			return err
		}
		if len(t.Actions) == 0 {
			return fmt.Errorf("type %s has no actions", tn)
		}
		if _, ok := t.Actions[t.Approve]; !ok && t.Approve != "" {
			return fmt.Errorf("%s: approve names %q, which is not an action of it", tn, t.Approve)
		}
		for rn, r := range t.Relations {
			if !nameRE.MatchString(rn) || rn == "denied" || rn == "role" {
				return fmt.Errorf("%s: relation name %q is not valid or reserved", tn, rn)
			}
			if len(r.Subjects) == 0 {
				return fmt.Errorf("%s.%s names no subjects", tn, rn)
			}
			for _, s := range r.Subjects {
				base, rel, userset := strings.Cut(s, "#")
				switch {
				case rn == "parent":
					if _, ok := m.Types[s]; !ok && s != "group" {
						return fmt.Errorf("%s.parent: %q is not a type of this model", tn, s)
					}
				case s == "user" || s == "user:*" || s == "group#member" || s == "group#manager":
				case userset && m.Types[base].Relations[rel].Subjects != nil && rel != "parent":
					// Sets of subjects follow stored relationships and implications only.
					for name, x := range m.Types[base].Relations {
						if len(x.Inherit) > 0 && slices.Contains(m.implying(base, rel), name) {
							return fmt.Errorf("%s.%s: %q cannot be used as a set of subjects, because %s.%s inherits", tn, rn, s, base, name)
						}
					}
				default:
					return fmt.Errorf("%s.%s: subject %q is not user, user:*, group#member, group#manager or a relation of this model", tn, rn, s)
				}
			}
			for _, i := range r.Implies {
				if _, ok := t.Relations[i]; !ok || rn == "parent" {
					return fmt.Errorf("%s.%s implies unknown relation %q", tn, rn, i)
				}
			}
			if len(r.Inherit) > 0 && len(t.Relations["parent"].Subjects) == 0 {
				return fmt.Errorf("%s.%s inherits, but %s has no parent relation", tn, rn, tn)
			}
			for _, i := range r.Inherit {
				if !slices.ContainsFunc(t.Relations["parent"].Subjects, func(p string) bool {
					_, ok := m.Types[p].Relations[i]
					return ok || p == "group" && (i == "member" || i == "manager")
				}) {
					return fmt.Errorf("%s.%s inherits %q, which no parent type has", tn, rn, i)
				}
			}
		}
		for an, rels := range t.Actions {
			if !nameRE.MatchString(an) {
				return fmt.Errorf("%s: action name %q is not valid", tn, an)
			}
			for _, r := range rels {
				if _, ok := t.Relations[r]; !ok || r == "parent" {
					return fmt.Errorf("%s: action %s is granted by unknown relation %q", tn, an, r)
				}
			}
		}
	}
	return nil
}

// implying lists rel and every relation on the type that brings it with it.
func (m Model) implying(typ, rel string) []string {
	out := []string{rel}
	for i := 0; i < len(out); i++ {
		for name, r := range m.Types[typ].Relations {
			if slices.Contains(r.Implies, out[i]) && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

func cedarRecord(m map[string]string, extra string) string {
	var b strings.Builder
	b.WriteString("{")
	for _, k := range slices.Sorted(maps.Keys(m)) {
		opt := ""
		if strings.HasSuffix(m[k], "?") {
			opt = "?"
		}
		fmt.Fprintf(&b, " %q%s: %s,", k, opt, attrTypes[strings.TrimSuffix(m[k], "?")])
	}
	return b.String() + extra + " }"
}

// CedarSchema renders the model as a Cedar schema.
func (m Model) CedarSchema() string {
	user := maps.Clone(m.Principal)
	if user == nil {
		user = map[string]string{}
	}
	maps.Copy(user, builtinUser)
	var b strings.Builder
	fmt.Fprintf(&b, "entity Group;\nentity User in [Group] = %s;\n", cedarRecord(user, ""))
	actions := map[string][]string{}
	for _, tn := range slices.Sorted(maps.Keys(m.Types)) {
		t := m.Types[tn]
		in := ""
		if p := t.Relations["parent"].Subjects; len(p) > 0 {
			in = strings.ReplaceAll(" in ["+strings.Join(p, ", ")+"]", "group", "Group")
		}
		fmt.Fprintf(&b, "entity %s%s = %s;\n", tn, in, cedarRecord(t.Attributes, ""))
		for a := range t.Actions {
			actions[a] = append(actions[a], tn)
		}
	}
	ctx := cedarRecord(m.Context, ` "sys": `+cedarRecord(sysContext, ""))
	for _, a := range slices.Sorted(maps.Keys(actions)) {
		fmt.Fprintf(&b, "action %q appliesTo { principal: [User], resource: [%s], context: %s };\n", a, strings.Join(actions[a], ", "), ctx)
	}
	return b.String()
}

// declares reports whether a path a policy names, such as "resource.class", exists. Reading an unknown
// attribute fails the type check, but `has` on one is simply false: a prohibition with a typing error
// would never apply. Paths of other shapes are left to the type check.
// shortcut: an attribute of any type counts for `resource`; look at the policy's scope if that hides mistakes.
func (m Model) declares(path string) bool {
	on, name, _ := strings.Cut(path, ".")
	in := func(ms ...map[string]string) bool {
		return slices.ContainsFunc(ms, func(x map[string]string) bool { return x[name] != "" })
	}
	if on == "context" && strings.HasPrefix(name, "sys.") {
		name = name[4:]
		return in(sysContext)
	}
	switch {
	case strings.Contains(name, "."):
		return true
	case on == "context":
		return name == "sys" || in(m.Context)
	case on == "principal":
		return in(m.Principal, builtinUser)
	case on == "resource":
		return slices.ContainsFunc(slices.Collect(maps.Values(m.Types)), func(t Type) bool { return in(t.Attributes) })
	}
	return true
}

// person reports whether a path may lead to somebody: an attribute of the type user.
func (m Model) person(path string) bool {
	on, name, _ := strings.Cut(path, ".")
	is := func(x map[string]string) bool { return strings.TrimSuffix(x[name], "?") == "user" }
	switch on {
	case "context":
		return is(m.Context)
	case "principal":
		return is(m.Principal)
	case "resource":
		return slices.ContainsFunc(slices.Collect(maps.Values(m.Types)), func(t Type) bool { return is(t.Attributes) })
	}
	return false
}

func (m Model) validator() (*validate.Validator, error) {
	var s schema.Schema
	if err := s.UnmarshalCedar([]byte(m.CedarSchema())); err != nil {
		return nil, err
	}
	r, err := s.Resolve()
	if err != nil {
		return nil, err
	}
	return validate.New(r, validate.WithStrict()), nil
}

// usersets lists the relations that can stand as a subject, in the stored form "type#relation".
func (m Model) usersets(app string) []string {
	set := map[string]bool{"group#member": true, "group#manager": true}
	for _, t := range m.Types {
		for _, r := range t.Relations {
			for _, s := range r.Subjects {
				if base, rel, ok := strings.Cut(s, "#"); ok && base != "group" {
					set[app+"."+base+"#"+rel] = true
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// record converts JSON values to Cedar according to the declared types. Numbers must be whole;
// unknown and missing names are errors, because a policy that reads them could silently not apply.
func record(where string, decl map[string]string, in map[string]any) (cedar.RecordMap, error) {
	out := cedar.RecordMap{}
	for name := range in {
		if _, ok := decl[name]; !ok {
			return nil, fmt.Errorf("%s.%s is not declared in the model", where, name)
		}
	}
	for name, typ := range decl {
		v, ok := in[name]
		if !ok || v == nil {
			if strings.HasSuffix(typ, "?") {
				continue
			}
			return nil, fmt.Errorf("%s.%s is missing", where, name)
		}
		c, err := value(strings.TrimSuffix(typ, "?"), v)
		if err != nil {
			return nil, fmt.Errorf("%s.%s: %w", where, name, err)
		}
		out[cedar.String(name)] = c
	}
	return out, nil
}

func value(typ string, v any) (cedar.Value, error) {
	switch typ {
	case "string":
		if s, ok := v.(string); ok {
			return cedar.String(s), nil
		}
	case "user":
		if s, ok := v.(string); ok {
			s = strings.TrimPrefix(s, "user:")
			if id, err := uuid.Parse(s); err == nil { // written like principal, or nobody would be the owner
				s = id.String()
			}
			return cedar.NewEntityUID("User", cedar.String(s)), nil
		}
	case "bool":
		if b, ok := v.(bool); ok {
			return cedar.Boolean(b), nil
		}
	case "long":
		switch n := v.(type) {
		case json.Number:
			if i, err := n.Int64(); err == nil {
				return cedar.Long(i), nil
			}
			f, _ := n.Float64() // 5.0
			return value(typ, f)
		case float64:
			if n == float64(int64(n)) && n < 1<<53 && n > -1<<53 {
				return cedar.Long(int64(n)), nil
			}
		case int:
			return cedar.Long(n), nil
		case int64:
			return cedar.Long(n), nil
		}
	case "decimal": // as text, or a number as JSON writes it
		var s string
		switch n := v.(type) {
		case string:
			s = n
		case json.Number:
			s = n.String()
		case float64:
			s = strconv.FormatFloat(n, 'f', -1, 64)
		case int:
			s = strconv.Itoa(n)
		default:
			return nil, fmt.Errorf("expected decimal, got %T", v)
		}
		if !strings.Contains(s, ".") {
			s += ".0"
		}
		return cedar.ParseDecimal(s)
	case "datetime":
		if s, ok := v.(string); ok {
			for _, form := range []string{time.RFC3339, time.DateOnly} {
				if t, err := time.Parse(form, s); err == nil {
					return cedar.NewDatetime(t), nil
				}
			}
			return nil, fmt.Errorf("%q is not a time such as 2027-01-31T08:00:00Z, or a day such as 2027-01-31", s)
		}
	case "ip":
		if s, ok := v.(string); ok {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("%q is not an IP address", s)
			}
			// ::ffff:10.0.0.1 is 10.0.0.1. Left as it is, it would be outside every range of IPv4.
			return cedar.ParseIPAddr(a.Unmap().String())
		}
	case "set<string>":
		var vs []cedar.Value
		switch l := v.(type) {
		case []any:
			for _, x := range l {
				s, ok := x.(string)
				if !ok {
					return nil, fmt.Errorf("expected a list of strings")
				}
				vs = append(vs, cedar.String(s))
			}
			return cedar.NewSet(vs...), nil
		case []string:
			for _, s := range l {
				vs = append(vs, cedar.String(s))
			}
			return cedar.NewSet(vs...), nil
		}
	}
	return nil, fmt.Errorf("expected %s, got %T", typ, v)
}

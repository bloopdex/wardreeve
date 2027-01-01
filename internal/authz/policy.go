package authz

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	cedar "github.com/cedar-policy/cedar-go"
	xast "github.com/cedar-policy/cedar-go/x/exp/ast"
	"github.com/cedar-policy/cedar-go/x/exp/schema/validate"
)

// Obligation is a condition attached to a permit.
//
// Kinds Wardreeve settles itself: require_aal N, reauthenticate SECONDS, require_approval N[,VALUE...], audit.
// Kinds the application must carry out: mask_fields, limit_fields, no_export, rate N/SECONDS,
// expires_in SECONDS, and anything starting with x_. A caller that does not name a kind it is
// given gets a refusal instead (AZ-12).
type Obligation struct {
	Kind string   `json:"kind"`
	Args []string `json:"args,omitempty"`
}

func (o Obligation) String() string {
	return strings.TrimSpace(o.Kind + " " + strings.Join(o.Args, ","))
}

var customKind = regexp.MustCompile(`^x_[a-z0-9_]{1,40}$`)

func parseObligations(s string) ([]Obligation, error) {
	var out []Obligation
	for part := range strings.SplitSeq(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kind, rest, _ := strings.Cut(part, " ")
		o := Obligation{Kind: kind}
		for a := range strings.SplitSeq(rest, ",") {
			if a = strings.TrimSpace(a); a != "" {
				o.Args = append(o.Args, a)
			}
		}
		number := func(max int) error {
			if len(o.Args) == 1 || kind == "require_approval" && len(o.Args) > 1 {
				if n, err := strconv.Atoi(o.Args[0]); err == nil && n > 0 && n <= max {
					return nil
				}
			}
			return fmt.Errorf("obligation %q needs one whole number between 1 and %d", part, max)
		}
		var err error
		switch {
		case kind == "require_aal":
			err = number(2)
		case kind == "require_approval":
			err = number(10)
		case kind == "reauthenticate", kind == "expires_in":
			err = number(86400 * 30)
		case kind == "mask_fields", kind == "limit_fields":
			if len(o.Args) == 0 {
				err = fmt.Errorf("obligation %q names no fields", part)
			}
		case kind == "rate":
			var n, s int
			if len(o.Args) != 1 {
				err = fmt.Errorf("obligation %q needs the form rate N/SECONDS", part)
			} else if _, e := fmt.Sscanf(o.Args[0], "%d/%d", &n, &s); e != nil || n < 1 || s < 1 {
				err = fmt.Errorf("obligation %q needs the form rate N/SECONDS", part)
			}
		case kind == "audit", kind == "no_export":
			if len(o.Args) > 0 {
				err = fmt.Errorf("obligation %q takes no values", kind)
			}
		case customKind.MatchString(kind):
		default:
			err = fmt.Errorf("obligation kind %q is not known; own kinds start with x_", kind)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}

// combine merges the obligations of all permits that applied. The result depends only on the set of
// inputs: numbers take the strictest value, masked fields add up, allowed fields intersect, and all
// others are kept once each. It is sorted.
func combine(all []Obligation) []Obligation {
	out := map[string]Obligation{}
	for _, o := range all {
		key := o.Kind
		prev, seen := out[key]
		switch o.Kind {
		case "require_approval": // the most people, for all values that any policy names
			if seen {
				n := prev.Args[0]
				if atoi(o.Args[0]) > atoi(n) {
					n = o.Args[0]
				}
				o = Obligation{o.Kind, append([]string{n}, uniq(slices.Concat(prev.Args[1:], o.Args[1:]))...)}
			}
		case "require_aal":
			if seen && atoi(prev.Args[0]) > atoi(o.Args[0]) {
				o = prev
			}
		case "reauthenticate", "expires_in":
			if seen && atoi(prev.Args[0]) < atoi(o.Args[0]) {
				o = prev
			}
		case "mask_fields":
			o = Obligation{o.Kind, uniq(append(slices.Clone(prev.Args), o.Args...))}
		case "limit_fields":
			args := uniq(slices.Clone(o.Args))
			if seen {
				args = slices.DeleteFunc(args, func(a string) bool { return !slices.Contains(prev.Args, a) })
			}
			o = Obligation{o.Kind, args}
		default:
			key = o.String()
		}
		out[key] = o
	}
	var list []Obligation
	for _, k := range slices.Sorted(maps.Keys(out)) {
		list = append(list, out[k])
	}
	return list
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func uniq(s []string) []string { slices.Sort(s); return slices.Compact(s) }

// Problem is one finding of the policy compiler.
type Problem struct {
	Policy  string `json:"policy,omitempty"`
	Line    int    `json:"line,omitempty"`
	Message string `json:"message" say:"yes"`
}

func (p Problem) Error() string {
	if p.Line > 0 {
		return fmt.Sprintf("line %d: %s", p.Line, p.Message)
	}
	return p.Message
}

// PolicyInfo describes one compiled policy.
type PolicyInfo struct {
	ID          string       `json:"id"`
	Effect      string       `json:"effect"`
	Description string       `json:"description,omitempty"`
	Message     string       `json:"message,omitempty"` // may be shown to the person who was refused
	Obligations []Obligation `json:"obligations,omitempty"`
	Reads       []string     `json:"reads,omitempty"`     // attributes the policy refers to
	Everybody   bool         `json:"everybody,omitempty"` // a permit that looks at nothing about who asks: relations do not matter to it
	Line        int          `json:"line"`
	Text        string       `json:"text"`

	strangers  bool  // asks for groups or attributes of somebody else than principal: it will not see them
	unknowable bool  // depends on attributes that only the application has
	names      []Ref // entities it mentions, with the types as the policy writes them
}

// Set is one compiled, immutable version of an application's model and policies.
type Set struct {
	App      string
	Version  int
	Model    Model
	usersets []string
	policies *cedar.PolicySet
	known    *cedar.PolicySet // for lists: the policies that need no attributes from the application
	scopes   *cedar.PolicySet // for lists: the others, without their conditions
	named    []Ref            // for lists: objects that a policy mentions. What holds for them may hold for no other
	info     map[string]PolicyInfo
	check    *validate.Validator
}

// Policies lists the compiled policies by position.
func (s *Set) Policies() []PolicyInfo {
	return slices.SortedFunc(maps.Values(s.info), func(a, b PolicyInfo) int { return a.Line - b.Line })
}

const maxPolicyBytes, maxPolicies = 512 << 10, 1000

// Built-in rules: relationships and roles grant; an explicit denial entry denies.
const builtin = `
@id("sys.grant") permit(principal, action, resource) when { context.sys.granted };
@id("sys.denied") forbid(principal, action, resource) when { context.sys.denied };`

var (
	idRE = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,62}$`)
)

// tooDeep reports policies whose conditions are nested so deeply that reading them takes minutes, or so much memory for the
// stack that the whole process ends. It looks at the text, because the parser already has this trouble. What it counts is
// never less than the depth of the tree, and allows hundreds of times what people write.
func tooDeep(text string) *Problem {
	const most, longest, all = 1000, 32, 5_000_000
	line, start, open, deepest, joins, path, work := 1, 0, 0, 0, 0, 0, 0
	heavy := func() bool { // at the end of a policy; the time grows with the square
		depth := deepest + joins
		work += depth * depth
		return depth > most || work > all
	}
	named := false // what came last is a name, so that a "(" calls it
	word := func(c byte) bool { return c == '_' || c >= '0' && c <= '9' || c|32 >= 'a' && c|32 <= 'z' }
	for i := 0; i < len(text); i++ {
		c := text[i]
		if start == 0 && c > ' ' {
			start = line
		}
		if c > ' ' && !strings.HasPrefix(text[i:], "//") && c != '(' {
			named = word(c)
		}
		switch {
		case c == '\n':
			line++
		case word(c):
			from := i
			for i+1 < len(text) && word(text[i+1]) {
				i++
			}
			if text[from:i+1] == "if" {
				joins, path = joins+1, 0
			}
		case c == '"':
			for i++; i < len(text) && text[i] != '"'; i++ {
				if text[i] == '\\' {
					i++
				} else if text[i] == '\n' {
					line++
				}
			}
		case strings.HasPrefix(text[i:], "//"):
			for i+1 < len(text) && text[i+1] != '\n' {
				i++
			}
		case c == '(' || c == '[' || c == '{':
			if open++; c == '[' {
				path++
			} else if c == '(' && named { // calls in a row: a.contains(b).contains(c)
				joins++
			}
			named = false
			deepest = max(deepest, open)
		case c == ')' || c == ']' || c == '}':
			open--
		case c == '.':
			path++
		case strings.HasPrefix(text[i:], "::"):
			i++
			path++
		case strings.HasPrefix(text[i:], "&&"), strings.HasPrefix(text[i:], "||"):
			i++
			joins, path = joins+1, 0
		case strings.IndexByte("!-+*", c) >= 0:
			joins, path = joins+1, 0
		case strings.IndexByte(",<>=", c) >= 0:
			path = 0
		case c == ';':
			if heavy() {
				return &Problem{Line: start, Message: fmt.Sprintf("the conditions are nested too deeply or joined too often: at most %d in one policy, and less if many are like this. Use a set and contains, or several policies", most)}
			}
			start, deepest, joins, path = 0, open, 0, 0
		}
		if path > longest {
			return &Problem{Line: line, Message: fmt.Sprintf("a path has more than %d parts", longest)}
		}
	}
	if heavy() { // the last one has no end
		return &Problem{Line: start, Message: "the last policy does not end"}
	}
	return nil
}

// brief cuts a message that repeats what somebody wrote, or the same mistake for each place.
func brief(s string) string {
	if len(s) > 1000 {
		s = strings.ToValidUTF8(s[:1000], "") + "…"
	}
	return s
}

// Compile parses and type-checks a version. All problems are returned, not only the first.
func Compile(app string, version int, m Model, text string) (*Set, []Problem) {
	if err := m.Validate(); err != nil {
		return nil, []Problem{{Message: "model: " + err.Error()}}
	}
	if len(text) > maxPolicyBytes {
		return nil, []Problem{{Message: fmt.Sprintf("policies are longer than %d bytes", maxPolicyBytes)}}
	}
	if p := tooDeep(text); p != nil {
		return nil, []Problem{*p}
	}
	check, err := m.validator()
	if err != nil {
		return nil, []Problem{{Message: "model: " + err.Error()}}
	}
	s := &Set{App: app, Version: version, Model: m, usersets: m.usersets(app), policies: cedar.NewPolicySet(), known: cedar.NewPolicySet(), scopes: cedar.NewPolicySet(), info: map[string]PolicyInfo{}, check: check}
	parsed, err := cedar.NewPolicyListFromBytes("policies", []byte(text))
	if err != nil {
		return nil, []Problem{{Line: lineOf(err.Error()), Message: brief(err.Error())}}
	}
	if len(parsed) > maxPolicies {
		return nil, []Problem{{Message: fmt.Sprintf("more than %d policies", maxPolicies)}}
	}
	var problems []Problem
	for i, p := range parsed {
		line := p.Position().Line
		ann := p.Annotations()
		id := string(ann["id"])
		if id == "" {
			id = "policy" + strconv.Itoa(i+1)
		}
		bad := func(f string, a ...any) { problems = append(problems, Problem{id, line, brief(fmt.Sprintf(f, a...))}) }
		if !idRE.MatchString(id) || strings.HasPrefix(id, "sys.") {
			bad("policy id %q is not valid; use lower-case letters, digits, '-', '_' and '.', not starting with sys.", id)
			continue
		}
		if _, dup := s.info[id]; dup {
			bad("policy id %q is used twice", id)
			continue
		}
		inf := PolicyInfo{ID: id, Effect: "permit", Description: string(ann["description"]), Message: string(ann["message"]), Line: line, Text: string(p.MarshalCedar())}
		if p.Effect() == cedar.Forbid {
			inf.Effect = "forbid"
		}
		for k := range ann {
			if !slices.Contains([]string{"id", "description", "message", "obligation"}, string(k)) {
				bad("annotation @%s has no meaning here; use @id, @description, @message or @obligation", k)
			}
		}
		if o, ok := ann["obligation"]; ok {
			if inf.Obligations, err = parseObligations(string(o)); err != nil {
				bad("%v", err)
			}
			for _, x := range inf.Obligations {
				if x.Kind != "require_approval" {
					continue
				}
				for _, name := range x.Args[1:] {
					path := "resource." + name
					if strings.HasPrefix(name, "context.") {
						path = name
					}
					if name == "context.sys" || strings.HasPrefix(name, "context.sys.") || strings.Count(path, ".") != 1 || !m.declares(path) {
						bad("require_approval names %q, which is neither an attribute of a type nor context.NAME of the model", name)
					}
				}
			}
			if inf.Effect == "forbid" {
				// On a forbid these are hints: what the person could do to be let through.
				for _, x := range inf.Obligations {
					if !slices.Contains([]string{"require_aal", "reauthenticate", "require_approval"}, x.Kind) {
						bad("a forbid can only carry require_aal, reauthenticate or require_approval as a hint, not %q", x.Kind)
					}
				}
			}
		}
		mistyped := check.Policy(id, (*xast.Policy)(p.AST()))
		if mistyped != nil {
			bad("%s", strings.TrimPrefix(mistyped.Error(), "for policy `"+id+"`, "))
		}
		scope, err := inspect(p, m, &inf)
		if err != nil {
			bad("%v", err)
			continue
		}
		for _, r := range inf.Reads {
			if mistyped == nil && !m.declares(r) {
				bad("%s is not in the model, so asking for it is always false", r)
			}
		}
		for _, x := range inf.names {
			x.Type = map[bool]string{true: "group", false: app + "." + x.Type}[x.Type == "Group"]
			if !slices.Contains(s.named, x) {
				s.named = append(s.named, x)
			}
		}
		s.info[id] = inf
		s.policies.Add(cedar.PolicyID(id), p)
		if inf.unknowable {
			s.scopes.Add(cedar.PolicyID(id), scope)
		} else {
			s.known.Add(cedar.PolicyID(id), p)
		}
	}
	if len(problems) > 0 {
		return nil, problems
	}
	own, err := cedar.NewPolicyListFromBytes("builtin", []byte(builtin))
	if err != nil {
		return nil, []Problem{{Message: err.Error()}}
	}
	for _, p := range own {
		s.policies.Add(cedar.PolicyID(p.Annotations()["id"]), p)
		s.known.Add(cedar.PolicyID(p.Annotations()["id"]), p)
	}
	return s, nil
}

// inspect finds the attributes a policy reads and returns the policy without its conditions.
func inspect(p *cedar.Policy, model Model, inf *PolicyInfo) (*cedar.Policy, error) {
	raw, err := p.MarshalJSON()
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var path func(any) string // "resource.a.b", or "" when the expression is not a plain path
	path = func(n any) string {
		m, _ := n.(map[string]any)
		if v, ok := m["Var"].(string); ok {
			return v
		}
		if dot, ok := m["."].(map[string]any); ok {
			if left := path(dot["left"]); left != "" {
				return left + "." + dot["attr"].(string)
			}
		}
		return ""
	}
	var somebody func(any) bool // an entity of which only the ID is known: an attribute that holds a person, or one that is written out
	somebody = func(n any) bool {
		m, _ := n.(map[string]any)
		if v, ok := m["Value"].(map[string]any); ok {
			return v["__entity"] != nil
		}
		if x, ok := m["if-then-else"].(map[string]any); ok {
			return somebody(x["then"]) || somebody(x["else"])
		}
		if at := path(n); at != "" || m["."] == nil {
			return model.person(at)
		}
		return true // out of a record that the policy makes itself: nobody needs that, and it may be anybody
	}
	who, _ := doc["principal"].(map[string]any)
	named := who["op"] != "All"
	var walk func(any)
	walk = func(n any) {
		switch n := n.(type) {
		case []any:
			for _, x := range n {
				walk(x)
			}
		case map[string]any:
			if t, ok := n["type"].(string); ok {
				if id, ok := n["id"].(string); ok {
					inf.names = append(inf.names, Ref{t, id})
				}
			}
			for op, arg := range n {
				named = named || op == "Var" && arg == "principal"
				if a, ok := arg.(map[string]any); ok && (op == "." || op == "has") {
					full := path(a["left"])
					if full != "" {
						full += "." + a["attr"].(string)
						inf.Reads = append(inf.Reads, full)
					}
					if !strings.HasPrefix(full, "principal.") && full != "context.sys" && !strings.HasPrefix(full, "context.sys.") {
						inf.unknowable = true
					}
				}
				if a, ok := arg.(map[string]any); ok && (slices.Contains([]string{".", "has", "in", "hasTag", "getTag"}, op) || op == "is" && a["in"] != nil) && somebody(a["left"]) {
					inf.strangers = true
				}
				walk(arg)
			}
		}
	}
	walk(doc["conditions"])
	// Whether an object lies in two containers at once is not seen by looking into each.
	var places func(any) int
	places = func(n any) (most int) {
		switch n := n.(type) {
		case []any:
			for _, x := range n {
				most += places(x)
			}
		case map[string]any:
			for op, arg := range n {
				a, ok := arg.(map[string]any)
				if ok && op == "||" {
					most += max(places(a["left"]), places(a["right"]))
					continue
				}
				k := places(arg)
				if ok && (op == "in" || op == "==" || op == "!=" || op == "is") {
					if v, _ := a["left"].(map[string]any); v["Var"] == "resource" && (op != "is" || a["in"] != nil) {
						k = 1
					}
				}
				most += k
			}
		}
		return most
	}
	where, _ := doc["resource"].(map[string]any)
	if n := places(doc["conditions"]); n > 1 || n == 1 && (where["op"] == "in" || where["op"] == "==" || where["in"] != nil) {
		inf.unknowable = true
	}
	walk(doc["resource"])
	walk(doc["principal"])
	inf.Reads = uniq(inf.Reads)
	inf.Reads = slices.DeleteFunc(inf.Reads, func(r string) bool { return r == "context.sys" })
	inf.Everybody = inf.Effect == "permit" && !named && !slices.Contains(inf.Reads, "context.sys.granted")
	delete(doc, "conditions")
	if raw, err = json.Marshal(doc); err != nil {
		return nil, err
	}
	scope := &cedar.Policy{}
	return scope, scope.UnmarshalJSON(raw)
}

var lineRE = regexp.MustCompile(`:(\d+):\d+`)

func lineOf(msg string) int {
	if m := lineRE.FindStringSubmatch(msg); m != nil {
		return atoi(m[1])
	}
	return 0
}

// UnmarshalModel reads a model strictly: a misspelled key is an error, not ignored.
func UnmarshalModel(raw []byte) (Model, error) {
	var m Model
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	err := d.Decode(&m)
	return m, err
}

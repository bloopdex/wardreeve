package authz

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"time"
)

const testModel = `{
 "principal": {"department": "string?", "clearance": "long?"},
 "context": {"network": "string?", "amount": "long?"},
 "types": {
  "folder": {
   "relations": {
    "parent": {"subjects": ["folder", "group"]},
    "owner":  {"subjects": ["user"], "implies": ["editor"]},
    "editor": {"subjects": ["user", "group#member", "team#member"], "implies": ["viewer"], "inherit": ["editor"]},
    "viewer": {"subjects": ["user", "user:*", "group#member", "team#member"], "inherit": ["viewer", "member"]}},
   "actions": {"read": ["viewer"], "write": ["editor"], "share": ["owner"]}},
  "team": {
   "relations": {
    "lead":   {"subjects": ["user"], "implies": ["member"]},
    "member": {"subjects": ["user", "group#member", "team#member"]}},
   "actions": {"read": ["member"]}},
  "document": {
   "attributes": {"class": "string", "locked": "bool?", "owner": "user?", "level": "long?"},
   "relations": {
    "parent": {"subjects": ["folder"]},
    "owner":  {"subjects": ["user"], "implies": ["editor"]},
    "editor": {"subjects": ["user", "group#member", "team#member"], "implies": ["viewer"], "inherit": ["editor"]},
    "viewer": {"subjects": ["user", "user:*", "group#member"], "inherit": ["viewer"]}},
   "actions": {"read": ["viewer"], "write": ["editor"], "delete": ["owner"], "export": [], "pay": []}}
 }}`

const testPolicies = `
@id("secret-needs-clearance")
@message("This document is classified.")
forbid(principal, action, resource is document) when { resource.class == "secret" }
unless { principal has clearance && resource has level && principal.clearance >= resource.level };

@id("locked") forbid(principal, action == Action::"write", resource is document) when { resource has locked && resource.locked };

@id("author") permit(principal, action in [Action::"read", Action::"write"], resource is document) when { resource has owner && resource.owner == principal };

@id("finance-export")
@obligation("mask_fields iban,salary; require_aal 2")
permit(principal, action == Action::"export", resource is document) when { principal has department && principal.department == "finance" };

@id("audited-export")
@obligation("audit; mask_fields address")
permit(principal, action == Action::"export", resource is document) when { principal.groups.contains("auditors") };

@id("pay")
@obligation("require_approval 2; reauthenticate 300")
permit(principal, action == Action::"pay", resource is document) when { context has amount && context.amount <= 1000 };

@id("night") forbid(principal, action == Action::"pay", resource) unless { context.sys.hour >= 8 && context.sys.hour < 18 };
`

const testSuite = `{
 "users": {"ana": {"attributes": {"clearance": 5}}, "bob": {"attributes": {"department": "finance"}}, "cy": {}, "eve": {"status": "suspended"}, "root": {}},
 "groups": {"g1": "auditors", "g2": "staff"},
 "roles": {"reader": ["app.*:read"], "super": ["*:*"]},
 "tuples": ["app.folder:top#viewer@group:g2#member", "group:g2#member@group:g1#member", "group:g1#member@user:cy",
  "app.folder:sub#parent@app.folder:top", "app.document:1#parent@app.folder:sub", "app.document:1#owner@user:ana",
  "app.document:2#viewer@user:*", "app.document:3#viewer@user:ana", "app.document:3#denied.read@user:ana", "app.document:4#editor@app.team:t#member", "app.team:t#lead@user:bob",
  "tenant:this#role.super@user:root", "app.folder:sub#denied@user:root", "app.document:5#role.reader@user:bob",
  "app.document:1#viewer@user:eve"],
 "tests": [
  {"name":"nested group, folder inheritance","principal":"cy","action":"read","resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"allow"},
  {"name":"inheritance does not widen","principal":"cy","action":"write","resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"deny","reason":"no_match"},
  {"name":"owner implies editor","principal":"ana","action":"write","resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"allow"},
  {"name":"everyone","principal":"bob","action":"read","resource":{"type":"app.document","id":"2","attributes":{"class":"x"}},"expect":"allow"},
  {"name":"explicit denial wins over a direct grant","principal":"ana","action":"read","resource":{"type":"app.document","id":"3","attributes":{"class":"x"}},"expect":"deny","reason":"forbidden"},
  {"name":"team lead is a member","principal":"bob","action":"write","resource":{"type":"app.document","id":"4","attributes":{"class":"x"}},"expect":"allow"},
  {"name":"suspended","principal":"eve","action":"read","resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"deny","reason":"disabled"},
  {"name":"unknown principal","principal":"zoe","action":"read","resource":{"type":"app.document","id":"2","attributes":{"class":"x"}},"expect":"deny","reason":"unknown_principal"},
  {"name":"role on the tenant","principal":"root","action":"delete","resource":{"type":"app.document","id":"9","attributes":{"class":"x"}},"expect":"allow"},
  {"name":"denial on a folder reaches documents in it, also for a superuser","principal":"root","action":"read","resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"deny","reason":"forbidden"},
  {"name":"role on one object","principal":"bob","action":"read","resource":{"type":"app.document","id":"5","attributes":{"class":"x"}},"expect":"allow"},
  {"name":"role on one object stays there","principal":"bob","action":"read","resource":{"type":"app.document","id":"3","attributes":{"class":"x"}},"expect":"deny"},
  {"name":"clearance missing","principal":"cy","action":"read","resource":{"type":"app.document","id":"1","attributes":{"class":"secret","level":3}},"expect":"deny","reason":"forbidden"},
  {"name":"clearance enough","principal":"ana","action":"read","resource":{"type":"app.document","id":"1","attributes":{"class":"secret","level":5}},"expect":"allow"},
  {"name":"missing required attribute","principal":"ana","action":"read","resource":{"type":"app.document","id":"1"},"expect":"indeterminate","reason":"invalid_input"},
  {"name":"undeclared attribute","principal":"ana","action":"read","resource":{"type":"app.document","id":"1","attributes":{"class":"x","clas":"y"}},"expect":"indeterminate","reason":"invalid_input"},
  {"name":"wrong type","principal":"ana","action":"read","resource":{"type":"app.document","id":"1","attributes":{"class":7}},"expect":"indeterminate","reason":"invalid_input"},
  {"name":"forged system context","principal":"ana","action":"read","context":{"sys":{"aal":3}},"resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"indeterminate","reason":"invalid_input"},
  {"name":"unknown action","principal":"root","action":"burn","resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"indeterminate","reason":"invalid_input"},
  {"name":"locked","principal":"ana","action":"write","resource":{"type":"app.document","id":"1","attributes":{"class":"x","locked":true}},"expect":"deny","reason":"forbidden"},
  {"name":"author by attribute","principal":"cy","action":"write","resource":{"type":"app.document","id":"77","attributes":{"class":"x","owner":"cy"}},"expect":"allow"},
  {"name":"step-up","principal":"bob","action":"export","resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"deny","reason":"step_up_required"},
  {"name":"obligation returned","principal":"bob","aal":2,"action":"export","resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"allow","obligations":["mask_fields iban,salary"]},
  {"name":"approvals missing","principal":"cy","action":"pay","at":"2026-01-05T10:00:00Z","context":{"amount":10},"auth_age":10,"approvals":1,"resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"deny","reason":"approval_required"},
  {"name":"approved","principal":"cy","action":"pay","at":"2026-01-05T10:00:00Z","context":{"amount":10},"auth_age":10,"approvals":2,"resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"allow"},
  {"name":"sign-in too old","principal":"cy","action":"pay","at":"2026-01-05T10:00:00Z","context":{"amount":10},"auth_age":301,"approvals":2,"resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"deny","reason":"reauthentication_required"},
  {"name":"no session is never fresh","principal":"cy","action":"pay","at":"2026-01-05T10:00:00Z","context":{"amount":10},"approvals":2,"resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"deny","reason":"reauthentication_required"},
  {"name":"at night","principal":"cy","action":"pay","at":"2026-01-05T20:00:00Z","context":{"amount":10},"auth_age":10,"approvals":2,"resource":{"type":"app.document","id":"1","attributes":{"class":"x"}},"expect":"deny","reason":"forbidden"},
  {"name":"parent given with the request","principal":"cy","action":"read","resource":{"type":"app.document","id":"new","parents":[{"type":"app.folder","id":"sub"}],"attributes":{"class":"x"}},"expect":"allow"}
 ]}`

func mustSet(t testing.TB, model, policies string) *Set {
	t.Helper()
	m, err := UnmarshalModel([]byte(model))
	if err != nil {
		t.Fatal(err)
	}
	s, problems := Compile("app", 1, m, policies)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	return s
}

func TestScenarios(t *testing.T) {
	_, outs, problems := Inspect("app", 1, []byte(testModel), testPolicies, []byte(testSuite))
	if len(problems) > 0 || len(outs) < 25 {
		t.Fatal(problems, len(outs))
	}
	for _, o := range outs {
		if !o.Passed {
			t.Errorf("%s: %s", o.Name, o.Problem)
		}
	}
}

// AZ-06: mistakes are found before publication.
func BenchmarkCompile500Policies(b *testing.B) {
	m, _ := UnmarshalModel([]byte(testModel))
	var text strings.Builder
	for i := range 500 {
		fmt.Fprintf(&text, "@id(\"p%d\") forbid(principal, action, resource is document) when { resource.class == \"c%d\" && context.sys.aal < 2 };\n", i, i)
	}
	for b.Loop() {
		if _, problems := Compile("app", 1, m, text.String()); len(problems) > 0 {
			b.Fatal(problems)
		}
	}
}

func TestCompileFindsMistakes(t *testing.T) {
	m, _ := UnmarshalModel([]byte(testModel))
	for name, c := range map[string]struct{ policy, want string }{
		"syntax":             {`permit(principal, action, resource) when { ;`, ""},
		"misspelled":         {`permit(principal, action, resource is document) when { resource.clas == "x" };`, "clas"},
		"wrong type":         {`permit(principal, action, resource is document) when { resource.class == 3 };`, ""},
		"unguarded optional": {`forbid(principal, action, resource is document) when { resource.locked };`, "locked"},
		"unknown action":     {`permit(principal, action == Action::"burn", resource);`, ""},
		"unknown obligation": {`@obligation("maskfields x") permit(principal, action, resource);`, "maskfields"},
		"obligation number":  {`@obligation("require_aal 9") permit(principal, action, resource);`, "between 1 and 2"},
		"fields not named":   {`@obligation("mask_fields") permit(principal, action, resource);`, "names no fields"},
		"rate of nothing":    {`@obligation("rate") permit(principal, action, resource);`, "N/SECONDS"},
		"rate zero":          {`@obligation("rate 0/60") permit(principal, action, resource);`, "N/SECONDS"},
		"audit of what":      {`@obligation("audit all") permit(principal, action, resource);`, "takes no values"},
		"too long":           {"//" + strings.Repeat("x", maxPolicyBytes), "longer than"},
		"too many":           {strings.Repeat("forbid(principal, action, resource);\n", maxPolicies+1), "more than"},
		"unknown annotation": {`@obligations("audit") permit(principal, action, resource);`, "@obligations"},
		"duplicate":          {`@id("a") permit(principal, action, resource); @id("a") permit(principal, action, resource);`, "twice"},
		"reserved":           {`@id("sys.grant") permit(principal, action, resource);`, "sys."},
		"duty on a forbid":   {`@obligation("no_export") forbid(principal, action, resource);`, "hint"},
		"asks for nothing":   {`forbid(principal, action, resource) when { context has risk && context.risk > 50 };`, "context.risk is not in the model"},
		"asks the system":    {`forbid(principal, action, resource) when { context.sys has rsk };`, "context.sys.rsk"},
		"asks the object":    {`forbid(principal, action, resource is document) when { resource has lockd };`, "resource.lockd"},
		"asks the person":    {`forbid(principal, action, resource) when { principal has clearence };`, "principal.clearence"},
		"misspelled system":  {`forbid(principal, action, resource) unless { context.sys.all > 1 };`, "all"},
	} {
		_, problems := Compile("app", 1, m, c.policy)
		if len(problems) == 0 {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(problems[0].Message, c.want) {
			t.Errorf("%s: %v", name, problems)
		}
	}
	for name, c := range map[string]string{
		"no types":           `{"types":{}}`,
		"system context":     `{"context":{"sys":"string"},"types":{"a":{"actions":{"x":[]}}}}`,
		"no actions":         `{"types":{"a":{}}}`,
		"action name":        `{"types":{"a":{"actions":{"x y":[]}}}}`,
		"action by nobody":   `{"types":{"a":{"actions":{"x":["r"]}}}}`,
		"action by parent":   `{"types":{"a":{"actions":{"x":["parent"]},"relations":{"parent":{"subjects":["a"]}}}}}`,
		"reserved relation":  `{"types":{"a":{"actions":{"x":[]},"relations":{"denied":{"subjects":["user"]}}}}}`,
		"no subjects":        `{"types":{"a":{"actions":{"x":[]},"relations":{"r":{"subjects":[]}}}}}`,
		"unknown parent":     `{"types":{"a":{"actions":{"x":[]},"relations":{"parent":{"subjects":["b"]}}}}}`,
		"inherits nothing":   `{"types":{"a":{"actions":{"x":[]},"relations":{"parent":{"subjects":["a"]},"r":{"subjects":["user"],"inherit":["q"]}}}}}`,
		"unknown key":        `{"types":{"a":{"actions":{"x":[]},"relation":{}}}}`,
		"bad subject":        `{"types":{"a":{"actions":{"x":[]},"relations":{"r":{"subjects":["b#c"]}}}}}`,
		"bad implication":    `{"types":{"a":{"actions":{"x":[]},"relations":{"r":{"subjects":["user"],"implies":["q"]}}}}}`,
		"inherit no parent":  `{"types":{"a":{"actions":{"x":[]},"relations":{"r":{"subjects":["user"],"inherit":["r"]}}}}}`,
		"reserved type":      `{"types":{"user":{"actions":{"x":[]}}}}`,
		"inheriting userset": `{"types":{"a":{"actions":{"x":[]},"relations":{"parent":{"subjects":["a"]},"r":{"subjects":["user","a#r"],"inherit":["r"]}}}}}`,
	} {
		m, err := UnmarshalModel([]byte(c))
		if err == nil {
			err = m.Validate()
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A forbid that fails to evaluate must refuse. Cedar alone would allow (EXP-01).
func TestFailingForbidRefuses(t *testing.T) {
	s := mustSet(t, `{"principal":{"n":"long"},"types":{"doc":{"actions":{"read":[]}}}}`, `
		permit(principal, action, resource);
		@id("overflow") forbid(principal, action, resource) when { principal.n + 1 < 0 };`)
	st := NewState()
	st.Users["u"] = &Principal{ID: "u", Status: "active", Kind: "human", Attributes: map[string]any{"n": json.Number("9223372036854775807")}}
	w := want{principal: "u", action: "read", resource: Ref{"app.doc", "1"}, set: s}
	now := time.Now()
	d := decide(w, st.load(w, now), Request{Principal: "u", Action: "read"}, env{now: now, zone: time.UTC})
	if d.Allowed || d.Result != Indeterminate || d.Reason != ReasonPolicyError {
		t.Fatalf("got %+v", d)
	}
	st.Users["u"].Attributes["n"] = json.Number("1")
	if d = decide(w, st.load(w, now), Request{Principal: "u", Action: "read"}, env{now: now, zone: time.UTC}); !d.Allowed {
		t.Fatalf("control case: %+v", d)
	}
}

func TestCombineObligationsIsOrderFree(t *testing.T) {
	pool := []string{"mask_fields a,b", "mask_fields c", "limit_fields a,b,c", "limit_fields b,c,d", "require_aal 1", "require_aal 2", "reauthenticate 60", "reauthenticate 600",
		"rate 5/60", "rate 100/3600", "expires_in 60", "expires_in 5", "no_export", "x_watermark blue", "x_watermark red"}
	want := "expires_in 5|limit_fields b,c|mask_fields a,b,c|no_export|rate 100/3600|rate 5/60|reauthenticate 60|require_aal 2|x_watermark blue|x_watermark red"
	for range 200 {
		rand.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
		all, err := parseObligations(strings.Join(append(pool, pool[:3]...), "; "))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, o := range combine(all) {
			got = append(got, o.String())
		}
		if strings.Join(got, "|") != want {
			t.Fatalf("got  %s\nwant %s", strings.Join(got, "|"), want)
		}
	}
}

// ---------------------------------------------------------------- reference evaluator

// naive answers from the definitions in docs/authorization/README.md by plain recursion over the
// list of tuples. It shares no code with the engine.
type naive struct {
	m      Model
	tuples []Tuple
	roles  map[string][]string
	user   string
}

func (n naive) inSet(sub Node, busy []string) bool {
	if sub.Rel == "" {
		return sub.Type == "user" && (sub.ID == n.user || sub.ID == "*")
	}
	key := "set " + sub.String()
	if slices.Contains(busy, key) {
		return false
	}
	busy = append(slices.Clone(busy), key)
	for _, t := range n.tuples {
		if t.Object == sub.Ref && t.Relation == sub.Rel && n.inSet(t.Subject, busy) {
			return true
		}
	}
	for _, r := range n.implying(sub.Type, sub.Rel) {
		if n.inSet(Node{sub.Ref, r}, busy) {
			return true
		}
	}
	return false
}

func (n naive) implying(typ, rel string) (out []string) {
	if typ == "group" && rel == "member" {
		return []string{"manager"}
	}
	for name, r := range n.m.Types[strings.TrimPrefix(typ, "app.")].Relations {
		if slices.Contains(r.Implies, rel) {
			out = append(out, name)
		}
	}
	return out
}

func (n naive) has(o Ref, rel string, busy []string) bool {
	key := o.String() + "#" + rel
	if slices.Contains(busy, key) {
		return false
	}
	busy = append(slices.Clone(busy), key)
	for _, t := range n.tuples {
		if t.Object == o && t.Relation == rel && n.inSet(t.Subject, nil) {
			return true
		}
	}
	for _, r := range n.implying(o.Type, rel) {
		if n.has(o, r, busy) {
			return true
		}
	}
	for _, up := range n.m.Types[strings.TrimPrefix(o.Type, "app.")].Relations[rel].Inherit {
		for _, t := range n.tuples {
			if t.Object == o && t.Relation == "parent" && n.has(t.Subject.Ref, up, busy) {
				return true
			}
		}
	}
	return false
}

func (n naive) above(o Ref, busy []Ref) []Ref {
	if slices.Contains(busy, o) {
		return busy
	}
	busy = append(busy, o)
	for _, t := range n.tuples {
		if t.Object == o && t.Relation == "parent" {
			busy = n.above(t.Subject.Ref, busy)
		}
	}
	return busy
}

// decide covers relationships, roles and denials; the property tests use no further policies.
func (n naive) decide(action string, o Ref, tenant, app Ref) string {
	scopes := append(n.above(o, nil), tenant, app)
	granted := false
	for _, t := range n.tuples {
		if !slices.Contains(scopes, t.Object) || !n.inSet(t.Subject, nil) {
			continue
		}
		if t.Relation == "denied" || t.Relation == "denied."+action {
			return Deny
		}
		if name, ok := strings.CutPrefix(t.Relation, "role."); ok {
			for _, p := range n.roles[name] {
				typ, act, _ := strings.Cut(p, ":")
				if (typ == "*" || typ == "app.*" || typ == o.Type) && (act == "*" || act == action) {
					granted = true
				}
			}
		}
	}
	for _, r := range n.m.Types[strings.TrimPrefix(o.Type, "app.")].Actions[action] {
		granted = granted || n.has(o, r, nil)
	}
	if granted {
		return Allow
	}
	return Deny
}

// world makes a random small graph with cycles, nesting and denials.
type world struct {
	users, groups []string
	tuples        []Tuple
	roles         map[string][]string
	tenant, app   Ref
}

func randomWorld(rng *rand.Rand, m Model, users, groups []string, tenant, app Ref) world {
	w := world{users: users, groups: groups, tenant: tenant, app: app, roles: map[string][]string{"reader": {"app.*:read"}, "editor": {"app.document:write", "app.document:read"}, "boss": {"*:*"}}}
	id := func() string { return string(rune('1' + rng.IntN(4))) }
	seen := map[string]bool{}
	for range 5 + rng.IntN(35) {
		var t Tuple
		subject := func(allowed []string) Node {
			switch f := allowed[rng.IntN(len(allowed))]; f {
			case "user":
				return Node{Ref{"user", users[rng.IntN(len(users))]}, ""}
			case "user:*":
				return Node{Ref{"user", "*"}, ""}
			case "group#member":
				return Node{Ref{"group", groups[rng.IntN(len(groups))]}, "member"}
			case "group":
				return Node{Ref{"group", groups[rng.IntN(len(groups))]}, ""}
			default:
				typ, rel, _ := strings.Cut(f, "#")
				return Node{Ref{"app." + typ, id()}, rel}
			}
		}
		switch k := rng.IntN(10); {
		case k < 3:
			t = Tuple{Object: Ref{"group", groups[rng.IntN(len(groups))]}, Relation: []string{"member", "member", "manager"}[rng.IntN(3)], Subject: subject([]string{"user", "group#member"})}
		case k == 3:
			scope := []Ref{tenant, app, {"app.folder", id()}, {"app.document", id()}, {"group", groups[0]}}[rng.IntN(5)]
			t = Tuple{Object: scope, Relation: "role." + []string{"reader", "editor", "boss"}[rng.IntN(3)], Subject: subject([]string{"user", "group#member"})}
		case k == 4:
			t = Tuple{Object: Ref{[]string{"app.folder", "app.document"}[rng.IntN(2)], id()}, Relation: []string{"denied", "denied.read"}[rng.IntN(2)], Subject: subject([]string{"user", "group#member"})}
		default:
			typ := []string{"folder", "document", "team"}[rng.IntN(3)]
			var rels []string
			for r := range m.Types[typ].Relations {
				rels = append(rels, r)
			}
			slices.Sort(rels)
			rel := rels[rng.IntN(len(rels))]
			t = Tuple{Object: Ref{"app." + typ, id()}, Relation: rel, Subject: subject(m.Types[typ].Relations[rel].Subjects)}
		}
		if !seen[t.String()] {
			seen[t.String()] = true
			w.tuples = append(w.tuples, t)
		}
	}
	return w
}

// Property 5 of the model: the engine agrees with the reference, here on the in-memory facts.
func TestEngineAgreesWithReference(t *testing.T) {
	set := mustSet(t, testModel, "")
	users, groups := []string{"u1", "u2", "u3"}, []string{"g1", "g2", "g3"}
	tenant, app := Ref{"tenant", "t"}, Ref{"application", "a"}
	allowed, total := 0, 0
	for seed := range uint64(1500) {
		rng := rand.New(rand.NewPCG(seed, 1))
		w := randomWorld(rng, set.Model, users, groups, tenant, app)
		st := NewState()
		st.Roles = w.roles
		for _, u := range users {
			st.Users[u] = &Principal{ID: u, Status: "active", Kind: "human"}
		}
		for _, x := range w.tuples {
			st.Put(x)
		}
		now := time.Now()
		for _, u := range users {
			n := naive{set.Model, w.tuples, w.roles, u}
			for _, typ := range []string{"folder", "document", "team"} {
				for action := range set.Model.Types[typ].Actions {
					for id := range 4 {
						o := Ref{"app." + typ, string(rune('1' + id))}
						q := want{principal: u, action: action, resource: o, set: set, implicit: []Ref{tenant, app}}
						r := Request{Principal: u, Action: action, Resource: Resource{Ref: o}}
						if typ == "document" {
							r.Resource.Attributes = map[string]any{"class": "x"}
						}
						got := decide(q, st.load(q, now), r, env{now: now, zone: time.UTC})
						total++
						if got.Allowed {
							allowed++
						}
						if want := n.decide(action, o, tenant, app); got.Result != want {
							t.Fatalf("seed %d: %s %s %s: engine %s (%s), reference %s\n%v", seed, u, action, o, got.Result, got.Reason, want, w.tuples)
						}
					}
				}
			}
		}
	}
	if allowed < total/20 || allowed > total*19/20 {
		t.Fatalf("the sample is one-sided: %d of %d allowed", allowed, total)
	}
	t.Logf("%d decisions, %d allowed", total, allowed)
}

// Whoever publishes a version every hour does not fill the memory of a server that all tenants share.
func TestFewVersionsAreKept(t *testing.T) {
	e, one, other := &Engine{}, setKey{uuid.New(), uuid.New(), 0, 0}, setKey{uuid.New(), uuid.New(), 0, 1}
	e.keep(other, &Set{})
	for i := range 100 {
		one.version = i
		e.keep(one, &Set{})
	}
	one.version = 1 // an old one is made the active one again
	e.keep(one, &Set{})
	n := 0
	e.sets.Range(func(any, any) bool { n++; return true })
	if _, ok := e.sets.Load(one); !ok || n != kept+1 {
		t.Error(n, "kept, the newest among them:", ok)
	}
	if _, ok := e.sets.Load(other); !ok {
		t.Error("that of another application is gone")
	}
}

// Amounts, times and addresses are compared as what they are, not as text.
func TestTypedAttributes(t *testing.T) {
	m, err := UnmarshalModel([]byte(`{"types":{
		"decimal":{"actions":{"see":[]}},
		"contract":{"attributes":{"amount":"decimal","ends":"datetime?"},"relations":{"clerk":{"subjects":["user"]}},"actions":{"sign":["clerk"]}}},
		"context":{"ip":"ip?"},"principal":{"limit":"decimal?"}}`))
	if err != nil {
		t.Fatal(err)
	}
	set, problems := Compile("app", 1, m, `
		@id("limit") forbid(principal, action, resource is contract) unless { principal has limit && resource.amount.lessThanOrEqual(principal.limit) };
		@id("ended") forbid(principal, action, resource is contract) when { resource has ends && resource.ends < context.sys.time };
		@id("office") forbid(principal, action, resource is contract) unless { context has ip && context.ip.isInRange(ip("10.0.0.0/8")) };`)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	suite := Suite{Users: map[string]*Principal{"ana": {Attributes: map[string]any{"limit": 999.95}}}, Tuples: []string{"app.contract:1#clerk@user:ana"}}
	for name, c := range map[string]struct {
		amount, ends, ip any
		want             string
	}{
		"all is well":             {"999.95", "2027-06-01", "10.1.2.3", Allow},
		"a whole number":          {json.Number("7"), nil, "10.1.2.3", Allow},
		"a cent too much":         {"999.96", nil, "10.1.2.3", Deny},
		"text would say less":     {"1000.5", nil, "10.1.2.3", Deny},
		"ended":                   {"1.0", "2026-12-31T23:59:59+01:00", "10.1.2.3", Deny},
		"written in two families": {"1.0", nil, "::ffff:10.1.2.3", Allow},
		"from elsewhere":          {"1.0", nil, "192.0.2.1", Deny},
		"elsewhere, two families": {"1.0", nil, "::ffff:192.0.2.1", Deny},
		"no address":              {"1.0", nil, nil, Deny},
		"not an address":          {"1.0", nil, "10.1.2.3/8", Indeterminate},
		"not an amount":           {"1,5", nil, "10.1.2.3", Indeterminate},
		"too exact":               {"1.00001", nil, "10.1.2.3", Indeterminate},
		"not a time":              {"1.0", "soon", "10.1.2.3", Indeterminate},
		"yes is not an amount":    {true, nil, "10.1.2.3", Indeterminate},
	} {
		suite.Tests = []Scenario{{Name: name, Principal: "ana", Action: "sign", At: new(time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)), Context: map[string]any{"ip": c.ip},
			Resource: Resource{Ref: Ref{"app.contract", "1"}, Attributes: map[string]any{"amount": c.amount, "ends": c.ends}}}}
		out, err := suite.Run(set)
		if err != nil {
			t.Fatal(err)
		}
		if d := out[0].Decision; d.Result != c.want {
			t.Errorf("%s: %+v", name, d)
		}
	}
	if s, problems := Compile("app", 1, m, `forbid(principal, action, resource is contract) when { resource.amount > 5 };`); s != nil || len(problems) == 0 {
		t.Error("an amount was compared with a whole number")
	}
}

// What a version leaves unproven, or has in vain, is pointed out.
func TestHints(t *testing.T) {
	set, outs, problems := Inspect("app", 1, []byte(`{"types":{"folder":{"relations":{"parent":{"subjects":["folder"]},"reader":{"subjects":["user"]},"fan":{"subjects":["user"]},"boss":{"subjects":["user"],"implies":["reader"]},"heir":{"subjects":["user"],"inherit":["heir"]}},"actions":{"read":["reader"]}}}}`),
		`@id("shown") permit(principal, action, resource) when { principal.username == "ann" }; @id("dark") forbid(principal in Group::"vips", action, resource) when { context.sys.risk > 50 };`,
		[]byte(`{"users":{"ann":{}},"tests":[{"name":"ann reads","principal":"ann","action":"read","resource":{"type":"app.folder","id":"1"},"expect":"allow"}]}`))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	var got []string
	for _, h := range set.Hints(outs) {
		got = append(got, h.Policy+" "+h.Message)
	}
	if want := []string{"dark no scenario shows this policy deciding", `dark "vips" is not an ID, so this matches nobody: ask for principal.groups.contains(NAME) or principal.username`, " folder.fan allows nothing: no action, other relation or policy uses it"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

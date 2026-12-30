package authz

import (
	"strings"
	"testing"
)

// Nothing that is missing, wrong or broken lets anybody in. Each question is one that somebody could get
// an answer to if a detail were right; the details are taken away one at a time. (Other tenants:
// TestTenantsDoNotSeeEachOther; delegation: TestDelegation, TestNoEscalation.)
func TestWhatIsMissingRefuses(t *testing.T) {
	model, err := UnmarshalModel([]byte(`{"types":{"document":{"relations":{"owner":{"subjects":["user"]}},"actions":{"read":["owner"],"open":["owner"],"sign":["owner"]},"attributes":{"status":"string?"}},
		"box":{"relations":{"owner":{"subjects":["user"]}},"actions":{"look":[],"read":["owner"]},"attributes":{"size":"long"}}},"principal":{"department":"string?"},"context":{"place":"string?"}}`))
	if err != nil {
		t.Fatal(err)
	}
	set, problems := Compile("docs", 1, model, `
@id("second-factor") forbid(principal, action == Action::"sign", resource) unless { context.sys.aal >= 2 };
@id("only-when-open") forbid(principal, action == Action::"open", resource) unless { resource has status && resource.status == "open" };
@id("sales") permit(principal, action == Action::"read", resource) when { principal has department && principal.department == "sales" };
@id("office") permit(principal, action == Action::"read", resource) when { context has place && context.place == "office" };
@id("careless") permit(principal, action == Action::"look", resource is box) when { resource.size < 10 };
@id("overflow") forbid(principal, action, resource is box) when { resource.size * 9223372036854775807 > 1 };`)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	type A = map[string]any
	doc := func(a A) Resource { return Resource{Ref: Ref{"docs.document", "1"}, Attributes: a} }
	box := func(a A) Resource { return Resource{Ref: Ref{"docs.box", "1"}, Attributes: a} }
	for name, c := range map[string]struct {
		s     Scenario
		right bool
	}{
		"signing at level 2":                       {Scenario{Principal: "ana", Action: "sign", AAL: 2, Resource: doc(nil)}, true},
		"no level":                                 {Scenario{Principal: "ana", Action: "sign", Resource: doc(nil)}, false},
		"level 1":                                  {Scenario{Principal: "ana", Action: "sign", AAL: 1, Resource: doc(nil)}, false},
		"a level below zero":                       {Scenario{Principal: "ana", Action: "sign", AAL: -2, Resource: doc(nil)}, false},
		"a level sent by the application":          {Scenario{Principal: "ana", Action: "sign", Resource: doc(nil), Context: A{"sys": A{"aal": 2}}}, false},
		"a level under another name":               {Scenario{Principal: "ana", Action: "sign", Resource: doc(nil), Context: A{"sys.aal": 2}}, false},
		"open":                                     {Scenario{Principal: "ana", Action: "open", Resource: doc(A{"status": "open"})}, true},
		"no status":                                {Scenario{Principal: "ana", Action: "open", Resource: doc(nil)}, false},
		"an empty status":                          {Scenario{Principal: "ana", Action: "open", Resource: doc(A{"status": ""})}, false},
		"a status of another type":                 {Scenario{Principal: "ana", Action: "open", Resource: doc(A{"status": true})}, false},
		"a status that is a list":                  {Scenario{Principal: "ana", Action: "open", Resource: doc(A{"status": []any{"open"}})}, false},
		"no department":                            {Scenario{Principal: "ben", Action: "read", Resource: doc(nil)}, false},
		"a department of another type":             {Scenario{Principal: "odd", Action: "read", Resource: doc(nil)}, false},
		"the department":                           {Scenario{Principal: "sal", Action: "read", Resource: doc(nil)}, true},
		"the office":                               {Scenario{Principal: "ben", Action: "read", Resource: doc(nil), Context: A{"place": "office"}}, true},
		"a place of another type":                  {Scenario{Principal: "ben", Action: "read", Resource: doc(nil), Context: A{"place": 1}}, false},
		"a context that is not declared":           {Scenario{Principal: "ben", Action: "read", Resource: doc(nil), Context: A{"office": "office"}}, false},
		"the owner of a small box":                 {Scenario{Principal: "ana", Action: "read", Resource: box(A{"size": 0})}, true},
		"a permit without its input":               {Scenario{Principal: "ben", Action: "look", Resource: box(nil)}, false},
		"a permit with input of another type":      {Scenario{Principal: "ben", Action: "look", Resource: box(A{"size": "1"})}, false},
		"a prohibition with input of another type": {Scenario{Principal: "ana", Action: "read", Resource: box(A{"size": 0.5})}, false},
		"a prohibition that fails":                 {Scenario{Principal: "ana", Action: "read", Resource: box(A{"size": 9})}, false},
		"a prohibition without its input":          {Scenario{Principal: "ana", Action: "read", Resource: box(nil)}, false},
		"an action that does not exist":            {Scenario{Principal: "ana", Action: "destroy", Resource: doc(nil)}, false},
		"no action":                                {Scenario{Principal: "ana", Resource: doc(nil)}, false},
		"no object":                                {Scenario{Principal: "ana", Action: "sign", AAL: 2}, false},
		"another object":                           {Scenario{Principal: "ana", Action: "sign", AAL: 2, Resource: Resource{Ref: Ref{"docs.document", "2"}}}, false},
		"a kind that does not exist":               {Scenario{Principal: "ana", Action: "sign", AAL: 2, Resource: Resource{Ref: Ref{"docs.documents", "1"}}}, false},
		"somebody who is not switched on":          {Scenario{Principal: "off", Action: "sign", AAL: 2, Resource: doc(nil)}, false},
		"an attribute that is not declared":        {Scenario{Principal: "ana", Action: "sign", AAL: 2, Resource: doc(A{"colour": "red"})}, false},
	} {
		c.s.Name = name
		suite := Suite{Users: map[string]*Principal{"ana": {}, "ben": {}, "sal": {Attributes: A{"department": "sales"}}, "odd": {Attributes: A{"department": []any{"sales"}}}, "off": {Status: "suspended"}},
			Tuples: []string{"docs.document:1#owner@user:ana", "docs.document:1#owner@user:off", "docs.box:1#owner@user:ana"}, Tests: []Scenario{c.s}}
		out, err := suite.Run(set)
		if err != nil {
			t.Fatal(name, err)
		}
		if d := out[0].Decision; d.Allowed != c.right || !d.Allowed && d.Reason == "" {
			t.Errorf("%s: %+v", name, d)
		}
	}
	// A version that cannot be used is no version, and without one nobody gets anything.
	for _, text := range []string{"permit(", `permit(principal, action, resource) when { resource.nothing };`, `@obligation("require_all 2") permit(principal, action, resource);`, strings.Repeat("a", maxPolicyBytes+1)} {
		if s, problems := Compile("docs", 1, model, text); s != nil || len(problems) == 0 {
			t.Errorf("%.40q was accepted", text)
		}
	}
}

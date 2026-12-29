package authz

import (
	"encoding/json"
	"strings"
	"testing"
)

const fuzzModel = `{"types":{"document":{"attributes":{"status":"string","size":"long?"},"relations":{"owner":{"subjects":["user"],"implies":["viewer"]},"viewer":{"subjects":["user","group#member"]}},"actions":{"read":["viewer"],"write":["owner"]}}},"context":{"ip":"string?"}}`

// Whatever an administrator sends as a policy is refused with a reason or can be used: compiling
// and deciding neither panic nor permit something without a permission or a permit rule.
func FuzzCompile(f *testing.F) {
	for _, s := range []string{"", `permit(principal, action, resource);`, `@id("a") forbid(principal, action == Action::"docs:write", resource) when { resource.status == "closed" };`,
		`@obligation("rate 5/60; audit") permit(principal, action, resource is docs::document) when { context.ip like "10.*" };`, `forbid(principal, action, resource) when { resource.size / 0 > 1 };`, "permit(", "\x00", `permit(principal, action, resource) when {` + strings.Repeat("(", 500)} {
		f.Add(s)
	}
	m, err := UnmarshalModel([]byte(fuzzModel))
	if err != nil {
		f.Fatal(err)
	}
	suite := Suite{Users: map[string]*Principal{"u": {}}, Tests: []Scenario{{Name: "x", Principal: "u", Action: "read", Resource: Resource{Ref: Ref{"docs.document", "1"}, Attributes: map[string]any{"status": "x"}}}}}
	f.Fuzz(func(t *testing.T, text string) {
		set, problems := Compile("docs", 1, m, text)
		if set == nil || len(problems) > 0 {
			if set == nil && len(problems) == 0 {
				t.Fatal("refused without a reason")
			}
			return
		}
		out, err := suite.Run(set)
		if err != nil {
			t.Fatal(err)
		}
		if d := out[0].Decision; d.Allowed && !strings.Contains(text, "permit") {
			t.Fatalf("%q lets someone in who has no relation", text)
		}
	})
}

// What is read from text comes out as the same text.
func FuzzNotation(f *testing.F) {
	for _, s := range []string{"docs.document:1#owner@user:u", "docs.document:a:b#viewer@group:g#member", "a:#b@c:d", "group:g#member@user:*", "@", "a:1#r@b:2#", "x:é#r@u:\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if tu, err := ParseTuple(s); err == nil && tu.String() != s {
			t.Errorf("%q became %q", s, tu)
		}
		if os, err := parseObligations(s); err == nil {
			var again []string
			for _, o := range os {
				again = append(again, o.String())
			}
			if x, err := parseObligations(strings.Join(again, ";")); err != nil || len(x) != len(os) {
				t.Errorf("%q: %v %v", s, x, err)
			}
		}
		ParseSuite([]byte(s))
	})
}

// A replica takes any bytes without a panic, and never knows more than a well-formed bundle told it.
func FuzzReplica(f *testing.F) {
	for _, s := range []string{"", "{}", `{"format":"authz-bundle/1"}`, `{"format":"x","full":true}`, `{"format":"authz-bundle/1","changes":[{"kind":"tuple"}]}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		r := new(Replica)
		if r.Apply(raw) == nil && !json.Valid(raw) {
			t.Error("not JSON")
		}
	})
}

package authz

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Conditions nested or joined so that reading them took minutes, or ended the process, are refused before they are parsed.
// What is allowed is read in reasonable time.
func TestNestedConditions(t *testing.T) {
	m := Model{Types: map[string]Type{"doc": {Attributes: map[string]string{"a": "string?", "verif": "string?"}, Actions: map[string][]string{"read": nil}}}}
	policy := func(id, when string) string {
		return `@id("` + id + `") permit(principal, action, resource) when { ` + when + " };\n"
	}
	r := strings.Repeat
	for name, build := range map[string]func(n int) string{
		"not":                 func(n int) string { return r("!", n) + "true" },
		"minus":               func(n int) string { return r("-", n) + "1 == 1" },
		"parentheses":         func(n int) string { return r("(", n) + "true" + r(")", n) },
		"sets":                func(n int) string { return r("[", n) + "1" + r("]", n) + " == [1]" },
		"records":             func(n int) string { return r("{a: ", n) + "1" + r("}", n) + " == {a: 1}" },
		"and":                 func(n int) string { return r("true && ", n) + "true" },
		"or, with comments":   func(n int) string { return r("resource has a || // ; \"\n", n) + "true" },
		"plus":                func(n int) string { return r("1 + ", n) + "1 == 1" },
		"if":                  func(n int) string { return r("if true then ", n) + "true" + r(" else false", n) },
		"else if":             func(n int) string { return r("if resource has a then true else ", n) + "true" },
		"a long path":         func(n int) string { return "resource has " + r("a.", n) + "a" },
		"a path of a word if": func(n int) string { return "resource has " + r("verif.", n) + "verif" },
		"indexes":             func(n int) string { return "resource" + r(`["a"]`, n) + " == 1" },
		"calls":               func(n int) string { return "context" + r(`.contains(1)`, n) },
		"calls of questions":  func(n int) string { return "[1]" + r(".contains // (\n (1<2)", n) },
		"a name of names":     func(n int) string { return "resource is " + r("a::", n) + "a" },
	} {
		for _, n := range []int{5000, 60000} {
			if text := policy("x", build(n)); len(text) <= maxPolicyBytes {
				start := time.Now()
				if _, ps := Compile("app", 1, m, text); len(ps) != 1 || ps[0].Line == 0 {
					t.Errorf("%s, %d times: %+v", name, n, ps)
				}
				if took := time.Since(start); took > time.Second {
					t.Errorf("%s, %d times: refused only after %v", name, n, took)
				}
			}
		}
	}
	for i, text := range []string{`permit(principal, action, resource) when { ` + r("!", 400000), r("(", 400000), `"` + r("!", 400000)} { // that never end
		if _, ps := Compile("app", 1, m, text); len(ps) != 1 || i < 2 && ps[0].Message != "the last policy does not end" {
			t.Errorf("without an end: %+v", ps)
		}
	}
	// Just below the limits, the most expensive texts that fit.
	var many strings.Builder
	for i := range 250 {
		many.WriteString(policy("p"+string(rune('a'+i/26/26))+string(rune('a'+i/26%26))+string(rune('a'+i%26)), r("resource has a || ", 100)+"true"))
	}
	for name, text := range map[string]string{"one": policy("x", r("resource has a || ", 990)+"true"), "many": many.String(), "path": policy("x", "resource has "+r("a.", 30)+"a")} {
		start := time.Now()
		_, ps := Compile("app", 1, m, text)
		if took := time.Since(start); took > 20*time.Second {
			t.Errorf("%s: %v", name, took)
		} else {
			t.Log(name, took)
		}
		if name != "path" && len(ps) > 0 {
			t.Errorf("%s is refused: %+v", name, ps)
		}
	}
	// A quotation mark or a comment does not hide anything, and words are not operators.
	if p := tooDeep(policy("x", `"\"!!" == "a" && resource.verif == "!`+r("!", 5000)+`"`)); p != nil {
		t.Errorf("signs inside of a text count: %+v", p)
	}
}

// The same mistake in a thousand places is not told a thousand times.
func TestManyMistakes(t *testing.T) {
	m, err := UnmarshalModel([]byte(testModel))
	if err != nil {
		t.Fatal(err)
	}
	_, p := Compile("app", 1, m, `permit(principal, action, resource) when { [`+strings.Repeat("principal.nothing, ", 1000)+`"x"].contains("y") };`)
	if len(p) == 0 || len(p[0].Message) > 2000 || !strings.HasSuffix(p[0].Message, "…") {
		t.Errorf("%d bytes: %.3000s", len(fmt.Sprint(p)), fmt.Sprint(p))
	}
}

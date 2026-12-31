package main

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/i18n"
)

// The example that every application starts from, in the command line and in the console, was wrong in
// 1.0.0-beta.1: a permit with the obligation of a second factor gave confidential documents to everybody
// who had one. Whoever has no relation gets nothing, and an owner needs the second factor, whatever is said
// or left out about the document and the session.
func TestStarterLetsNoStrangerIn(t *testing.T) {
	source, err := os.ReadFile("../../console/src/studio.tsx")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile("(?s)\\n  policies: \\(tr`(.*?)` \\+ '\\\\n'\\),\n").FindSubmatch(source)
	if found == nil {
		t.Fatal("the example of the console is not where it was")
	}
	files, example := starter("docs"), strings.ReplaceAll(string(found[1]), "\r", "")
	if example+"\n" != files.Policies {
		t.Errorf("the console and the command line start with different policies:\n%s\n%s", example, files.Policies)
	}
	ask := func(policies string) (strangers, below int, wide bool) {
		suite := authz.Suite{Users: map[string]*authz.Principal{"ana": {}, "ben": {}}, Tuples: []string{"docs.document:1#owner@user:ana"}}
		attributes := []map[string]any{nil, {"confidential": true}, {"confidential": false}, {"confidential": nil}, {"confidential": "true"}, {"other": true}}
		for _, who := range []string{"ana", "ben"} {
			for _, action := range []string{"read", "write"} {
				for level := -1; level <= 4; level++ {
					for _, a := range attributes {
						suite.Tests = append(suite.Tests, authz.Scenario{Name: "x", Principal: who, Action: action, AAL: level, Resource: authz.Resource{Ref: authz.Ref{Type: "docs.document", ID: "1"}, Attributes: a}})
					}
				}
			}
		}
		model, err := authz.UnmarshalModel(files.Model)
		if err != nil {
			t.Fatal(err)
		}
		set, problems := authz.Compile("docs", 1, model, policies)
		if len(problems) > 0 {
			t.Fatal(problems)
		}
		out, err := suite.Run(set)
		if err != nil {
			t.Fatal(err)
		}
		for i, o := range out {
			switch s := suite.Tests[i]; {
			case !o.Decision.Allowed:
			case s.Principal == "ben":
				strangers++
			case s.Resource.Attributes["confidential"] == true && s.AAL < 2:
				below++
			}
		}
		return strangers, below, set.Policies()[0].Everybody
	}
	if strangers, below, wide := ask(files.Policies); strangers+below > 0 || wide {
		t.Errorf("%d strangers and %d people without a second factor were let in; for everybody: %v", strangers, below, wide)
	}
	// In every language the example decides the same: a translation is only of what people read.
	for _, l := range i18n.Languages[1:] {
		raw, err := i18n.Console(l.Code)
		if err != nil {
			t.Fatal(err)
		}
		var texts map[string]string
		if err := json.Unmarshal(raw, &texts); err != nil || texts[example] == "" {
			t.Fatalf("%s has no example: %v", l.Code, err)
		}
		if strangers, below, wide := ask(texts[example]); strangers+below > 0 || wide {
			t.Errorf("%s: %d strangers and %d people without a second factor were let in; for everybody: %v", l.Code, strangers, below, wide)
		}
		for english, text := range texts {
			if !strings.Contains(english, "@id(") {
				continue
			}
			code := regexp.MustCompile(`(?m)@message\(".*"\)|//.*$`)
			if a, b := code.ReplaceAllString(english, ""), code.ReplaceAllString(text, ""); a != b {
				t.Errorf("%s changes more than what people read:\n%s", l.Code, text)
			}
		}
	}
	// The one from beta.1 fails this test, and is marked now when somebody writes it.
	beta1 := `@id("confidential-needs-second-factor") @obligation("require_aal 2") permit (principal, action, resource is document) when { resource has confidential && resource.confidential };`
	if strangers, _, wide := ask(beta1); strangers == 0 || !wide {
		t.Errorf("the test does not notice the old example: %d, %v", strangers, wide)
	}
}

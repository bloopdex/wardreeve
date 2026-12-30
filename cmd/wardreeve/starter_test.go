package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/internal/authz"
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
	found := regexp.MustCompile(`(?m)^  policies: '(.*)',$`).FindSubmatch(source)
	if found == nil {
		t.Fatal("the example of the console is not where it was")
	}
	files := starter("docs")
	if text := strings.ReplaceAll(string(found[1]), `\n`, "\n"); text != files.Policies {
		t.Errorf("the console and the command line start with different policies:\n%s\n%s", text, files.Policies)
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
	// The one from beta.1 fails this test, and is marked now when somebody writes it.
	beta1 := `@id("confidential-needs-second-factor") @obligation("require_aal 2") permit (principal, action, resource is document) when { resource has confidential && resource.confidential };`
	if strangers, _, wide := ask(beta1); strangers == 0 || !wide {
		t.Errorf("the test does not notice the old example: %d, %v", strangers, wide)
	}
}

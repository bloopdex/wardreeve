package main

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/internal/agent"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/server"
)

// The references are made from the program, and every document names only files and tests that exist.
func TestDocuments(t *testing.T) {
	const root = "../.."
	golden := func(file, text string) {
		t.Helper()
		path := filepath.Join(root, "docs", file)
		if os.Getenv("UPDATE_GOLDEN") != "" {
			os.WriteFile(path, []byte(text), 0o644)
		}
		if old, _ := os.ReadFile(path); strings.ReplaceAll(string(old), "\r\n", "\n") != text {
			t.Errorf("docs/%s is out of date; run the test with UPDATE_GOLDEN=1 and review the difference", file)
		}
	}
	var b strings.Builder
	b.WriteString("# Configuration reference\n\nMade from the program by `go test ./cmd/wardreeve -run TestDocuments`; `wardreeve config` prints the same.\nEverything is an environment variable. Each one also works with `_FILE` appended, naming a file that\nholds the value, for secrets that an orchestrator mounts. A setting that does not exist stops the\nstart, so a misspelled one cannot pass in silence.\n")
	table := func(title string, list []struct{ Name, Default, Help string }) {
		fmt.Fprintf(&b, "\n## %s\n\n| Variable | Default | Meaning |\n|---|---|---|\n", title)
		for _, s := range list {
			def := ""
			if s.Default != "" {
				def = "`" + s.Default + "`"
			}
			fmt.Fprintf(&b, "| `WARDREEVE_%s` | %s | %s |\n", s.Name, def, strings.ReplaceAll(s.Help, "|", "\\|"))
		}
	}
	table("Server", server.Settings)
	table("Agent", agent.Settings)
	b.WriteString("\nThe command line for people (`wardreeve login` and the commands after it) reads `WARDREEVE_ISSUER` and\n`WARDREEVE_API_TOKEN` if they are set, for scripts; otherwise it uses what `wardreeve login` stored.\n\nWhat a tenant decides for itself, such as password rules and session length, is in the console under\nSettings and in the API at `/api/v1/tenant`; see [security](security.md#what-a-tenant-decides).\n")
	golden("configuration.md", b.String())

	b.Reset()
	b.WriteString("# Command line reference\n\nMade from the program by `go test ./cmd/wardreeve -run TestDocuments`. One program, `wardreeve`, is the server,\nits administration, the agent, and a client for people and scripts.\n\n| Exit code | Meaning |\n|---|---|\n| 0 | Done |\n| 1 | Failed; the reason is on standard error |\n| 2 | Wrong use |\n| 3 | The answer is no: `check`, `policy test`, `audit verify`, `doctor` |\n")
	list := func(title string, names ...string) {
		fmt.Fprintf(&b, "\n## %s\n\n", title)
		for _, n := range names {
			fmt.Fprintf(&b, "**`%s`**  \n%s.\n\n", strings.TrimSpace("wardreeve "+n+" "+commands[n].args), strings.TrimSuffix(commands[n].help, "."))
		}
	}
	operator := []string{"serve", "agent", "setup", "migrate", "doctor", "healthcheck", "config", "genkey", "rekey", "restored", "tenant", "audit", "version"}
	people := []string{"login", "logout", "whoami", "api", "check", "relations", "policy"}
	list("For operators: read the server's settings", operator...)
	list("For people and scripts: talk to a server", people...)
	b.WriteString("`wardreeve login` uses the device flow: it prints an address and a code, and you allow it in the browser.\nScripts set `WARDREEVE_ISSUER` and `WARDREEVE_API_TOKEN` instead; make the token in the console under Account.\n\n`wardreeve policy` works on a directory with `" + modelFile + "`, `" + policyFile + "` and `" + scenariosFile + "`, so that a policy\nlives in version control and `wardreeve policy test` runs in your pipeline.\n")
	golden("cli.md", b.String())
	if all := slices.Sorted(maps.Keys(commands)); !slices.Equal(all, slices.Sorted(slices.Values(append(operator, people...)))) {
		t.Error("docs/cli.md does not name every command")
	}

	tests, documents := map[string]bool{}, map[string]string{}
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if d.IsDir() && slices.Contains([]string{".git", ".dev", "node_modules", "target", ".venv", "dist"}, d.Name()) {
			return filepath.SkipDir
		}
		if strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, ".md") {
			raw, _ := os.ReadFile(path)
			if strings.HasSuffix(path, ".md") {
				documents[path] = string(raw)
			}
			for _, m := range regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)\w+)`).FindAllStringSubmatch(string(raw), -1) {
				tests[m[1]] = true
			}
		}
		return nil
	})
	for path, text := range documents {
		for _, name := range regexp.MustCompile("`((?:Test|Fuzz)[A-Z]\\w+)`").FindAllStringSubmatch(text, -1) {
			if !tests[name[1]] {
				t.Errorf("%s names the test %s, which does not exist", path, name[1])
			}
		}
		for _, l := range regexp.MustCompile(`\]\(([^)\s]+)\)`).FindAllStringSubmatch(text, -1) {
			to, fragment, _ := strings.Cut(l[1], "#")
			if strings.Contains(to, ":") {
				continue
			}
			target := filepath.Join(filepath.Dir(path), to)
			if to == "" {
				target = path
			}
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s links to %s, which does not exist", path, l[1])
			} else if fragment != "" && strings.HasSuffix(target, ".md") && !slices.Contains(headings(documents[target]), fragment) {
				t.Errorf("%s links to %s, but there is no such heading", path, l[1])
			}
		}
	}
	if len(documents) < 10 || len(tests) < 50 {
		t.Error("the search found nearly nothing")
	}

	// The worked example of the authorization model.
	part := func(kind string) string {
		m := regexp.MustCompile("(?s)\n```" + kind + "\r?\n(.*?)\n```").FindStringSubmatch(documents[filepath.Join(root, "docs", "authorization-model.md")])
		if m == nil {
			t.Fatal("the authorization model has no example of the kind " + kind)
		}
		return m[1]
	}
	_, outcomes, problems := authz.Inspect("docs", 1, []byte(part("json model")), part("cedar"), []byte(part("json scenarios")))
	if len(problems) > 0 || len(outcomes) != 5 {
		t.Error("the example does not work: ", problems, outcomes)
	}
	for _, o := range outcomes {
		if !o.Passed {
			t.Errorf("example %q: %s", o.Name, o.Problem)
		}
	}
}

// headings lists the anchors that GitHub makes for the headings of a document.
func headings(text string) (out []string) {
	for _, h := range regexp.MustCompile(`(?m)^#+ (.*)$`).FindAllStringSubmatch(text, -1) {
		s := strings.ToLower(regexp.MustCompile(`\]\([^)]*\)`).ReplaceAllString(h[1], ""))
		out = append(out, strings.ReplaceAll(regexp.MustCompile(`[^\p{L}\p{N} _-]`).ReplaceAllString(s, ""), " ", "-"))
	}
	return out
}

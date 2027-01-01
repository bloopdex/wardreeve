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
	"github.com/bloopdex/wardreeve/internal/audit"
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
	b.WriteString("\nThe command line for people (`wardreeve login` and the commands after it) reads `WARDREEVE_ISSUER` and\n`WARDREEVE_API_TOKEN` if they are set, for scripts; otherwise it uses what `wardreeve login` stored.\n\nWhat a tenant decides for itself, such as password rules and session length, is in the console under\nSigning in and Organization, and in the API at `/api/v1/tenant`; see [security](../security/README.md#what-a-tenant-decides).\n")
	golden("deployment/configuration.md", b.String())

	b.Reset()
	b.WriteString("# Command line reference\n\nMade from the program by `go test ./cmd/wardreeve -run TestDocuments`. One program, `wardreeve`, is the server,\nits administration, the agent, and a client for people and scripts.\n\n| Exit code | Meaning |\n|---|---|\n| 0 | Done |\n| 1 | Failed; the reason is on standard error |\n| 2 | Wrong use |\n| 3 | The answer is no: `check`, `policy test`, `audit verify`, `doctor` |\n")
	list := func(title string, names ...string) {
		fmt.Fprintf(&b, "\n## %s\n\n", title)
		for _, n := range names {
			fmt.Fprintf(&b, "**`%s`**  \n%s.\n\n", strings.TrimSpace("wardreeve "+n+" "+commands[n].args), strings.TrimSuffix(commands[n].help, "."))
		}
	}
	operator := []string{"serve", "agent", "setup", "migrate", "doctor", "diagnostics", "backup", "restore", "restored", "healthcheck", "config", "genkey", "rekey", "tenant", "version", "completion"}
	people := []string{"login", "logout", "whoami", "init", "app", "client", "user", "role", "permission", "session", "token", "audit", "check", "relations", "policy", "state", "api"}
	list("For operators: read the server's settings", operator...)
	list("For people and scripts: talk to a server", people...)
	b.WriteString("`wardreeve login` uses the device flow: it prints an address and a code, and you allow it in the browser.\nScripts set `WARDREEVE_ISSUER` and `WARDREEVE_API_TOKEN` instead; make the token in the console under Account.\n\n`wardreeve policy` works on a directory with `" + modelFile + "`, `" + policyFile + "` and `" + scenariosFile + "`, so that a policy\nlives in version control and `wardreeve policy test` runs in your pipeline.\n")
	golden("cli/reference.md", b.String())
	if all := slices.Sorted(maps.Keys(commands)); !slices.Equal(all, slices.Sorted(slices.Values(append(operator, people...)))) {
		t.Error("docs/cli/reference.md does not name every command")
	}

	b.Reset()
	b.WriteString("# Events\n\nMade from the program by `go test ./cmd/wardreeve -run TestDocuments`. Everything that the audit log records and a [webhook](webhooks.md) can tell. A server says the same at\n`GET /api/v1/events`, with an example of each. **!** marks what is worth looking at: a refusal, or a change to who can do what.\n")
	category := ""
	for _, k := range audit.Catalog() {
		if k.Category != category {
			category = k.Category
			fmt.Fprintf(&b, "\n## %s\n\n| Event | What | When |\n|---|---|---|\n", category)
		}
		fmt.Fprintf(&b, "| `%s` | %s%s | %s |\n", k.Type, k.Name, map[bool]string{true: " **!**"}[k.Sensitive], k.When)
	}
	golden("api/events.md", b.String())

	b.Reset()
	b.WriteString("# Permissions\n\nMade from the program by `go test ./cmd/wardreeve -run TestDocuments`. What a [role](roles.md) can hold of Wardreeve's own; applications add theirs with the actions of their models.\nA server lists both at `GET /api/v1/permissions/catalog`. **!** marks what can widen somebody's access, expose data or lock people out.\n")
	category = ""
	for _, p := range authz.Permissions() {
		if p.Category != category {
			category = p.Category
			fmt.Fprintf(&b, "\n## %s\n\n| Permission | In words | What it allows | Given for |\n|---|---|---|---|\n", category)
		}
		where := map[string]string{"tenant": "the organization", "application": "one application", "group": "one group"}
		places := []string{}
		for _, s := range p.Scopes {
			places = append(places, where[s])
		}
		fmt.Fprintf(&b, "| `%s` | %s%s | %s | %s |\n", p.ID, p.Name, map[bool]string{true: " **!**"}[p.Sensitive], strings.TrimSpace(strings.TrimSuffix(p.Description, ".")+". "+p.Constraint), strings.Join(places, ", or "))
	}
	golden("authorization/permissions.md", b.String())

	tests, documents, linked := map[string]bool{}, map[string]string{}, []string{}
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if d.IsDir() && slices.Contains([]string{".git", ".dev", "node_modules", "target", ".venv", "dist", "vendor"}, d.Name()) {
			return filepath.SkipDir
		}
		if strings.HasSuffix(path, ".tsx") { // the console links to documents too
			raw, _ := os.ReadFile(path)
			for _, m := range regexp.MustCompile(`docs \+ '([^']+)'`).FindAllStringSubmatch(string(raw), -1) {
				linked = append(linked, m[1])
			}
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
	for _, l := range linked {
		to, fragment, _ := strings.Cut(l, "#")
		if text, ok := documents[filepath.Join(root, "docs", filepath.FromSlash(to))]; !ok || fragment != "" && !slices.Contains(headings(text), fragment) {
			t.Errorf("the console links to docs/%s, which does not exist", l)
		}
	}
	if len(linked) < 3 {
		t.Error("the links of the console were not found: ", linked)
	}
	for path, text := range documents {
		if !strings.Contains(filepath.ToSlash(path), "/docs/adr/") && !strings.Contains(filepath.ToSlash(path), "/docs/project/") {
			commandsExist(t, path, text)
			quotesTestedCode(t, path, text)
		}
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
		m := regexp.MustCompile("(?s)\n```" + kind + "\r?\n(.*?)\n```").FindStringSubmatch(documents[filepath.Join(root, "docs", "authorization", "README.md")])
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

// commandsExist checks every wardreeve command in the examples against the table of commands.
func commandsExist(t *testing.T, path, text string) {
	for _, block := range regexp.MustCompile("(?s)\n\\s*```(?:sh|powershell)\r?\n(.*?)```").FindAllStringSubmatch(text, -1) {
		lines := regexp.MustCompile(`\\\r?\n\s*`).ReplaceAllString(block[1], " ")
		for _, m := range regexp.MustCompile(`(?m)(?:^|[ $(]|/)wardreeve ([a-z]+)([^|\n#>;)&]*)`).FindAllStringSubmatch(lines, -1) {
			c, ok := commands[m[1]]
			if !ok {
				t.Errorf("%s: there is no command %q", path, strings.TrimSpace(m[0]))
				continue
			}
			words := strings.Fields(m[2])
			if len(words) > 0 && regexp.MustCompile(`^[a-z]`).MatchString(c.args) && !slices.Contains(complete([]string{m[1], ""}), words[0]) {
				t.Errorf("%s: %q: there is no %q", path, strings.TrimSpace(m[0]), words[0])
			}
			for _, w := range words {
				if o, _, _ := strings.Cut(w, "="); strings.HasPrefix(o, "--") && !slices.Contains(optionWords.FindAllString(c.args, -1), o) {
					t.Errorf("%s: %q: there is no option %s", path, strings.TrimSpace(m[0]), o)
				}
			}
		}
	}
}

// quotesTestedCode checks blocks that begin with ```language file: every line stands in that file, in this
// order, and the file is run by TestExamples.
func quotesTestedCode(t *testing.T, path, text string) {
	for _, m := range regexp.MustCompile("(?s)\n```[a-z]+ ([\\w.-]+/[\\w./-]+)\r?\n(.*?)```").FindAllStringSubmatch(text, -1) {
		raw, err := os.ReadFile(filepath.Join("../..", m[1]))
		if err != nil {
			t.Errorf("%s quotes %s: %v", path, m[1], err)
			continue
		}
		rest := string(raw)
		for line := range strings.Lines(m[2]) {
			if line = strings.TrimSpace(line); line == "" {
				continue
			}
			i := strings.Index(rest, line)
			if i < 0 {
				t.Errorf("%s: %s does not say, or not in this order: %s", path, m[1], line)
				break
			}
			rest = rest[i+len(line):]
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

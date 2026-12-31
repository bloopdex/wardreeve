package i18n_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/bloopdex/wardreeve/internal/mail"
	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
)

// Where a text comes from, by the text.
type found map[string]string

func (f found) add(text, where string) {
	if text = strings.TrimSpace(text); len(strings.Trim(holes.ReplaceAllString(text, ""), ` ".:,()`)) < 2 || strings.HasPrefix(text, "id, slug") { // nothing to translate, or SQL
		return
	}
	if f[text] == "" {
		f[text] = where
	}
}

// template reads a JavaScript template literal that begins behind its backtick: values become {0}, {1}.
func template(s string) (key string, end int, ok bool) {
	var b strings.Builder
	n := 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			b.WriteByte(map[byte]byte{'n': '\n', 't': '\t'}[s[i]] | s[i]*boolByte(s[i] != 'n' && s[i] != 't'))
		case s[i] == '`':
			return b.String(), i + 1, true
		case strings.HasPrefix(s[i:], "${"):
			j, ok := skip(s[i+2:], '}')
			if !ok {
				return "", 0, false
			}
			fmt.Fprintf(&b, "{%d}", n)
			n++
			i += 1 + j
		default:
			b.WriteByte(s[i])
		}
	}
	return "", 0, false
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// skip finds what closes an expression, or the comma that ends an argument. It returns the place behind it.
func skip(s string, until byte) (int, bool) {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case depth == 0 && c == until:
			return i + 1, true
		case c == '(' || c == '{' || c == '[':
			depth++
		case c == ')' || c == '}' || c == ']':
			depth--
		case c == '`':
			_, n, ok := template(s[i+1:])
			if !ok {
				return 0, false
			}
			i += n
		case c == '\'' || c == '"':
			for i++; i < len(s) && s[i] != c && s[i] != '\n'; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		}
	}
	return 0, false
}

var (
	marked  = regexp.MustCompile("\\btr`")
	counted = regexp.MustCompile(`\btrn\(`)
	literal = regexp.MustCompile(`^\s*'((?:[^'\\]|\\.)*)'\s*[,)]`)
)

// console finds the texts of the console and the account page.
func console(t *testing.T) found {
	f := found{}
	names, _ := filepath.Glob("../../console/src/*.ts*")
	for _, name := range names {
		if base := filepath.Base(name); base == "i18n.ts" || base == "schema.ts" || strings.HasSuffix(base, ".test.ts") {
			continue
		}
		s := read(t, name)
		at := func(i int) string { return fmt.Sprintf("%s:%d", filepath.Base(name), 1+strings.Count(s[:i], "\n")) }
		for _, m := range marked.FindAllStringIndex(s, -1) {
			key, _, ok := template(s[m[1]:])
			if !ok {
				t.Fatalf("%s cannot be read", at(m[0]))
			}
			if strings.Trim(key, "{}0123456789 ") == "" {
				t.Errorf("%s: %q has nothing to translate", at(m[0]), key)
			}
			f.add(key, at(m[0]))
		}
		for _, m := range counted.FindAllStringIndex(s, -1) {
			i, ok := skip(s[m[1]:], ',')
			rest := s[m[1]+i:]
			one := literal.FindStringSubmatch(rest)
			if !ok || one == nil {
				t.Fatalf("%s: the forms of a number must be plain strings", at(m[0]))
			}
			other := literal.FindStringSubmatch(rest[len(one[0]):])
			if other == nil {
				t.Fatalf("%s: the forms of a number must be plain strings", at(m[0]))
			}
			f.add(i18n.Plural(one[1], other[1]), at(m[0]))
		}
	}
	return f
}

func read(t *testing.T, name string) string {
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r", "")
}

var (
	inPage  = regexp.MustCompile(`\b[ts] "((?:[^"\\]|\\.)*)"`)
	nInPage = regexp.MustCompile(`\bn \S+ "([^"]*)" "([^"]*)"`)
	verb    = regexp.MustCompile(`%(\[\d+\])?[-+#0]*[0-9.]*([a-zA-Z%])`)
)

// Those functions make a sentence for people out of their arguments.
var speaks = map[string]bool{"problem": true, "bad": true, "invalid": true, "refuse": true, "Notify": true, "Problem": true, "Say": true, "with": true, "T": true, "troubled": true, "scimBad": false}

// Those packages have messages that people read. What only operators see stays English.
var packages = []string{"api", "authn", "authz", "directory", "federation", "governance", "mail", "oauth", "tenant", "web", "db", "ops"}

// The protocol's errors are for programs, but these files have some that a person sees in the browser.
var shown = []string{"authorize.go", "device.go", "logout.go"}

// textOf reads an expression that makes a string: values become {0}, {1}.
func textOf(e ast.Expr, n *int) (string, bool) {
	hole := func() string { *n++; return fmt.Sprintf("{%d}", *n-1) }
	switch e := e.(type) {
	case *ast.BasicLit:
		s, err := strconv.Unquote(e.Value)
		return s, err == nil && e.Kind == token.STRING
	case *ast.BinaryExpr:
		a, x := textOf(e.X, n)
		if !x {
			a = hole()
		}
		b, y := textOf(e.Y, n)
		if !y {
			b = hole()
		}
		return a + b, e.Op == token.ADD && (x || y)
	case *ast.ParenExpr:
		return textOf(e.X, n)
	case *ast.CallExpr:
		if nameOf(e.Fun) == "clip" {
			return textOf(e.Args[0], n)
		}
		if nameOf(e.Fun) == "Sprintf" && len(e.Args) > 0 {
			s, ok := textOf(e.Args[0], n)
			return format(s), ok
		}
	}
	return "", false
}

func format(s string) string {
	n := 0
	return verb.ReplaceAllStringFunc(s, func(v string) string {
		switch v[len(v)-1] {
		case '%':
			return "%"
		case 'q':
			n++
			return fmt.Sprintf(`"{%d}"`, n-1)
		}
		n++
		return fmt.Sprintf("{%d}", n-1)
	})
}

func nameOf(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	}
	return ""
}

// server finds what pages, mails and errors say.
func server(t *testing.T) found {
	f := found{}
	page := read(t, "../web/pages.html")
	for _, m := range inPage.FindAllStringSubmatch(page, -1) {
		f.add(m[1], "pages.html")
	}
	for _, m := range nInPage.FindAllStringSubmatch(page, -1) {
		f.add(i18n.Plural(m[1], m[2]), "pages.html")
	}
	for _, m := range mail.Usual() {
		f.add(m.Title, "mail.go")
		f.add(m.Subject, "mail.go")
		f.add(m.Body, "mail.go")
	}
	for _, k := range audit.Catalog() {
		f.add(k.Name, "audit/catalog.go")
		f.add(k.Category, "audit/catalog.go")
		f.add(k.When, "audit/catalog.go")
	}
	for _, p := range authz.Permissions() {
		for _, s := range []string{p.Name, p.Description, p.Category, p.Resource, p.Constraint} {
			f.add(s, "authz/catalog.go")
		}
	}
	for _, r := range authz.BuiltinRoles {
		f.add(r.Description, "authz/roles.go")
	}
	for _, o := range federation.Offers {
		if o.Key == "oidc" || o.Key == "ldap" { // the others are names of companies
			f.add(o.Name, "federation/catalog.go")
		}
		f.add(o.Description, "federation/catalog.go")
		f.add(o.Note, "federation/catalog.go")
		for _, s := range o.Steps {
			f.add(s, "federation/catalog.go")
		}
		for _, x := range o.Fields {
			f.add(x.Label, "federation/catalog.go")
			f.add(x.Help, "federation/catalog.go")
		}
	}
	for _, u := range i18n.Units {
		f.add(i18n.Plural(u[0], u[1]), "i18n.go")
	}
	for _, s := range []string{"users", "applications", "relationships"} {
		f.add(s, "db.go")
	}
	for _, s := range []string{"Accept the client ID and secret", "Accept the client ID and key"} { // in a variable there
		f.add(s, "federation/try.go")
	}
	set := token.NewFileSet()
	for _, p := range packages {
		names, _ := filepath.Glob("../" + p + "/*.go")
		for _, name := range names {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(set, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			take := func(e ast.Expr) {
				n := 0
				s, ok := textOf(e, &n)
				if !ok || !strings.Contains(s, " ") {
					return
				}
				f.add(s, fmt.Sprintf("%s/%s:%d", p, filepath.Base(name), set.Position(e.Pos()).Line))
			}
			ast.Inspect(file, func(x ast.Node) bool {
				switch x := x.(type) {
				case *ast.CallExpr:
					name := nameOf(x.Fun)
					formats := name == "bad" || name == "invalid"
					if name == "fail" && p == "oauth" && len(x.Args) == 2 && slices.Contains(shown, filepath.Base(set.Position(x.Pos()).Filename)) || name == "New" && len(x.Args) == 1 && strings.Contains("authn authz governance", p) {
						take(x.Args[len(x.Args)-1])
					}
					if !speaks[name] {
						break
					}
					for _, a := range x.Args {
						if formats {
							if n := 0; true {
								if s, ok := textOf(a, &n); ok && strings.Contains(s, " ") {
									f.add(format(s), fmt.Sprintf("%s:%d", p, set.Position(a.Pos()).Line))
								}
							}
							break // the others are values
						}
						take(a)
					}
				case *ast.CompositeLit:
					for i, e := range x.Elts {
						if kv, ok := e.(*ast.KeyValueExpr); ok {
							if k, ok := kv.Key.(*ast.BasicLit); ok && k.Value == `"Text"` { // what a letter says
								take(kv.Value)
							}
							if k := nameOf(kv.Key); k == "Msg" || k == "Message" || k == "Detail" || p == "web" && (k == "Title" || k == "Error" || k == "Notice") {
								take(kv.Value)
							}
						} else if n := nameOf(x.Type); i == 0 && n == "Invalid" || n == "Trial" || n == "Finding" || n == "" && p == "federation" {
							take(e)
						}
					}
				case *ast.FuncDecl: // what an error of its own type says
					if x.Body != nil && (x.Name.Name == "Error" || x.Name.Name == "what") {
						ast.Inspect(x.Body, func(x ast.Node) bool {
							if r, ok := x.(*ast.ReturnStmt); ok && len(r.Results) == 1 {
								take(r.Results[0])
							}
							return true
						})
					}
				case *ast.ValueSpec:
					if p == "federation" && len(x.Values) == 1 {
						take(x.Values[0])
					}
				case *ast.AssignStmt:
					for i, l := range x.Lhs {
						if k := nameOf(l); p == "web" && len(x.Rhs) == len(x.Lhs) && (k == "Title" || k == "Error" || k == "Notice") {
							take(x.Rhs[i])
						}
					}
				case *ast.ReturnStmt:
					if p == "web" && len(x.Results) == 2 { // explain
						take(x.Results[1])
					}
				case *ast.IndexExpr: // map[string]string{…}[x]
					if m, ok := x.X.(*ast.CompositeLit); ok && p == "web" {
						for _, e := range m.Elts {
							take(e.(*ast.KeyValueExpr).Value)
						}
					}
				}
				return true
			})
		}
	}
	return f
}

var holes = regexp.MustCompile(`\{\d+\}`)

// check compares a translation with its text: the same values, and all forms of a number that the language has.
func check(lang, key, text string) error {
	have := func(s string) []string {
		l := holes.FindAllString(s, -1)
		slices.Sort(l)
		return slices.Compact(l)
	}
	if strings.HasPrefix(key, "{n, plural,") {
		if !strings.HasPrefix(text, "{n, plural, ") || !strings.HasSuffix(text, "}}") {
			return fmt.Errorf("is not a plural")
		}
		forms := map[string]string{}
		for _, m := range regexp.MustCompile(`(=?\w+) \{((?:[^{}]|\{\d+\})*)\}`).FindAllStringSubmatch(text, -1) {
			forms[m[1]] = m[2]
		}
		tag, names := language.MustParse(lang), map[plural.Form]string{plural.Zero: "zero", plural.One: "one", plural.Two: "two", plural.Few: "few", plural.Many: "many", plural.Other: "other"}
		for n := range 201 {
			if w := names[plural.Cardinal.MatchPlural(tag, n, 0, 0, 0, 0)]; forms[w] == "" {
				return fmt.Errorf("has no form %q, which %d needs", w, n)
			}
		}
		if !slices.Equal(have(key), have(forms["other"])) {
			return fmt.Errorf("has other values")
		}
		return nil
	}
	if !slices.Equal(have(key), have(text)) {
		return fmt.Errorf("has other values: %v instead of %v", have(text), have(key))
	}
	named := regexp.MustCompile(`\{[a-z_]+\}`)
	a, b := named.FindAllString(key, -1), named.FindAllString(text, -1)
	slices.Sort(a)
	slices.Sort(b)
	if !slices.Equal(a, b) {
		return fmt.Errorf("has other values: %v instead of %v", b, a)
	}
	for _, r := range "\u202a\u202b\u202d\u202e" {
		if strings.ContainsRune(text, r) {
			return fmt.Errorf("overrides the direction of letters")
		}
	}
	return nil
}

// Every text exists in every language, says the same values, and none is left from before. With UPDATE_TEXTS=1 the
// files get what is missing, empty, and lose what nobody says any more.
func TestTexts(t *testing.T) {
	for kind, f := range map[string]found{"": server(t), ".console": console(t)} {
		t.Logf("%d texts in %q", len(f), kind)
		for _, l := range i18n.Languages {
			if l.Code == "en" {
				continue
			}
			file := "texts/" + l.Code + kind + ".json"
			said := map[string]string{}
			if err := json.Unmarshal([]byte(read(t, file)), &said); err != nil {
				t.Fatal(file, err)
			}
			if os.Getenv("UPDATE_TEXTS") != "" {
				now := map[string]string{}
				for k := range f {
					now[k] = said[k]
				}
				said = now
				var b bytes.Buffer
				e := json.NewEncoder(&b)
				e.SetEscapeHTML(false)
				e.SetIndent("", " ")
				e.Encode(now)
				if err := os.WriteFile(file, b.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			missing := 0
			for _, k := range slices.Sorted(maps.Keys(f)) {
				if said[k] == "" {
					if missing++; missing <= 10 {
						t.Errorf("%s: %q is missing (%s)", file, k, f[k])
					}
				} else if err := check(l.Code, k, said[k]); err != nil {
					t.Errorf("%s: %q %v (%s)", file, k, err, f[k])
				}
			}
			if missing > 10 {
				t.Errorf("%s: %d more are missing", file, missing-10)
			}
			for k := range said {
				if f[k] == "" {
					t.Errorf("%s: nobody says %q any more", file, k)
				}
			}
		}
	}
}

func TestMatch(t *testing.T) {
	for _, c := range []struct {
		wanted  string
		offered []string
		want    string
	}{
		{"fr-CA,fr;q=0.8,en;q=0.5", nil, "fr"},
		{"pt-PT", nil, "pt"},
		{"es-419", nil, "es"},
		{"nl, de;q=0.5", nil, "de"},
		{"ko", nil, ""},
		{"eu", nil, "es"}, // what most of them read too, by the data of Unicode
		{"fr", []string{"en", "de"}, ""},
		{"fr, de;q=0.1", []string{"en", "de"}, "de"},
		{"ja en", nil, "ja"}, // ui_locales has spaces
		{"x_%!, ar", nil, "ar"},
		{"en;q=0.1, ar;q=0.9", nil, "ar"},
		{"*", nil, ""},
		{"", nil, ""},
		{strings.Repeat("xx-", 5000), nil, ""},
		{"ja," + strings.Repeat("de-DE,", 5000), nil, "ja"},
	} {
		if got := i18n.Match(c.wanted, c.offered); got != c.want {
			t.Errorf("%.40q of %v: %q, not %q", c.wanted, c.offered, got, c.want)
		}
	}
}

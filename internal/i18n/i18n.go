// Package i18n says things in the language of whoever reads them. The English text is the name of a text:
// what is not translated stays English and never becomes a code. docs/adr/049 explains the choices, and
// docs/languages.md how to add a language.
package i18n

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
)

//go:embed texts
var files embed.FS

// Language is one that Wardreeve speaks.
type Language struct {
	Code     string `json:"code"`
	Name     string `json:"name"` // in itself
	Dir      string `json:"dir"`
	Reviewed bool   `json:"reviewed"` // the original, or checked by somebody who speaks it; the others are what a machine translated
}

// Languages are all there are. English comes first: it is what the others are made from.
var Languages = []Language{
	{"en", "English", "ltr", true}, {"ar", "العربية", "rtl", false}, {"de", "Deutsch", "ltr", false}, {"es", "Español", "ltr", false},
	{"fr", "Français", "ltr", false}, {"ja", "日本語", "ltr", false}, {"pt", "Português", "ltr", false},
}

// Units are what a span of time is counted in, one and several.
var Units = [][2]string{{"# second", "# seconds"}, {"# minute", "# minutes"}, {"# hour", "# hours"}, {"# day", "# days"}}

// span says something like "3 days", in which other languages have more forms than two.
func span(lang, s string) (string, bool) {
	count, word, _ := strings.Cut(s, " ")
	n, err := strconv.Atoi(count)
	for _, u := range Units {
		if err == nil && (u[0] == "# "+word || u[1] == "# "+word) {
			return N(lang, n, u[0], u[1]), true
		}
	}
	return s, false
}

type texts struct {
	tag      language.Tag
	rtl      bool
	said     map[string]string
	patterns []pattern
}

// pattern recognizes a text with values in it. Those with the most words of their own come first.
type pattern struct {
	re    *regexp.Regexp
	head  string
	order []int
	to    string
	words int
}

var all = load()

func load() map[string]*texts {
	out := map[string]*texts{}
	for _, l := range Languages {
		t := &texts{tag: language.MustParse(l.Code), rtl: l.Dir == "rtl", said: map[string]string{}}
		if l.Code != "en" {
			raw, err := files.ReadFile("texts/" + l.Code + ".json")
			if err == nil {
				err = json.Unmarshal(raw, &t.said)
			}
			if err != nil {
				panic("texts of " + l.Code + ": " + err.Error())
			}
		}
		for k, v := range t.said {
			if p, ok := patternOf(k, v); ok {
				t.patterns = append(t.patterns, p)
			}
		}
		slices.SortFunc(t.patterns, func(a, b pattern) int {
			if a.words != b.words {
				return b.words - a.words
			}
			return strings.Compare(a.re.String(), b.re.String())
		})
		out[l.Code] = t
	}
	return out
}

var hole = regexp.MustCompile(`\{(\d+)\}`)

func patternOf(key, to string) (p pattern, ok bool) {
	at := hole.FindAllStringSubmatchIndex(key, -1)
	if at == nil || strings.HasPrefix(key, "{n, plural") {
		return p, false
	}
	p.to, p.head = to, key[:at[0][0]]
	var re strings.Builder
	re.WriteString(`(?s)^`)
	last := 0
	for _, m := range at {
		re.WriteString(regexp.QuoteMeta(key[last:m[0]]) + "(.*)")
		p.words += m[0] - last
		n, _ := strconv.Atoi(key[m[2]:m[3]])
		p.order = append(p.order, n)
		last = m[1]
	}
	re.WriteString(regexp.QuoteMeta(key[last:]) + "$")
	p.words += len(key) - last
	p.re = regexp.MustCompile(re.String())
	return p, p.words >= 4 // something like "{0}: {1}" says nothing
}

// Known reports whether there is such a language.
func Known(code string) bool { return all[code] != nil }

// Of describes a language; an unknown one is English.
func Of(code string) Language {
	if i := slices.IndexFunc(Languages, func(l Language) bool { return l.Code == code }); i > 0 {
		return Languages[i]
	}
	return Languages[0]
}

// Console returns the texts of the console and the account page, as JSON.
func Console(code string) ([]byte, error) {
	if !Known(code) || code == "en" {
		return nil, fmt.Errorf("no texts for %q", code)
	}
	return files.ReadFile("texts/" + code + ".console.json")
}

// Files are all texts, for the fingerprint of what browsers keep.
func Files() embed.FS { return files }

var matchers sync.Map

type matcher struct {
	of    language.Matcher
	codes []string
}

// Match picks the best of the offered languages (none: all) for what somebody reads: a header Accept-Language,
// or a list of tags with spaces between them, the best first. It is empty if none of them fits.
func Match(wanted string, offered []string) string {
	if len(wanted) > 200 {
		wanted = wanted[:200]
		wanted = wanted[:max(strings.LastIndexAny(wanted, ", "), 0)]
	}
	if !strings.Contains(wanted, ",") {
		wanted = strings.Join(strings.Fields(wanted), ",")
	}
	items := slices.DeleteFunc(strings.Split(wanted, ","), func(one string) bool { // what is wrong or unknown is no reason to ignore the rest
		_, _, err := language.ParseAcceptLanguage(one)
		return err != nil
	})
	want, _, err := language.ParseAcceptLanguage(strings.Join(items, ","))
	if err != nil || len(want) == 0 {
		return ""
	}
	offered = Offered(offered)
	key := strings.Join(offered, " ")
	m, ok := matchers.Load(key)
	if !ok {
		var tags []language.Tag
		for _, c := range offered {
			tags = append(tags, all[c].tag)
		}
		m, _ = matchers.LoadOrStore(key, matcher{language.NewMatcher(tags), offered})
	}
	_, i, sure := m.(matcher).of.Match(want...)
	if sure == language.No {
		return ""
	}
	return m.(matcher).codes[i]
}

// Offered are the codes of those languages that are named and exist, or of all.
func Offered(codes []string) (out []string) {
	for _, l := range Languages {
		if len(codes) == 0 || slices.Contains(codes, l.Code) {
			out = append(out, l.Code)
		}
	}
	if out == nil {
		out = []string{"en"}
	}
	return out
}

type key struct{}

// With puts the language of whoever asks into the context.
func With(ctx context.Context, lang string) context.Context {
	return context.WithValue(ctx, key{}, lang)
}

// From is the language in the context, or "" if nobody said.
func From(ctx context.Context) string { s, _ := ctx.Value(key{}).(string); return s }

const from, until = "\u2068", "\u2069" // a value between them keeps its own direction

func find(lang, english string) (string, bool) {
	if t := all[lang]; t != nil {
		if s := t.said[english]; s != "" {
			return s, true
		}
	}
	return english, false
}

func put(lang, text string, value func(int) (string, bool)) string {
	rtl := all[lang] != nil && all[lang].rtl
	return hole.ReplaceAllStringFunc(text, func(h string) string {
		n, _ := strconv.Atoi(h[1 : len(h)-1])
		v, ok := value(n)
		if !ok {
			return h
		}
		if rtl && v != "" {
			return from + v + until
		}
		return v
	})
}

// T says an English text in a language. {0}, {1} and so on stand for values.
func T(lang, english string, args ...any) string {
	s, _ := find(lang, english)
	return put(lang, s, func(n int) (string, bool) {
		if n >= len(args) {
			return "", false
		}
		return fmt.Sprint(args[n]), true
	})
}

// HTML is T for a page: text is escaped, and what is HTML already stays.
func HTML(lang, english string, args ...any) template.HTML {
	s, _ := find(lang, english)
	return template.HTML(hole.ReplaceAllStringFunc(html.EscapeString(s), func(h string) string {
		n, _ := strconv.Atoi(h[1 : len(h)-1])
		if n >= len(args) {
			return h
		}
		if x, ok := args[n].(template.HTML); ok {
			return string(x)
		}
		return "<bdi>" + html.EscapeString(fmt.Sprint(args[n])) + "</bdi>"
	}))
}

// Say finds the text that a finished English sentence was made from, such as the message of an error, and says it in
// another language. Errors are made far from whoever reads them, and logs want them in English; so they are translated
// where they are shown. A sentence that is not known stays as it is.
func Say(lang, sentence string) string {
	t := all[lang]
	if t == nil || len(t.said) == 0 {
		return sentence
	}
	if s, ok := find(lang, sentence); ok {
		return s
	}
	if s, ok := span(lang, sentence); ok {
		return s
	}
	if len(sentence) > 2000 {
		return sentence
	}
	for _, p := range t.patterns {
		if !strings.HasPrefix(sentence, p.head) {
			continue
		}
		if m := p.re.FindStringSubmatch(sentence); m != nil {
			return put(lang, p.to, func(n int) (string, bool) {
				i := slices.Index(p.order, n)
				if i < 0 {
					return "", false
				}
				if s, ok := span(lang, m[i+1]); ok {
					return s, true
				}
				s, _ := find(lang, m[i+1])
				return s, true
			})
		}
	}
	return sentence
}

var form = regexp.MustCompile(`(=?\w+) \{((?:[^{}]|\{\d+\})*)\}`)

// N says a text with a number in it, which is written #. The texts of other languages have as many forms as the
// language needs, in the notation of ICU: {n, plural, one {# day} other {# days}}.
func N(lang string, n int, one, other string, args ...any) string {
	if !Known(lang) {
		lang = "en"
	}
	s, _ := find(lang, Plural(one, other))
	forms := map[string]string{}
	for _, m := range form.FindAllStringSubmatch(s, -1) {
		forms[m[1]] = m[2]
	}
	i := n
	if i < 0 {
		i = -i
	}
	names := map[plural.Form]string{plural.Zero: "zero", plural.One: "one", plural.Two: "two", plural.Few: "few", plural.Many: "many", plural.Other: "other"}
	text, ok := forms["="+strconv.Itoa(n)]
	if !ok {
		text, ok = forms[names[plural.Cardinal.MatchPlural(all[lang].tag, i, 0, 0, 0, 0)]]
	}
	if !ok {
		text = forms["other"]
	}
	return put(lang, strings.ReplaceAll(text, "#", strconv.Itoa(n)), func(k int) (string, bool) {
		if k >= len(args) {
			return "", false
		}
		return fmt.Sprint(args[k]), true
	})
}

// Plural is the name of a text with a number in it.
func Plural(one, other string) string {
	return "{n, plural, one {" + one + "} other {" + other + "}}"
}

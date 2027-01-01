package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/chromedp"
	"github.com/jackc/pgx/v5"
)

// received waits for the next message to an address, and returns its subject and text as people see them.
func (i *installation) received(to string) (subject, body string) {
	i.Helper()
	for range 200 {
		files, _ := filepath.Glob(filepath.Join(i.mail, "*.txt"))
		for _, f := range files {
			b, _ := os.ReadFile(f)
			m, err := mail.ReadMessage(strings.NewReader(string(b)))
			if err != nil || !strings.Contains(m.Header.Get("To"), to) {
				continue
			}
			os.Remove(f)
			var r io.Reader = m.Body
			if m.Header.Get("Content-Transfer-Encoding") == "quoted-printable" {
				r = quotedprintable.NewReader(m.Body)
			}
			text, err := io.ReadAll(r)
			if err != nil {
				i.Fatal(err)
			}
			subject, err = new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
			if err != nil {
				i.Fatal(err)
			}
			return subject, strings.ReplaceAll(string(text), "\r\n", "\n")
		}
		time.Sleep(50 * time.Millisecond)
	}
	i.Fatalf("no message for %s arrived", to)
	return
}

// reads makes a browser ask for languages.
type reads struct {
	http.RoundTripper
	lang string
}

func (l *reads) RoundTrip(r *http.Request) (*http.Response, error) {
	if l.lang != "" {
		r.Header.Set("Accept-Language", l.lang)
	}
	return l.RoundTripper.RoundTrip(r)
}

func (p *person) reads(lang string) *person {
	p.http.Transport = &reads{p.http.Transport, lang}
	return p
}

// in checks the language of the page.
func (p *person) in(lang string) *person {
	p.Helper()
	if want := fmt.Sprintf(`<html lang="%s" dir="%s"`, lang, i18n.Of(lang).Dir); !strings.Contains(p.page, want) || p.head.Get("Content-Language") != lang {
		p.Fatalf("%s is not in %s but in %q: %.300s", p.at, lang, p.head.Get("Content-Language"), p.page)
	}
	return p
}

// speak uses the form at the foot of a page.
func (p *person) speak(lang string) *person {
	p.Helper()
	return p.submit(`class="languages"`, "language", lang).in(lang)
}

// Whoever signs in reads the pages, the mail and the reasons in their language, and may change it at any moment without
// losing what was begun.
func TestLanguages(t *testing.T) {
	i, olga := started(t)
	set := func(s m) { t.Helper(); olga.do("acme", "PATCH", "/api/v1/tenant", m{"settings": s}, nil) }
	set(m{"login": m{"email_code": true, "sign_up": true, "mfa": "optional"}})
	say := i18n.T
	titled := func(lang, subject string) string {
		name := "Acme"
		if i18n.Of(lang).Dir == "rtl" {
			name = "\u2068Acme\u2069"
		}
		return strings.ReplaceAll(say(lang, subject), "{organization}", name)
	}
	const secret = "correct horse battery"

	// Everybody who arrives with a browser in one of the languages goes through registration, a wrong password, a code by
	// mail and recovery in it.
	for _, l := range i18n.Languages {
		t.Run(l.Code, func(t *testing.T) {
			defer func(whole *testing.T) { i.T = whole }(i.T)
			i.T = t
			name, address := "reader-"+l.Code, "reader-"+l.Code+"@example.com"
			p := i.person().reads(l.Code + "-ZZ,xx;q=0.4")
			p.open("/t/acme/signup").in(l.Code).sees(say(l.Code, "Create an account"))
			p.submit("username", "username", name, "email", address, "password", "short").in(l.Code)
			if p.code != 400 || l.Code != "en" && strings.Contains(p.page, "at least") {
				t.Errorf("a short password (%d) is refused in English:\n%s", p.code, p.page)
			}
			p.submit("username", "password", secret).in(l.Code).sees(say(l.Code, "Look into your mailbox"))
			subject, body := i.received(address)
			if want := titled(l.Code, "Finish your registration at {organization}"); subject != want {
				t.Errorf("the subject is %q, not %q", subject, want)
			}
			if l.Code != "en" && strings.Contains(body, "Open this link") {
				t.Errorf("the mail is in English:\n%s", body)
			}
			p.open(links.FindString(body)).in(l.Code).submit("token").in(l.Code).sees(say(l.Code, "Your address is confirmed. Sign in with the password you chose, and your account is ready."))

			p.submit(`name="password"`, "login", name, "password", "wrong wrong wrong").in(l.Code).sees(say(l.Code, "That did not match. Check it and try again."))
			p.submit(`name="password"`, "login", name, "password", secret) // makes the account
			p.open("/t/acme/account/").in(l.Code)

			p = i.person().reads(l.Code)
			p.open("/t/acme/login").in(l.Code)
			action, v, _ := p.form(`name="password"`)
			v.Set("login", address)
			v.Set("kind", "email")
			p.post(strings.Replace(action, "/password", "/send", 1), v).in(l.Code)
			if _, body = i.received(address); l.Code != "en" && strings.Contains(body, "works once") {
				t.Errorf("the code comes in English:\n%s", body)
			}
			p.submit(`name="code"`, "code", regexp.MustCompile(`\b\d{6,8}\b`).FindString(body)).lands("/t/acme/account/")
			p.in(l.Code)

			// The API gives reasons in the language, and codes and titles that programs know in none.
			r, _ := http.NewRequest("PATCH", i.origin+"/t/acme/api/v1/me", strings.NewReader(`{"language": "xx"}`))
			r.Header.Set("X-Requested-With", "fetch")
			r.Header.Set("Content-Type", "application/json")
			a, err := p.http.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Body.Close()
			var problem struct{ Title, Code, Detail string }
			json.NewDecoder(a.Body).Decode(&problem)
			if problem.Title != "Bad Request" || problem.Code != "invalid" || problem.Detail != say(l.Code, "the language is not one that Wardreeve has") {
				t.Errorf("the API answers %+v", problem)
			}
			for _, path := range []string{"/nonsense", "/device", "/device?user_code=XXXX-XXXX", "/link?token=x", "/recover"} {
				p.open("/t/acme" + path).in(l.Code)
			}
		})
	}

	// All of them came from one network, which sends only so many messages.
	pg, err := pgx.Connect(t.Context(), os.Getenv("WARDREEVE_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close(context.Background())
	if _, err := pg.Exec(t.Context(), `DELETE FROM throttles`); err != nil {
		t.Fatal(err)
	}

	// In the middle of a sign-in: the password was right, the code is on its way, and then somebody changes the language.
	// The code still counts, the choice is kept for the account, and the next mail follows it.
	var uma struct{ ID, Language string }
	olga.do("acme", "POST", "/api/v1/users", m{"username": "uma", "email": "uma@example.com", "email_verified": true}, &uma)
	p := i.person().reads("de")
	p.open("/t/acme/login").in("de")
	action, v, _ := p.form(`name="password"`)
	v.Set("login", "uma@example.com")
	v.Set("kind", "email")
	p.post(strings.Replace(action, "/password", "/send", 1), v).in("de")
	_, body := i.received("uma@example.com")
	if !strings.Contains(body, "funktioniert") && !strings.Contains(body, "gilt") && strings.Contains(body, "works once") {
		t.Errorf("an account without a language gets a mail that nobody asked for:\n%s", body)
	}
	code := regexp.MustCompile(`\b\d{6,8}\b`).FindString(body)
	p.speak("ar").speak("fr")
	p.submit(`name="code"`, "code", code).lands("/t/acme/account/")
	olga.do("acme", "GET", "/api/v1/users/"+uma.ID, nil, &uma)
	if uma.Language != "fr" {
		t.Errorf("the choice on the way in is not kept: %+v", uma)
	}
	q := i.person().reads("ja") // another browser: the page is in its language, and the mail in that of the account
	q.open("/t/acme/recover").in("ja").submit("login", "login", "uma").in("ja")
	if subject, _ := i.received("uma@example.com"); subject != titled("fr", "Regain access to {organization}") {
		t.Errorf("the mail for somebody who reads French says %q", subject)
	}
	p.do("acme", "PATCH", "/api/v1/me", m{"language": "es"}, nil) // the account decides over the browser, wherever it signs in next
	if s := p.call("acme", "PATCH", "/api/v1/me", m{"language": "tlh"}, nil); s != 400 {
		t.Errorf("a language that is not there: %d", s)
	}

	// The form leads nowhere else, takes no language that is not there, and cannot be sent from elsewhere.
	for _, back := range []string{"//evil.example", "https://evil.example/", `/\evil.example`, "/x\r\nSet-Cookie: a=b", "evil"} {
		x := i.person()
		x.post(i.origin+"/t/acme/language", url.Values{"language": {"fr"}, "back": {back}})
		if x.at.Host != i.host || x.head.Get("Set-Cookie") != "" && strings.Contains(x.head.Get("Set-Cookie"), "a=b") {
			t.Errorf("back=%q leads to %s", back, x.at)
		}
	}
	x := i.person()
	x.post(i.origin+"/t/acme/language", url.Values{"language": {"xx"}, "back": {"/login"}}).in("en")
	r, _ := http.NewRequest("POST", i.origin+"/t/acme/language", strings.NewReader("language=fr&back=/login"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://evil.example")
	if x.send(r); x.code != 403 {
		t.Errorf("another site chooses the language: %d", x.code)
	}

	// What is asked for is untidy: it never fails, and never comes back in the page.
	for _, h := range []string{"", "*", "xx", "de-CH-1996,fr;q=0.1", strings.Repeat("a", 5000), "de;q=nonsense", "\u202ear", `"><script>`} {
		x := i.person().reads(h)
		if x.open("/t/acme/login"); x.code != 200 || strings.Contains(x.page, "<script>") {
			t.Errorf("Accept-Language %.20q: %d", h, x.code)
		}
	}

	// An application says what the person reads; what the person chose here counts more.
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "docs", "name": "Docs"}, nil)
	var client struct {
		ClientID string `json:"client_id"`
	}
	olga.do("acme", "POST", "/api/v1/applications/docs/clients", m{"client_name": "Web", "token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code"}, "scopes": []string{"openid", "profile"}, "redirect_uris": []string{"https://app.example/cb"}}, &client)
	authorize := "/t/acme/oauth/authorize?" + url.Values{"client_id": {client.ClientID}, "response_type": {"code"}, "redirect_uri": {"https://app.example/cb"}, "scope": {"openid profile"}, "nonce": {"n"}, "state": {"s"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(make([]byte, 32))}, "code_challenge_method": {"S256"}}.Encode()
	x = i.person().reads("de")
	x.open(authorize + "&ui_locales=" + url.QueryEscape("xx pt-PT fr")).in("pt")
	x.speak("ja").open(authorize + "&ui_locales=fr").in("ja")
	i.person().reads("de").open(authorize + "&ui_locales=xx").in("de")
	i.person().reads("de").open(authorize).in("de")

	// An organization offers some of them, and has one for whoever says nothing. Its own words win over ours.
	set(m{"languages": m{"offered": []string{"en", "fr", "ar"}, "default": "fr"}})
	i.person().reads("ja").open("/t/acme/login").in("fr")
	i.person().reads("ar-EG").open("/t/acme/login").in("ar")
	x = i.person().reads("en")
	if x.open("/t/acme/login"); strings.Contains(x.page, `value="ja"`) || !strings.Contains(x.page, `value="ar"`) {
		t.Error("a language that is not offered can be chosen, or one that is cannot")
	}
	if x.post(i.origin+"/t/acme/language", url.Values{"language": {"ja"}, "back": {"/login"}}).in("en"); x.code != 200 {
		t.Error(x.code)
	}
	var meta struct {
		UILocales []string `json:"ui_locales_supported"`
	}
	olga.do("acme", "GET", "/.well-known/openid-configuration", nil, &meta)
	if !slices.Equal(meta.UILocales, []string{"en", "ar", "fr"}) {
		t.Errorf("applications are told %v", meta.UILocales)
	}
	olga.do("acme", "PUT", "/api/v1/mail-texts/recover", m{"subject": "Every language", "body": "{link}"}, nil)
	olga.do("acme", "PUT", "/api/v1/mail-texts/recover?language=ar", m{"subject": "فقط بالعربية", "body": "{link}"}, nil)
	for reads, want := range map[string]string{"fr": "Every language", "ar": "فقط بالعربية", "es": "Every language"} {
		name := "own-" + reads
		olga.do("acme", "POST", "/api/v1/users", m{"username": name, "email": name + "@example.com", "email_verified": true, "language": reads}, nil)
		i.person().open("/t/acme/recover").submit("login", "login", name)
		if subject, _ := i.received(name + "@example.com"); subject != want {
			t.Errorf("somebody who reads %s gets %q, not %q", reads, subject, want)
		}
	}

	// Another organization on the same server knows nothing of any of this.
	i.must("tenant", "create", "other", "--name", "Other", "--owner", "otto")
	if x.open("/t/other/login").in("en"); !strings.Contains(x.page, `value="ja"`) {
		t.Error("what one organization offers decides for another")
	}
	z := i.person().reads("en")
	z.open("/t/acme/login").speak("ar").open("/t/other/login").in("en")
}

// Text messages stay in one part, also in alphabets of which only 70 characters fit.
func TestTextMessagesFit(t *testing.T) {
	for _, l := range i18n.Languages {
		text := strings.ReplaceAll(i18n.T(l.Code, "Your code: {code}"), "{code}", "12345678")
		if n := len(utf16.Encode([]rune(text))); n > 70 || !strings.Contains(text, "12345678") {
			t.Errorf("%s: %d units: %s", l.Code, n, text)
		}
	}
}

// The console and the account page in every language, in a real browser: what it says is in that language, it can be
// used without seeing it, and nothing is wider than the window, neither on a desk nor on a phone.
func TestConsoleLanguages(t *testing.T) {
	i := install(t)
	b := i.screen()
	out := i.must("setup", "--owner", "olga", "--tenant", "acme", "--name", "Acme")
	invitations := slices.DeleteFunc(links.FindAllString(out, -1), func(s string) bool { return !strings.Contains(s, "token=") })
	b.join(invitations[1])
	for path, in := range map[string]string{"applications": `{"slug": "docs", "name": "Docs"}`, "users": `{"username": "ulf", "name": "Ulf"}`} {
		if ok, err := chromedp.Run(b.ctx, chromedp.Evaluate[bool](`fetch('/t/acme/api/v1/`+path+`', { method: 'POST', headers: { 'X-Requested-With': 'fetch', 'Content-Type': 'application/json' }, body: JSON.stringify(`+in+`) }).then(r => r.ok)`, chromedp.EvalAwaitPromise)); err != nil || !ok {
			t.Fatal(path, err)
		}
	}

	pages := []string{"overview", "authentication", "sessions", "developers", "developers/webhooks", "developers/errors", "users", "groups", "services", "apps", "apps/docs", "apps/docs/policies/new", "explorer", "explorer/whatif", "roles", "roles/new", "roles/auditor", "assignments", "requests", "reviews", "analysis", "organization", "connections", "connections/new", "webhooks", "webhooks/new", "keys", "audit", "status"}
	size := func(width, height int64) {
		t.Helper()
		if _, err := chromedp.Call(b.ctx, emulation.SetDeviceMetricsOverride, emulation.SetDeviceMetricsOverrideParams{Width: width, Height: height, DeviceScaleFactor: 1, Mobile: width < 600}); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range i18n.Languages[1:] {
		raw, err := i18n.Console(l.Code)
		if err != nil {
			t.Fatal(err)
		}
		var texts map[string]string
		if err := json.Unmarshal(raw, &texts); err != nil {
			t.Fatal(err)
		}
		server, _ := i18n.Files().ReadFile("texts/" + l.Code + ".json")
		if err := json.Unmarshal(server, &texts); err != nil { // the names of events and the like come from there
			t.Fatal(err)
		}
		// Sentences that are the same in both languages, or that somebody could have written, prove nothing.
		english := []string{}
		for k, v := range texts {
			if k != v && strings.Contains(k, " ") && !strings.Contains(k, "{") && len(k) > 8 && k != "Command line" { // the name of an application
				english = append(english, k)
			}
		}
		known, _ := json.Marshal(english)
		check := func(where string) {
			t.Helper()
			for _, width := range []int64{1280, 390} {
				size(width, 900)
				found, err := chromedp.Run(b.ctx, chromedp.Evaluate[string](`(() => {
					const names = new Set(['Acme', 'Wardreeve', 'Ctrl K', 'Webhook', 'olga', 'Ulf', 'ulf', 'Docs', 'docs', 'acme', 'test', 'Command line', 'cli', 'Passkey', 'TypeScript', 'Python', 'Java', 'Go', 'OpenAPI', 'AuthZEN', 'Standard Webhooks', 'RFC 9457', 'Cedar', 'UTC', 'EdDSA',
						'Google', 'GitHub', 'Microsoft', 'Microsoft Entra ID', 'Apple', 'GitLab', 'LinkedIn', 'Discord', 'Okta', 'Auth0', 'SAML 2.0', 'Active Directory', 'Facebook']);
					const known = new Set(`+string(known)+`), out = [], html = document.documentElement;
					if (html.lang !== '`+l.Code+`' || html.dir !== '`+l.Dir+`') out.push('the page is ' + html.lang + ' ' + html.dir);
					if (html.scrollWidth > innerWidth) out.push('it is ' + html.scrollWidth + ' wide: ' + [...document.querySelectorAll('main *')].filter(e => e.checkVisibility() && (e.getBoundingClientRect().right > innerWidth + 1 || e.getBoundingClientRect().left < -1)).slice(0, 3).map(e => e.outerHTML.slice(0, 160)).join(' | '));
					for (const e of document.querySelectorAll('body *:not(script):not(style):not(pre *):not(code)')) {
						if (!e.checkVisibility() || e.closest('[lang]') !== html) continue; // what says that it is in another language may be
						const own = [...e.childNodes].filter(n => n.nodeType === 3).map(n => n.data.trim());
						for (const s of [...own, e.title, e.getAttribute('aria-label'), e.getAttribute('placeholder')]) if (typeof s === 'string' && known.has(s)) out.push('in English: ' + s);
						if (own.some(s => /\{\d\}|\{n,|undefined|NaN|\[object/.test(s))) out.push('unfinished: ' + own.join(' '));
						// Japanese is not written in Latin letters, so what is all Latin there has not been translated, unless it is a name.
						if (html.lang === 'ja' && !e.closest('pre, code, .editor')) for (const s of own) if (/[A-Za-z]{3}/.test(s) && !/[\u3040-\u30ff\u4e00-\u9fff]/.test(s) && !names.has(s) && !/^(https?:|Mozilla\/)|^[a-z]+([._-][a-z]+)+$/.test(s)) out.push('not translated: ' + s);
					}
					return [...new Set(out)].join('\n'); })()`))
				if err != nil {
					t.Fatal(where, err)
				}
				if found != "" {
					t.Errorf("%s in %s, %d wide:\n%s", where, l.Code, width, found)
				}
			}
			size(1280, 900)
		}
		b.do(chromedp.Navigate(i.origin + "/t/acme/console/"))
		b.js("the console", `return !!document.getElementById('nav')?.children.length;`)
		b.js("open my menu", visible+`const e = document.querySelector('#who [aria-haspopup=menu]'); if (e && seen(e) && e.getAttribute('aria-expanded') === 'false') e.click(); return e?.getAttribute('aria-expanded') === 'true';`)
		b.js("choose "+l.Name, visible+`const e = [...document.querySelectorAll('button')].find(e => seen(e) && e.textContent.trim() === a); e?.click(); return !!e;`, l.Name)
		b.js("the console in "+l.Name, `return document.documentElement.lang === a && !!document.getElementById('nav')?.children.length;`, l.Code)
		for _, hash := range pages {
			b.open(hash)
			check(hash)
			if l.Code == "ar" || hash == "overview" || hash == "users" {
				b.clean(l.Code + " " + hash)
			}
		}
		b.do(chromedp.Navigate(i.origin + "/t/acme/account/"))
		b.js("the account page in "+l.Name, `return !!document.querySelector('main h1') && !document.querySelector('[aria-busy=true]');`)
		for _, hash := range []string{"signin", "sessions", "access", "applications", "tokens", "activity", ""} {
			b.open(hash)
			check("account " + hash)
			if l.Code == "ar" {
				b.clean(l.Code + " account " + hash)
			}
		}
	}
}

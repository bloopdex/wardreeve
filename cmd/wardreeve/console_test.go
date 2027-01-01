package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// screen is a real browser with a passkey device in software.
type screen struct {
	*installation
	ctx    context.Context
	axe    string
	mu     sync.Mutex
	errors []string
	key    webauthn.AuthenticatorID
}

func (i *installation) screen() *screen {
	i.Helper()
	exe, axe := os.Getenv("WARDREEVE_TEST_BROWSER"), os.Getenv("WARDREEVE_TEST_AXE")
	if exe == "" || axe == "" {
		if os.Getenv("WARDREEVE_TEST_REQUIRE_BROWSER") != "" {
			i.Fatal("WARDREEVE_TEST_BROWSER and WARDREEVE_TEST_AXE are not set")
		}
		i.Skip("WARDREEVE_TEST_BROWSER and WARDREEVE_TEST_AXE are not set")
	}
	code, err := os.ReadFile(axe)
	if err != nil {
		i.Fatal(err)
	}
	opts := append(slices.Clone(chromedp.DefaultExecAllocatorOptions[:]), chromedp.ExecPath(exe), chromedp.WindowSize(1280, 900), chromedp.UserDataDir(filepath.Join(i.TempDir(), "browser")))
	if os.Getenv("CI") != "" {
		opts = append(opts, chromedp.NoSandbox)
	}
	all, stop := chromedp.NewExecAllocator(i.ctx, opts...)
	ctx, end := chromedp.NewContext(all)
	i.Cleanup(func() { chromedp.Cancel(ctx); end(); stop() })
	s := &screen{installation: i, ctx: ctx, axe: string(code)}
	complain := func(f string, a ...any) {
		s.mu.Lock()
		s.errors = append(s.errors, fmt.Sprintf(f, a...))
		s.mu.Unlock()
	}
	if err := chromedp.Listen(ctx, func(ev any) {
		switch ev := ev.(type) {
		case *runtime.EventExceptionThrown:
			raw, _ := json.Marshal(ev.ExceptionDetails)
			complain("exception: %s", raw)
		case *runtime.EventConsoleAPICalled:
			if ev.Type == runtime.ConsoleAPICalledTypeError {
				raw, _ := json.Marshal(ev.Args)
				complain("console: %s", raw)
			}
		case *log.EventEntryAdded: // violations of the page's policy, files that are missing
			if ev.Entry.Level == log.EntryLevelError {
				complain("%s: %s", ev.Entry.Text, ev.Entry.URL)
			}
		case *page.EventJavascriptDialogOpening:
			go chromedp.Call(ctx, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: true})
		}
	}); err != nil {
		i.Fatal(err)
	}
	_, err1 := chromedp.Call(ctx, log.Enable, cdp.Empty{})
	_, err2 := chromedp.Call(ctx, webauthn.Enable, webauthn.EnableParams{})
	key, err3 := chromedp.Call(ctx, webauthn.AddVirtualAuthenticator, webauthn.AddVirtualAuthenticatorParams{Options: &webauthn.VirtualAuthenticatorOptions{Protocol: webauthn.AuthenticatorProtocolCtap2, Transport: webauthn.AuthenticatorTransportInternal,
		HasResidentKey: true, HasUserVerification: true, IsUserVerified: true, AutomaticPresenceSimulation: true}})
	if err := errors.Join(err1, err2, err3); err != nil {
		i.Fatal(err)
	}
	s.key = key.AuthenticatorID
	return s
}

func (s *screen) do(as ...chromedp.Action[chromedp.Void]) {
	s.Helper()
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()
	if err := chromedp.Do(ctx, as...); err != nil {
		s.Fatalf("%v\n%s", err, s.shot())
	}
}

// shot saves what is on the screen, and returns where and its text.
func (s *screen) shot() string {
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	png, _ := chromedp.Run(ctx, chromedp.FullScreenshot(80))
	text, _ := chromedp.Run(ctx, chromedp.Evaluate[string](`document.body.innerText`))
	at, _ := chromedp.Run(ctx, chromedp.Location())
	f := filepath.Join(os.TempDir(), "wardreeve-screen.jpg")
	os.WriteFile(f, png, 0o600)
	return at + " (" + f + ")\n" + text
}

// js runs a function until it returns something true, at most ten seconds.
func (s *screen) js(what, body string, args ...any) {
	s.Helper()
	in, _ := json.Marshal(append([]any{}, args...))
	var err error
	for range 200 {
		var ok bool
		if ok, err = chromedp.Run(s.ctx, chromedp.Evaluate[bool](`(([a, b]) => { `+body+` })(`+string(in)+`)`)); err == nil && ok {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.Fatalf("%s: did not happen (%v)\n%s", what, err, s.shot())
}

const visible = `const seen = e => e.checkVisibility() && !e.closest('[aria-busy=true]') && !(document.querySelector('dialog[open]') && !e.closest('dialog[open]'));`

func (s *screen) click(text string) {
	s.Helper()
	s.js("click "+text, visible+`const e = [...document.querySelectorAll('button, a, summary')].find(e => seen(e) && !e.disabled && e.textContent.trim() === a); e?.click(); return !!e;`, text)
}

// menu opens the menu with a name and takes something from it.
func (s *screen) menu(name, item string) {
	s.Helper()
	s.js("open the menu "+name, visible+`const e = [...document.querySelectorAll('button[aria-haspopup=menu]')].find(e => seen(e) && (e.getAttribute('aria-label') ?? e.textContent.trim()) === a); if (e?.getAttribute('aria-expanded') === 'false') e.click(); return e?.getAttribute('aria-expanded') === 'true';`, name)
	s.click(item)
}

// press is a key as a keyboard sends it: what the page does with the key keeps the character away from the form.
func (s *screen) press(key string) {
	s.Helper()
	s.do(chromedp.KeyEvent(key, func(p *input.DispatchKeyEventParams) {
		if p.Type == input.DispatchKeyEventTypeKeyDown {
			p.Type = input.DispatchKeyEventTypeRawKeyDown
		}
	}))
}

// tab goes to a part of the page that is open.
func (s *screen) tab(name string) {
	s.Helper()
	s.js("tab "+name, visible+`const e = [...document.querySelectorAll('main .tabs a')].find(e => seen(e) && e.textContent.trim() === a); e?.click(); return !!e;`, name)
}

// me takes something from the menu of whoever is signed in.
func (s *screen) me(item string) {
	s.Helper()
	s.js("open my menu", visible+`const e = document.querySelector('#who [aria-haspopup=menu]'); if (e && seen(e) && e.getAttribute('aria-expanded') === 'false') e.click(); return e?.getAttribute('aria-expanded') === 'true';`)
	s.click(item)
}

func (s *screen) sees(texts ...string) {
	s.Helper()
	for _, t := range texts {
		s.js("see "+t, `return document.body.innerText.toLowerCase().includes(a.toLowerCase()) && !document.querySelector('[aria-busy=true]');`, t)
	}
}

// React replaces the value of a field with its own accessor; typing goes past it.
const typing = `const write = (e, v) => { Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e), 'value').set.call(e, v); e.dispatchEvent(new Event('input', { bubbles: true })); e.dispatchEvent(new Event('change', { bubbles: true })); };`

// fill types into the field with a label.
func (s *screen) fill(label, value string) {
	s.Helper()
	s.js("fill "+label, visible+typing+`const l = [...document.querySelectorAll('label')].find(l => seen(l) && l.textContent.trim() === a); const e = l?.control; if (!e) return false;
		if (e.type === 'checkbox') { if (e.checked !== (b === 'on')) e.click(); return true; }
		e.focus(); write(e, b); return true;`, label, value)
}

// pick chooses by name in a field that searches: it types, waits for the offer and takes the one with that name.
func (s *screen) pick(label, search, name string) {
	s.Helper()
	s.js("search for "+search+" in "+label, visible+typing+`const l = [...document.querySelectorAll('label')].find(l => seen(l) && l.textContent.trim() === a); const e = l?.control ?? [...document.querySelectorAll('[role=combobox]')].find(e => seen(e) && e.getAttribute('aria-label') === a); if (e?.getAttribute('role') !== 'combobox') return false; e.focus(); write(e, b); return true;`, label, search)
	s.js("take "+name+" for "+label, visible+`const o = [...document.querySelectorAll('.pick [role=option]')].find(o => seen(o) && o.querySelector('span')?.textContent === a); o?.click(); return !!o;`, name)
}

func (s *screen) open(hash string) {
	s.Helper()
	s.do(chromedp.Evaluate[chromedp.Void](`(h => { if (location.hash === '#' + h) dispatchEvent(new HashChangeEvent('hashchange')); else location.hash = h; })(` + fmt.Sprintf("%q", hash) + `); document.getElementById('main').setAttribute('aria-busy', 'true')`))
	s.js("open "+hash, `return !document.querySelector('[aria-busy=true]') && !!document.querySelector('main h1');`)
}

// clean checks the page against WCAG 2.2 A and AA in light and in dark, and that nothing went wrong
// behind it. WARDREEVE_TEST_SHOTS names a directory for pictures of what was checked.
func (s *screen) clean(where string) {
	s.Helper()
	for _, theme := range []string{"light", "dark"} {
		if _, err := chromedp.Call(s.ctx, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: theme}, {Name: "prefers-reduced-motion", Value: "reduce"}}}); err != nil {
			s.Fatal(where, err)
		}
		if dir := os.Getenv("WARDREEVE_TEST_SHOTS"); dir != "" {
			png, _ := chromedp.Run(s.ctx, chromedp.FullScreenshot(85))
			os.WriteFile(filepath.Join(dir, strings.NewReplacer("/", "-", " ", "-").Replace(where)+"-"+theme+".jpg"), png, 0o600)
		}
		s.accessible(where + " in " + theme)
	}
	s.named(where)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.errors) > 0 {
		s.Errorf("%s: errors in the browser:\n%s", where, strings.Join(s.errors, "\n"))
		s.errors = nil
	}
}

// named checks that nobody has to read or remember an internal ID. Examples for code are left out, and so is what
// people unfold to see it as a program does.
func (s *screen) named(where string) {
	s.Helper()
	found, err := chromedp.Run(s.ctx, chromedp.Evaluate[string](`(() => {
		const id = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i, out = [];
		for (const e of document.querySelectorAll('body *:not(script):not(style)')) {
			if (e.closest('pre') || !e.checkVisibility()) continue;
			const own = [...e.childNodes].filter(n => n.nodeType === 3).map(n => n.data).join(' ');
			for (const s of [own, e.title, e.getAttribute('aria-label'), e instanceof HTMLInputElement || e instanceof HTMLTextAreaElement ? e.value : '']) if (typeof s === 'string' && id.test(s)) out.push(e.tagName + ': ' + s.slice(0, 160));
		}
		return out.join('\n'); })()`))
	if err != nil {
		s.Fatal(where, err)
	}
	if found != "" {
		s.Errorf("%s shows internal IDs:\n%s", where, found)
	}
}

func (s *screen) accessible(where string) {
	s.Helper()
	s.js("scrolled to the top", `scrollTo({ top: 0, behavior: 'instant' }); return scrollY === 0;`) // elsewhere the bar covers what is about to leave
	found, err := chromedp.Run(s.ctx, chromedp.Evaluate[string](s.axe+`;Promise.all(document.getAnimations().map(a => a.finished.catch(() => {}))).then(() => axe.run({runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice']}).then(r => r.violations.map(v => v.id + ': ' + v.help + '\n' + v.nodes.slice(0, 3).map(n => '    ' + n.html.slice(0, 200) + '\n      ' + n.failureSummary).join('\n')).join('\n')))`, chromedp.EvalAwaitPromise))
	if err != nil {
		s.Fatal(where, err)
	}
	if found != "" {
		s.Errorf("%s is not accessible:\n%s", where, found)
	}
}

func TestConsole(t *testing.T) {
	i := install(t)
	b := i.screen()
	out := i.must("setup", "--owner", "olga", "--tenant", "acme", "--name", "Acme")
	invitations := slices.DeleteFunc(links.FindAllString(out, -1), func(s string) bool { return !strings.Contains(s, "token=") })

	// The first owner signs in with a passkey.
	b.do(chromedp.Navigate(invitations[1]))
	b.clean("invitation")
	b.click("Continue")
	b.sees("Choose how to sign in")
	b.clean("choosing how to sign in")
	b.click("Create a passkey")
	b.sees("Keep your recovery codes")
	b.clean("recovery codes")
	touch := func(on bool) {
		if _, err := chromedp.Call(b.ctx, webauthn.SetAutomaticPresenceSimulation, webauthn.SetAutomaticPresenceSimulationParams{AuthenticatorID: b.key, Enabled: on}); err != nil {
			t.Fatal(err)
		}
	}
	touch(false) // the page offers the passkey by itself, and would be gone before it is checked
	b.click("I have kept them")
	b.sees("Use a passkey")
	b.clean("sign-in")
	touch(true)
	b.js("sign in", `const e = [...document.querySelectorAll('button')].find(e => e.textContent === 'Use a passkey'); if (e && !e.disabled) e.click(); return !!document.getElementById('nav')?.children.length;`)
	b.sees("Only one person owns this organization", "Get started", "0 of 4 done", "Active users", "Recent activity")
	b.clean("overview")

	// Every page of the console.
	for _, hash := range []string{"overview", "overview/7", "overview/90", "status", "authentication", "sessions", "developers", "developers/libraries", "developers/cli", "developers/api", "developers/tokens", "developers/webhooks", "developers/errors", "developers/identifiers", "explorer/whatif", "explorer/person", "explorer/graph", "users", "groups", "services", "apps", "explorer", "roles", "roles/new", "roles/auditor", "assignments", "requests", "requests/unchecked", "reviews", "analysis", "organization", "connections", "connections/new", "connections/new/google", "connections/new/ad", "webhooks", "webhooks/new", "keys", "audit", "audit//7d", "nonsense"} {
		b.open(hash)
		b.clean(hash)
	}

	// The account page for everybody, where old addresses of the console lead too.
	b.do(chromedp.Navigate("http://" + i.host + "/t/acme/console/#account/sessions"))
	b.js("the account page", `return location.pathname === '/t/acme/account/' && location.hash === '#sessions' && document.querySelector('h1')?.textContent === 'Sessions';`)
	for _, hash := range []string{"", "signin", "sessions", "access", "applications", "tokens", "activity", "nonsense"} {
		b.open(hash)
		b.clean("account " + hash)
	}
	b.me("Open the console")
	b.js("the console again", `return location.pathname === '/t/acme/console/' && !!document.getElementById('nav')?.children.length;`)

	// People and groups.
	b.open("users")
	b.click("Add user")
	b.clean("dialog")
	b.fill("Username", "ulf")
	b.fill("Name", "Ulf <script>alert(1)</script>")
	b.click("Add user")
	b.sees("Invitation link", "token=")
	b.click("Close")
	b.sees("Sign-in methods", "<script>alert(1)</script>")
	b.clean("user")
	b.js("open the sign-in menu", visible+`const e = [...document.querySelectorAll('button[aria-haspopup=menu]')].find(e => e.textContent.trim() === 'Manage'); if (e?.getAttribute('aria-expanded') === 'false') { e.focus(); e.click(); } return !!e;`)
	b.sees("Set a temporary password", "Remove passkeys and second factors")
	b.clean("menu")
	b.press(kb.Escape)
	b.js("the menu closes, and the focus is where it was", `return document.activeElement?.textContent.trim() === 'Manage' && document.activeElement.getAttribute('aria-expanded') === 'false';`)
	b.open("groups")
	b.click("New group")
	b.fill("Name", "Writers")
	b.click("Create group")
	b.click("Add members")
	b.fill("People", "nobody")
	b.sees("No person matches “nobody”.")
	b.click("Add")
	b.sees("Choose a person from the list")
	b.pick("People", "ul", "ulf")
	b.clean("choosing people")
	b.click("Add")
	b.js("ulf is in the group", `return !document.querySelector('dialog[open]') && [...document.querySelectorAll('main td a')].some(x => x.textContent === 'ulf');`)
	b.clean("group")

	// An application, its policies from the first draft to the published version.
	b.open("apps")
	b.click("New application")
	b.fill("Short name (optional)", "docs")
	b.fill("Name", "Documents")
	b.click("Create application")
	b.sees("Finish setting up")
	b.click("Add client")
	b.fill("Name", "Web")
	b.fill("Redirect URIs", "https://docs.example.com/back")
	b.click("Create client")
	b.sees("Client secret")
	b.click("Close")
	b.sees("Sign people in", "http://"+i.host+"/t/acme")
	b.clean("client")
	b.tab("Settings")
	b.sees("Authenticates with", "Client secret", "Allowed grants")
	b.clean("client settings")
	b.tab("Credentials")
	b.sees("Only a fingerprint is kept", "Expires")
	b.clean("client credentials")
	b.open("apps/docs/clients")
	b.click("Add client")
	b.fill("Name", "Portal")
	b.js("choose its own pages", `const e = document.querySelector('dialog[open] input[type=radio][value=own]'); e?.click(); return !!e;`)
	b.fill("Redirect URIs", "https://portal.example.com/back")
	b.click("Create client")
	b.sees("Client secret")
	b.click("Close")
	b.sees("Website with its own sign-in pages")
	b.tab("Settings")
	b.sees("Origins of the sign-in pages")
	b.js("its pages are allowed", `return document.querySelector('textarea[name=login_origins]')?.value === 'https://portal.example.com';`)
	b.clean("client with own pages")
	b.open("apps/docs/policies")
	b.click("Write the first version")
	b.sees("No problems found. 3 of 3 scenarios pass.")
	b.clean("studio")
	b.js("break the policy", typing+`const e = document.querySelector('.editor textarea'); write(e, e.value + '\npermit (principal'); return true;`)
	b.sees("cannot be submitted yet")
	b.js("mend the policy", typing+`const e = document.querySelector('.editor textarea'); write(e, e.value.slice(0, e.value.lastIndexOf('\npermit'))); return true;`)
	b.sees("No problems found")
	b.fill("What changed and why", "First version")
	b.click("Submit for review")
	b.sees("Version 1\nIn review")
	b.click("Publish")
	b.click("Publish")
	b.sees("Version 1\nActive")
	b.clean("published version")

	// Give access and ask why.
	b.open("apps/docs/relations")
	b.click("Add relationship")
	b.fill("Kind", "docs.document")
	b.pick("Which document", "7", "Use “7”")
	b.fill("Relation", "viewer")
	b.fill("Who or what", "group#member")
	b.pick("The members of a group", "Writ", "Writers")
	b.click("Add")
	b.sees("Members of Writers are viewer of Document 7")
	b.clean("relationships")
	ask := func(action string) {
		b.pick("Person or service", "ulf", "ulf")
		b.fill("Object type", "docs.document")
		b.pick("Object", "7", "Document 7")
		b.fill("Action", action)
		b.click("Check")
	}
	b.open("explorer")
	ask("read")
	b.sees("Denied", "the account is invited")
	b.open("users")
	b.click("Ulf <script>alert(1)</script>")
	b.menu("More actions for ulf", "Suspend")
	b.click("Suspend")
	b.menu("More actions for ulf", "Activate")
	b.sees("The account is active")
	b.open("explorer")
	ask("read")
	b.sees("Allowed", "Grants it", "through a group")
	b.clean("explorer")
	b.fill("Action", "write")
	b.click("Check")
	b.sees("Denied", "Nothing allows it", "Would be allowed for")
	b.open("explorer/who")
	b.pick("Object", "7", "Document 7")
	b.fill("Action", "read")
	b.click("Show")
	b.js("find ulf", `return [...document.querySelectorAll('main td a')].some(x => x.textContent === 'Ulf <script>alert(1)</script>');`)
	b.open("explorer/what")
	b.pick("Person or service", "ulf", "ulf")
	b.fill("Action", "read")
	b.click("Show")
	b.js("find 7", `return [...document.querySelectorAll('main td a')].some(x => x.textContent === 'Document 7');`)
	b.open("explorer/person")
	b.pick("Person or service account", "ulf", "ulf")
	b.sees("Through groups", "Writers", "Document 7")
	b.clean("all that somebody has")
	b.open("explorer/graph/docs.document/7")
	b.sees("Who can reach it")
	b.js("a drawing", `return document.querySelectorAll('svg.graph rect').length >= 3;`)
	b.clean("graph")

	// Settings are kept; a role is assigned and taken away; an access review finds it.
	b.open("organization")
	b.fill("Time zone", "Europe/Berlin")
	b.fill("Button color", "#123456")
	b.click("Save")
	b.sees("Settings saved.")
	b.open("organization")
	b.js("the time zone was kept", `return [...document.querySelectorAll('input')].some(e => e.value === 'Europe/Berlin');`)
	b.open("assignments")
	b.click("Assign role")
	b.pick("People and groups", "Writers", "Writers")
	b.pick("Role", "audit", "Auditor")
	b.click("Assign")
	b.sees("Members of Writers", "Auditor", "The role is assigned")
	b.clean("assignments")
	b.open("reviews")
	b.click("Start review")
	b.click("Start review")
	b.sees("undecided")
	b.js("the entries are there", `return !!document.querySelector('main .data tbody tr') && !document.querySelector('.skeleton');`)
	b.clean("review")
	b.open("audit/role.")
	b.sees("A role was assigned")
	b.clean("audit log of roles")
	b.click("Verify integrity")
	b.sees("The log is intact")
	b.click("Close")

	// On a narrow screen in the dark.
	b.do(chromedp.EmulateViewport(360, 740))
	b.open("users")
	b.click("Menu")
	b.js("the menu opens", `return document.querySelector('#nav').checkVisibility();`)
	b.js("nothing sticks out", `return document.documentElement.scrollWidth <= innerWidth;`)
	b.clean("narrow screen")
	for _, page := range []string{"overview", "connections/new", "connections/new/google", "webhooks/new", "roles", "roles/new", "assignments", "explorer", "explorer/whatif", "audit", "authentication", "apps", "apps/docs", "apps/docs/relations", "apps/docs/policies/1", "groups", "services", "sessions", "requests", "reviews", "analysis", "connections", "webhooks", "keys", "organization", "status", "developers", "developers/api", "developers/errors", "explorer/person", "explorer/graph"} {
		b.open(page)
		b.js("nothing sticks out of "+page, `const e = document.querySelector('main h1'); return !!e && document.documentElement.scrollWidth <= innerWidth;`)
		b.clean("narrow " + page)
	}

	b.do(chromedp.EmulateViewport(820, 1100)) // a tablet
	for _, page := range []string{"overview", "users", "apps/docs", "roles/auditor", "explorer", "connections/new", "developers", "audit", "organization"} {
		b.open(page)
		b.js("nothing sticks out of "+page, `const e = document.querySelector('main h1'); return !!e && document.documentElement.scrollWidth <= innerWidth;`)
		b.clean("tablet " + page)
	}

	b.do(chromedp.EmulateViewport(360, 740))
	b.click("Menu")
	b.me("Sign out")
	b.sees("Sign out?")
	b.clean("signing out")
	b.click("Sign out")
	b.sees("You are signed out")
	// Otherwise the sign-in page finds the passkey and signs in again before anybody sees it.
	if _, err := chromedp.Call(b.ctx, webauthn.RemoveVirtualAuthenticator, webauthn.RemoveVirtualAuthenticatorParams{AuthenticatorID: b.key}); err != nil {
		t.Fatal(err)
	}
	b.do(chromedp.Navigate("http://" + i.host + "/t/acme/console/#users"))
	b.sees("Sign in")
}

// join takes an invitation: a passkey, recovery codes, and the first sign-in.
func (s *screen) join(invitation string) {
	s.Helper()
	s.do(chromedp.Navigate(invitation))
	s.click("Continue")
	s.click("Create a passkey")
	s.click("I have kept them")
	s.js("signed in", `return !!document.getElementById('who');`) // the page offers the passkey by itself
}

// forget drops errors in the browser's log that were provoked.
func (s *screen) forget() { s.mu.Lock(); s.errors = nil; s.mu.Unlock() }

// fails makes requests of the console fail: status 0 is a network that is down, 1 one that never answers.
func (s *screen) fails(path string, status int) {
	s.Helper()
	s.js("break "+path, `window.whole ??= window.fetch; window.fetch = (u, o) => !b.path || !u.includes(b.path) ? whole(u, o) : b.status === 1 ? new Promise(() => {}) : b.status ? Promise.resolve(new Response(JSON.stringify({ title: 'Trouble', status: b.status, detail: 'The database is resting.' }), { status: b.status })) : Promise.reject(new TypeError('Failed to fetch')); return true;`, 0, map[string]any{"path": path, "status": status})
}

func TestConsoleTrouble(t *testing.T) {
	i := install(t)
	b := i.screen()
	invitations := slices.DeleteFunc(links.FindAllString(i.must("setup", "--owner", "olga", "--tenant", "acme", "--name", "Acme"), -1), func(s string) bool { return !strings.Contains(s, "token=") })
	b.join(invitations[1])
	b.sees("Only one person owns this organization")

	// While something loads there is a place for it; when it fails, the reason and another try.
	b.fails("/roles", 1)
	b.do(chromedp.Evaluate[chromedp.Void](`location.hash = 'roles'`))
	b.js("loading", `return !!document.querySelector('main .skeleton');`)
	b.fails("/roles", 0)
	b.open("roles")
	b.sees("The server cannot be reached")
	b.clean("without a network")
	b.fails("/roles", 500)
	b.click("Try again")
	b.sees("The database is resting")
	b.fails("", 0)
	b.click("Try again")
	b.sees("Separation of duties", "Auditor")

	// What is wrong in a dialog is said there, and what was typed stays.
	b.open("users")
	b.click("Add user")
	b.fill("Username", "olga")
	b.click("Add user")
	b.js("the reason is in the dialog", `return !!document.querySelector('dialog[open] [role=alert]') && document.querySelector('dialog[open] input[name=username]').value === 'olga';`)
	b.forget() // the refusal
	b.clean("dialog with a problem")
	b.fails("/users", 0)
	b.fill("Username", "ada")
	b.click("Add user")
	b.sees("The server cannot be reached")
	b.fails("", 0)
	b.click("Add user")
	b.sees("Invitation link")
	b.js("read the invitation", `return !!document.querySelector('dialog[open] pre')`)
	b.click("Close")
	b.sees("invited")

	// Something dangerous asks first, and can be called off.
	b.menu("More actions for ada", "Delete")
	b.click("Cancel")
	b.menu("More actions for ada", "Suspend")
	b.click("Suspend")
	b.menu("More actions for ada", "Activate")
	b.sees("The account is active")
	b.menu("Manage", "Send a recovery link") // the invitation ended with the suspension
	b.sees("Recovery link")
	b.js("read the link", `return !!document.querySelector('dialog[open] pre')`)
	ada, err := chromedp.Run(b.ctx, chromedp.Evaluate[string](`document.querySelector('dialog[open] pre').innerText`))
	if err != nil {
		t.Fatal(err)
	}
	b.click("Close")
	b.open("users")
	b.sees("ada")

	// Roles can be created, given for a while, and simulated away.
	b.open("roles")
	b.click("New role")
	b.fill("Name", "Greeter")
	b.click("Next")
	b.sees("Areas")
	b.js("groups", `const e = [...document.querySelectorAll('fieldset[name=areas] input')].find(e => e.value === 'group'); if (e && !e.checked) e.click(); return !!e;`)
	b.click("Next")
	b.sees("Select as few as the work needs")
	b.click("Next")
	b.sees("A role needs at least one permission")
	b.clean("a step with a problem")
	b.js("a permission", `const e = [...document.querySelectorAll('.choices label')].find(e => e.textContent.trim().startsWith('Manage a group')); const box = e?.querySelector('input'); if (box && !box.checked) box.click(); return !!box;`)
	b.click("Next")
	b.click("Next")
	b.sees("Permissions")
	b.click("Create role")
	b.sees("The role was created", "Permissions", "Nobody has this role")
	b.clean("role")
	b.open("assignments")
	b.click("Assign role")
	b.pick("People and groups", "ada", "ada")
	b.pick("Role", "greet", "Greeter")
	b.click("Assign")
	b.sees("ada", "Greeter")

	// An application with the policies one starts from.
	b.open("apps")
	b.click("New application")
	b.fill("Short name (optional)", "docs")
	b.fill("Name", "Documents")
	b.click("Create application")
	b.sees("Finish setting up")
	b.open("apps/docs/policies/new")
	b.sees("No problems found")
	b.js("change the policy", typing+`const e = document.querySelector('.editor textarea'); write(e, e.value + '\n// a thought'); return true;`)
	b.do(chromedp.Evaluate[chromedp.Void](`location.hash = 'users'`))
	b.sees("Leave without saving?")
	b.click("Cancel")
	b.js("the text is still there", `return document.querySelector('.editor textarea').value.endsWith('// a thought');`)
	b.js("suggestions", typing+`const e = document.querySelector('.editor textarea'); e.focus(); write(e, e.value + '\npermit (principal, action == Action::"'); return true;`)
	b.js("offers the actions of the model", `return [...document.querySelectorAll('.offer li')].some(x => x.textContent.includes('write'));`)
	b.js("mend it", typing+`const e = document.querySelector('.editor textarea'); write(e, e.value.slice(0, e.value.lastIndexOf('\npermit'))); return true;`)
	b.sees("No problems found")
	b.click("Save draft")
	b.sees("Version 1\nDraft")
	b.click("Submit for review")
	b.click("Publish")
	b.click("Publish")
	b.sees("Version 1\nActive")

	// The second version is compared with the first and tried before it answers.
	b.open("apps/docs/relations")
	b.click("Add relationship")
	b.fill("Kind", "docs.document")
	b.pick("Which document", "7", "Use “7”")
	b.fill("Relation", "viewer")
	b.pick("A person", "ada", "ada")
	b.click("Add")
	b.sees("ada is viewer of Document 7")
	b.open("apps/docs/policies/new")
	b.js("forbid everything", typing+`const e = document.querySelector('.editor textarea'); write(e, e.value + '\n@id("closed") forbid (principal, action, resource);'); return true;`)
	b.sees("cannot be submitted yet", "fail") // the scenario of the owner no longer passes
	b.click("Save draft")
	b.sees("Version 2\nDraft")
	b.click("Try a request")
	b.pick("Person or service", "ada", "ada")
	b.pick("Object", "7", "Document 7")
	b.fill("Action", "read")
	b.click("Compare versions")
	b.sees("The answer changes.")
	b.js("the notices are gone", `return !document.querySelector('#toast p');`) // they may cover a button for five seconds
	b.clean("a version tried")
	b.do(chromedp.EmulateViewport(360, 740)) // where a bar stays at the top
	b.js("the focus is not under what stays on the screen", `const e = [...document.querySelectorAll('button')].find(x => x.textContent === 'Try a request');
		scrollBy({ top: e.getBoundingClientRect().top - 5, behavior: 'instant' }); e.focus();
		return e.getBoundingClientRect().top >= document.querySelector('#top').getBoundingClientRect().bottom && document.querySelector('#top').getBoundingClientRect().height > 0;`)
	b.do(chromedp.EmulateViewport(1280, 900))
	b.open("apps/docs/policies/2")
	b.menu("More actions for the version", "Discard")
	b.click("Discard")
	b.js("the draft is gone", `return location.hash === '#apps/docs/policies' && !document.querySelector('main table').innerText.includes('Version 2');`)

	// What if a relationship went away.
	b.open("explorer/whatif")
	b.pick("Person or service (optional)", "ada", "ada")
	b.fill("Object type", "docs.document")
	b.pick("Object", "7", "Document 7")
	b.fill("Action", "read")
	b.click("Simulate")
	b.sees("Choose what would change")
	b.fill("ada is viewer of Document 7", "on")
	b.click("Simulate")
	b.sees("Nothing was changed", "The answer changes.", "Would lose access")
	b.clean("what if")
	b.click("Add a relationship or role")
	b.fill("Kind", "docs.document")
	b.pick("Which document", "7", "Document 7")
	b.fill("Relation", "owner")
	b.pick("A person", "ada", "ada")
	b.click("Simulate")
	b.sees("The answer stays the same")
	b.open("explorer/check")
	b.pick("Person or service", "ada", "ada")
	b.pick("Object", "7", "Document 7")
	b.fill("Action", "read")
	b.click("Check")
	b.sees("Allowed", "Grants it", "direct") // nothing has changed

	// A token is looked into, never kept.
	b.open("developers/tokens")
	b.fill("Token", "agt_nonsense")
	b.click("Inspect")
	b.sees("This token is not valid here")

	// Finding a page or a person from anywhere.
	b.click("Search or go toCtrl K")
	b.js("find ada", typing+`const e = document.querySelector('.finder input'); if (!e) return false; if (e.value !== 'ada') write(e, 'ada'); return [...document.querySelectorAll('.finder li')].some(x => x.textContent.includes('ada'));`)
	b.js("nothing but what fits is offered, and once", `const all = [...document.querySelectorAll('.finder [role=option] span')].map(x => x.textContent); return all.length > 0 && new Set(all).size === all.length && !all.includes('Governance');`)
	b.clean("finder")
	b.do(chromedp.KeyEvent("\r"))
	b.sees("Sign-in methods")

	// The choice of colors stays.
	b.me("Dark")
	b.js("dark", `return document.documentElement.dataset.theme === 'dark';`)
	b.do(chromedp.Reload())
	b.js("still dark", `return document.documentElement.dataset.theme === 'dark' && getComputedStyle(document.body).backgroundColor === 'rgb(15, 18, 22)';`)
	kept, err := chromedp.Run(b.ctx, chromedp.Evaluate[string](`JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage), document.cookie])`))
	if err != nil || kept != `[[["theme","dark"]],[],""]` {
		t.Error("the browser keeps more than the colors:", kept, err)
	}

	// Someone without rights sees their own account, and nothing by its address.
	b.do(chromedp.Navigate("about:blank"))
	if _, err := chromedp.Call(b.ctx, webauthn.ClearCredentials, webauthn.ClearCredentialsParams{AuthenticatorID: b.key}); err != nil { // another person's device
		t.Fatal(err)
	}
	if _, err := chromedp.Call(b.ctx, network.ClearBrowserCookies, cdp.Empty{}); err != nil {
		t.Fatal(err)
	}
	b.join(strings.TrimSpace(ada))
	b.js("the account page", `return location.pathname === '/t/acme/account/';`)
	b.sees("ada", "Your name and how you can be reached")
	b.js("no way to the console", `return ![...document.querySelectorAll('a')].some(a => a.href.includes('/console/'));`)
	b.do(chromedp.Navigate("http://" + i.host + "/t/acme/console/#users"))
	b.js("not in the console", `return location.pathname === '/t/acme/account/';`)
	b.sees("Page not found")
	b.clean("without rights")
}

// People arrive from a file, and two administrators do not undo each other's work.
func TestConsoleTogether(t *testing.T) {
	i := install(t)
	b := i.screen()
	invitations := slices.DeleteFunc(links.FindAllString(i.must("setup", "--owner", "olga", "--tenant", "acme", "--name", "Acme"), -1), func(s string) bool { return !strings.Contains(s, "token=") })
	b.join(invitations[1])

	// People from another system.
	b.open("users")
	b.click("Import")
	b.sees("CSV with the names of the columns")
	b.js("paste a table", typing+`write(document.querySelector('textarea[aria-label="Content"]'), 'username,name,attributes.team\nada,Ada Lovelace,math\nolga,Another Olga,\nbob,Bob,'); return true;`)
	b.accessible("import")
	b.click("Check")
	b.sees("Import 2 users?", "1 user will be left out", "olga")
	b.clean("import, checked")
	b.click("Import")
	b.sees("2 users imported", "Ada Lovelace", "Bob")

	// Somebody else is faster.
	b.js("open the person", `const e = [...document.querySelectorAll('main a')].find(e => e.textContent === 'Bob'); e?.click(); return !!e;`)
	b.click("Edit")
	b.sees("Edit bob")
	b.js("meanwhile, in another window", `if (!window.sent) { window.sent = 1; const base = document.body.dataset.base, h = { 'X-Requested-With': 'fetch', 'Content-Type': 'application/json' };
		fetch(base + '/api/v1/users?search=bob', { headers: h }).then(r => r.json()).then(l => fetch(base + '/api/v1/users/' + l.items[0].id, { method: 'PATCH', headers: h, body: '{"name":"Robert"}' })).then(r => { window.sent = r.ok ? 2 : 3; }); }
		return window.sent === 2;`)
	b.fill("Name", "Bobby")
	b.click("Save")
	b.sees("Somebody else has changed this")
	b.forget() // the refusal

	// Networks.
	b.open("organization")
	b.sees("Networks for administration")
	b.fill("Networks", "198.51.100.0/24")
	b.click("Save")
	b.sees("127.0.0.1")
	b.fill("Networks", "127.0.0.0/8")
	b.click("Save")
	b.sees("Settings saved")

	// Mails in other words.
	b.js("edit the invitation", `const e = document.querySelector('button[aria-label="Edit Invitation"]'); e?.click(); return !!e;`)
	b.sees("The text needs {link}")
	b.accessible("mail text")
	b.fill("Subject", "Willkommen bei {organization}")
	b.click("Save")
	b.sees("The text was saved", "Your text", "Willkommen bei")
	b.js("back to the usual text", `const e = document.querySelector('button[aria-label="Usual text for Invitation"]'); e?.click(); return !!e;`)
	b.click("Use the usual text")
	b.sees("The usual text is back")
	b.forget()
}

// What somebody entered is not lost, and what is chosen counts like what is typed.
func TestConsoleKeeps(t *testing.T) {
	i := install(t)
	b := i.screen()
	invitations := slices.DeleteFunc(links.FindAllString(i.must("setup", "--owner", "olga", "--tenant", "acme", "--name", "Acme"), -1), func(s string) bool { return !strings.Contains(s, "token=") })
	b.join(invitations[1])

	// A wizard keeps what is right of a step that is not finished, and asks again on the way forward.
	b.open("connections")
	b.click("Connect provider")
	b.js("choose the general one", `const e = [...document.querySelectorAll('.offers a')].find(e => e.textContent.includes('Another provider')); e?.click(); return !!e;`)
	b.sees("Redirect URI")
	b.fill("Button name", "Partner")
	b.click("Next")
	b.fill("Client ID", "acme-at-partner") // and no address
	b.click("Back")
	b.sees("Redirect URI")
	b.click("Next")
	b.js("the client is still there", `return [...document.querySelectorAll('.wizard input')].some(e => e.value === 'acme-at-partner');`)
	b.js("only the steps that are finished can be opened", `return document.querySelectorAll('.steps-nav button').length === 1;`)
	b.do(chromedp.Evaluate[chromedp.Void](`location.hash = 'apps'`))
	b.click("Leave")

	// A version that cannot be submitted is saved once, and one goes on with that.
	b.click("New application")
	b.fill("Short name (optional)", "docs")
	b.fill("Name", "Documents")
	b.click("Create application")
	b.sees("Finish setting up")
	b.open("apps/docs/policies/new")
	b.sees("No problems found")
	b.js("break the policy", typing+`const e = document.querySelector('.editor textarea'); write(e, e.value + '\n@id("closed") forbid (principal, action, resource);'); return true;`)
	b.sees("cannot be submitted yet")
	b.click("Submit for review")
	b.js("at the page of the draft", `return /^#apps\/docs\/policies\/\d+$/.test(location.hash);`)
	b.sees("Draft")
	b.forget() // the refusal

	// Something chosen from a list has to be saved as well.
	b.js("a client with a page of its own", `if (!window.sent) { window.sent = 1; fetch(document.body.dataset.base + '/api/v1/applications/docs/clients', { method: 'POST', headers: { 'X-Requested-With': 'fetch', 'Content-Type': 'application/json' },
		body: JSON.stringify({ client_name: 'Website', redirect_uris: ['https://docs.example.com/callback'], client_uri: 'https://docs.example.com' }) }).then(async r => { window.sent = r.ok ? 2 : await r.text(); }); }
		if (typeof window.sent === 'string') throw Error(window.sent);
		return window.sent === 2;`)
	b.open("authentication")
	b.js("nothing to save yet", `return !!document.querySelector('.sheet') && !document.querySelector('.save-bar');`)
	b.js("choose without typing", `const e = [...document.querySelectorAll('.sheet .field')].find(e => e.querySelector('label')?.textContent === 'Application (optional)'), o = e?.querySelector('[role=option]'); if (!o) { e?.querySelector('input[role=combobox]')?.click(); return false; } o.click(); return true;`)
	b.sees("You have unsaved changes")
	b.click("Discard")

	b.open("users/search/nobody-has-this-name")
	b.sees("Nothing matches")
	b.click("Clear filters")
	b.js("the word is gone too", `return document.querySelector('.find-in input').value === '' && document.querySelector('main table')?.innerText.includes('olga');`)
	b.clean("filters cleared")

	// Whoever has no passkeys here is told so, and nobody is asked for a password that does not exist.
	b.js("without passwords", `if (!window.off) { window.off = 1; fetch(document.body.dataset.base + '/api/v1/tenant', { method: 'PATCH', headers: { 'X-Requested-With': 'fetch', 'Content-Type': 'application/json' },
		body: '{"settings":{"login":{"no_password":true}}}' }).then(async r => { window.off = r.ok ? 2 : await r.text(); }); }
		if (typeof window.off === 'string') throw Error(window.off);
		return window.off === 2;`)
	p := i.person()
	p.open(i.origin+"/t/acme/login").sees("Passkeys need JavaScript", "This browser cannot use passkeys")
	p.submit("login", "login", "olga").sees("Use a passkey or another way to sign in.")
}

// Providers, webhooks and roles are set up by choosing and never by writing JSON; each of them is tried against
// something that really answers.
func TestConsoleWizards(t *testing.T) {
	i := install(t)
	b := i.screen()
	invitations := slices.DeleteFunc(links.FindAllString(i.must("setup", "--owner", "olga", "--tenant", "acme", "--name", "Acme"), -1), func(s string) bool { return !strings.Contains(s, "token=") })
	b.join(invitations[1])
	b.sees("Only one person owns this organization")

	// A provider: the other tenant of this server speaks OpenID Connect too.
	b.open("connections")
	b.click("Connect provider")
	b.sees("Not verified", "Facebook has no complete OpenID Connect service")
	b.js("what cannot be connected cannot be chosen", `return ![...document.querySelectorAll('.offers a')].some(a => a.textContent.includes('Facebook'));`)
	b.js("choose the general one", `const e = [...document.querySelectorAll('.offers a')].find(e => e.textContent.includes('Another provider')); e?.click(); return !!e;`)
	b.sees("Redirect URI", "/t/acme/login/callback/oidc", "Register a confidential web application")
	b.fill("Button name", "Partner")
	b.fill("Short name", "partner")
	b.sees("/t/acme/login/callback/partner")
	b.click("Next")
	b.fill("Issuer address", "http://"+i.host+"/t/nowhere")
	b.fill("Client ID", "acme-at-partner")
	b.fill("Client secret", "not-for-the-screen")
	b.click("Next")
	b.sees("Who may sign in through it")
	b.click("Next")
	b.sees("Nothing is saved yet")
	b.click("Test connection")
	b.sees("Find the provider", "Failed.", "People could not sign in like this")
	b.clean("provider that does not answer")
	b.click("Back")
	b.click("Back")
	b.fill("Issuer address", "http://"+i.host+"/t/system")
	b.click("Next")
	b.fill("Only people who already have an account here", "on")
	b.click("Next")
	b.click("Test connection")
	b.sees("Read its keys", "Works.")
	b.click("Connect provider")
	b.sees("The provider is connected", "Saved, and never shown", "Needs an existing account")
	b.js("the secret is nowhere", `return !document.documentElement.innerHTML.includes('not-for-the-screen');`)
	b.clean("provider")
	b.menu("More actions for the provider", "Disable")
	b.click("Disable")
	b.sees("Partner is disabled")
	b.click("Edit")
	b.fill("Button name", "Partner Ltd")
	b.click("Save changes")
	b.sees("The provider was changed", "Partner Ltd")
	b.menu("More actions for the provider", "New client secret")
	b.fill("Client secret", "another-one")
	b.click("Replace")
	b.sees("The new one is used from now on", "An identity provider was changed")

	// A key instead: no secret is asked for, and the address for the provider is shown.
	b.click("Edit")
	b.click("Next")
	b.fill("Last day of the secret (optional)", "2030-01-31")
	b.click("Advanced")
	b.fill("How Wardreeve proves itself", "key")
	b.click("Save changes")
	b.sees("A key does not expire")
	b.fill("Last day of the secret (optional)", "")
	b.clean("provider with a key")
	b.click("Save changes")
	b.sees("The provider was changed", "often called “JWKS URL”", "/t/acme/login/callback/partner/keys")
	b.clean("provider by key")

	// A program that needs no secret, because its platform speaks for it.
	b.js("a program", `if (window.job) return !!window.job.client_id; const post = (path, v) => fetch('/t/acme/api/v1/' + path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' }, body: JSON.stringify(v) });
		window.job = {}; post('applications', { slug: 'jobs', name: 'Jobs' }).then(() => post('applications/jobs/clients', { client_name: 'Nightly', grant_types: ['client_credentials'], token_endpoint_auth_method: 'client_secret_basic', scopes: ['authz.check'] })).then(r => r.json()).then(c => { window.job = c; });`)
	b.js("its credentials", `location.hash = '#apps/jobs/clients/' + window.job.client_id + '/credentials'; return true;`)
	b.click("Sign in without a secret")
	b.clean("client without a secret")
	b.click("Save")
	b.sees("“Repository” is required")
	b.fill("Repository", "acme/shop")
	b.fill("Branch or environment", "environment:production")
	b.fill("IDs of owner and repository (optional)", "12/345")
	b.click("Save")
	b.sees("can sign in without a secret now", "GitHub Actions", "repo:acme@12/shop@345:environment:production")
	b.click("Add")
	b.js("Kubernetes", `const e = document.querySelector("dialog[open] input[type=radio][value=kubernetes]"); e?.click(); return !!e;`)
	b.fill("Namespace", "shop")
	b.fill("Service account of the pods", "api")
	b.fill("Issuer of the cluster", "https://cluster.example.com")
	b.fill("Address of its keys", "https://cluster.example.com/openid/v1/jwks")
	b.click("Save")
	b.sees("system:serviceaccount:shop:api")
	b.clean("client that is trusted")
	b.click("Add")
	b.js("a certificate", `const e = document.querySelector("dialog[open] input[type=radio][value=certificate]"); e?.click(); return !!e;`)
	b.fill("Name in the certificate", "job.example.com")
	b.sees("This stops working", "GitHub Actions", "system:serviceaccount:shop:api")
	b.clean("one way instead of another")
	b.click("Cancel")
	b.click("Use a secret")
	b.sees("Use a secret again?")
	b.js("yes", `document.querySelector('dialog[open] button.danger, dialog[open] button.primary').click(); return true;`)
	b.sees("Copy it now", "ags_")
	b.click("Close")
	b.sees("New secret")

	// A dialog with many parts, from right to left and in the language with the longest words.
	speak := func(l string) {
		b.js("speak "+l, `const l = '`+l+`'; if (document.documentElement.lang === l) return document.readyState === 'complete' && !window.asked;
			if (!window.asked) { window.asked = 1; fetch('/t/acme/language', { method: 'POST', body: new URLSearchParams({ language: l, back: '/account/' }) }).then(() => location.reload()); }
			return false;`)
	}
	for _, l := range []string{"ar", "de"} {
		speak(l)
		var texts map[string]string
		if data, err := i18n.Console(l); err != nil || json.Unmarshal(data, &texts) != nil {
			t.Fatal(l, err)
		}
		b.click(texts["Sign in without a secret"])
		b.clean("client without a secret in " + l)
	}
	speak("en")

	// People find the applications of the organization on their own page.
	b.js("an application", `if (window.made) return window.made.ok; const post = (path, v) => fetch('/t/acme/api/v1/' + path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' }, body: JSON.stringify(v) });
		window.made = {}; post('applications', { slug: 'docs', name: 'Documents' }).then(() => post('applications/docs/clients', { client_name: 'Team wiki', trusted: true, client_uri: 'https://wiki.example.com/', redirect_uris: ['https://wiki.example.com/cb'], grant_types: ['authorization_code'], scopes: ['openid'] })).then(r => { window.made = r; });`)
	b.do(chromedp.Navigate("http://" + i.host + "/t/acme/account/#applications"))
	b.sees("Open an application", "Team wiki", "wiki.example.com")
	b.clean("account with applications")
	b.do(chromedp.Navigate("http://" + i.host + "/t/acme/console/#connections"))
	b.sees("Partner Ltd")
	b.forget() // the address where nobody answered

	// A webhook with a receiver, which refuses at first.
	var mu sync.Mutex
	got, status := []string{}, 500
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, r.Header.Get("Webhook-Signature")+" "+string(body))
		w.WriteHeader(status)
	}))
	defer receiver.Close()
	b.open("webhooks")
	b.click("Add webhook")
	b.fill("Endpoint URL", receiver.URL)
	b.click("Next")
	b.click("Next")
	b.sees("Choose at least one event")
	b.js("search events", typing+`write(document.querySelector('input[aria-label="Search events"]'), 'role was'); return true;`)
	b.sees("A role was assigned", "A role was removed from someone")
	b.click("Select the 4 shown")
	b.sees("4 of")
	b.js("not the deletion", `const e = [...document.querySelectorAll('.choices label')].find(e => e.textContent.trim().startsWith('A role was deleted')); e?.querySelector('input').click(); return !!e;`)
	b.sees("3 of")
	b.clean("choosing events")
	b.click("Next")
	b.sees("3 events", "A role was assigned")
	b.click("Create webhook")
	b.sees("Signing secret", "whsec_")
	b.click("Close")
	b.sees("Roles and access (3)", "Nothing was sent yet")
	b.click("Send test")
	b.js("a failure is told", `if (document.body.innerText.includes('Retrying')) return true; [...document.querySelectorAll('button')].find(e => e.textContent === 'Refresh' && !e.disabled)?.click(); return false;`)
	b.clean("webhook that fails")
	mu.Lock()
	status = 204
	mu.Unlock()
	b.click("Retry now")
	b.js("delivered", `if ([...document.querySelectorAll('td .tag')].some(e => e.textContent === 'Delivered')) return true; [...document.querySelectorAll('button')].find(e => e.textContent === 'Refresh' && !e.disabled)?.click(); return false;`)
	b.click("Failed")
	b.sees("No messages with this result")
	b.menu("More actions for the webhook", "New signing secret")
	b.click("Create secret")
	b.sees("Signing secret")
	b.click("Close")
	mu.Lock()
	if len(got) < 2 || !strings.HasPrefix(got[0], "v1,") || !strings.Contains(got[0], `"webhook.test"`) {
		t.Errorf("the receiver got %q", got)
	}
	mu.Unlock()

	// A field that chooses is used with the keyboard alone, and says what is going on.
	b.open("users")
	b.click("Add user")
	b.fill("Username", "ursula") // no hexadecimal digits: service accounts are found by their IDs too
	b.click("Add user")
	b.click("Close")
	b.sees("Sign-in methods")
	b.open("assignments")
	b.click("Assign role")
	b.js("in the field", `const e = document.querySelector('dialog [role=combobox]'); e?.focus(); return document.activeElement === e && e.getAttribute('aria-expanded') === 'false';`)
	b.do(chromedp.KeyEvent("ur"))
	b.js("the first match is marked", `const e = document.activeElement, o = document.getElementById(e.getAttribute('aria-activedescendant')); return e.getAttribute('aria-expanded') === 'true' && o?.getAttribute('aria-selected') === 'true' && o.textContent.startsWith('ursula');`)
	b.press("\r")
	b.js("chosen, and the dialog is still there", `return document.querySelector('dialog[open] .chosen')?.textContent === 'ursula' && document.activeElement.getAttribute('aria-expanded') === 'false';`)
	b.do(chromedp.KeyEvent("\b"))
	b.js("taken back", `return !document.querySelector('dialog[open] .chosen');`)
	b.click("Cancel")

	// Whoever develops can have the IDs.
	b.open("developers/identifiers")
	b.fill("Show identifiers and raw data", "on")
	b.sees("Technical view")
	b.open("users")
	b.js("IDs stand beside the names", `return /[0-9a-f]{8}-[0-9a-f]{4}-/.test(document.querySelector('main table').innerText);`)
	id, err := chromedp.Run(b.ctx, chromedp.Evaluate[string](`document.querySelector('main table code.id').innerText`))
	if err != nil {
		t.Fatal(err)
	}
	b.open("developers/identifiers")
	b.fill("ID", id)
	b.click("Look up")
	b.sees("Person ")
	b.js("found", `return !!document.querySelector('main li a[href^="#users/"]');`)
	b.click("Technical view")
	b.open("users")
	b.clean("users without IDs again")
}

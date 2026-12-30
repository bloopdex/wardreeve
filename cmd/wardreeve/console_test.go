package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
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
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.errors) > 0 {
		s.Errorf("%s: errors in the browser:\n%s", where, strings.Join(s.errors, "\n"))
		s.errors = nil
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
	b.sees("Needs attention", "Only one person owns this organization", "Active people")
	b.clean("overview")

	// Every page of the console.
	for _, hash := range []string{"overview", "status", "authentication", "sessions", "developers", "developers/libraries", "developers/cli", "developers/api", "developers/tokens", "developers/webhooks", "developers/errors", "explorer/whatif", "users", "groups", "services", "apps", "explorer", "roles", "assignments", "requests", "requests/unchecked", "reviews", "analysis", "organization", "connections", "webhooks", "keys", "audit", "nonsense"} {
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
	b.click("Console")
	b.js("the console again", `return location.pathname === '/t/acme/console/' && !!document.getElementById('nav')?.children.length;`)

	// People and groups.
	b.open("users")
	b.click("New user")
	b.clean("dialog")
	b.fill("Username", "ulf")
	b.fill("Name", "Ulf <script>alert(1)</script>")
	b.click("Create")
	b.sees("The invitation", "token=")
	b.click("Close")
	b.sees("Remove passkeys and second factors", "<script>alert(1)</script>")
	b.clean("user")
	b.open("groups")
	b.click("New group")
	b.fill("Name", "Writers")
	b.click("Create")
	b.click("Add a person")
	b.fill("Username or email", "nobody")
	b.click("Add")
	b.sees("There is no user")
	b.fill("Username or email", "ulf")
	b.click("Add")
	b.sees("Ulf")
	b.clean("group")

	// An application, its policies from the first draft to the published version.
	b.open("apps")
	b.click("New application")
	b.fill("Short name", "docs")
	b.fill("Name", "Documents")
	b.click("Create")
	b.sees("No clients")
	b.click("New client")
	b.fill("Name", "Web")
	b.fill("Addresses to return to after signing in", "https://docs.example.com/back")
	b.click("Create")
	b.sees("The client secret")
	b.click("Close")
	b.sees("Proves itself with", "client_secret_basic")
	b.clean("client")
	b.open("apps/docs/policies")
	b.click("Write the first version")
	b.sees("This version is sound. 3 of 3 scenarios pass.")
	b.clean("studio")
	b.js("break the policy", typing+`const e = document.querySelector('.editor textarea'); write(e, e.value + '\npermit (principal'); return true;`)
	b.sees("cannot be submitted yet")
	b.js("mend the policy", typing+`const e = document.querySelector('.editor textarea'); write(e, e.value.slice(0, e.value.lastIndexOf('\npermit'))); return true;`)
	b.sees("This version is sound")
	b.fill("What changed and why", "First version")
	b.click("Submit for review")
	b.sees("Version 1 review")
	b.click("Publish")
	b.click("Publish")
	b.sees("Version 1 active")
	b.clean("published version")

	// Give access and ask why.
	b.open("apps/docs/relations")
	b.click("New relationship")
	b.fill("Type of object", "docs.document")
	b.fill("Its ID", "7")
	b.fill("Relation", "viewer")
	b.fill("or members of a group", "Writers")
	b.click("Add")
	b.sees("docs.document:7#viewer@group:")
	b.open("explorer")
	b.fill("Who", "ulf")
	b.fill("ID of the object", "7")
	b.fill("Wants to", "read")
	b.click("Ask")
	b.sees("deny", "the principal is invited")
	b.open("users")
	b.click("ulf")
	b.click("Suspend")
	b.click("Suspend")
	b.click("Activate")
	b.sees("The account is active")
	b.open("explorer")
	b.fill("Who", "ulf")
	b.fill("ID of the object", "7")
	b.fill("Wants to", "read")
	b.click("Ask")
	b.sees("allow", "this allows it")
	b.clean("explorer")
	b.fill("Wants to", "write")
	b.click("Ask")
	b.sees("deny", "Relations that would allow it")
	b.open("explorer/who")
	b.fill("ID of the object", "7")
	b.fill("Wants to", "read")
	b.click("Ask")
	b.js("find ulf", `return [...document.querySelectorAll('main td a')].some(x => x.textContent === 'ulf');`)
	b.open("explorer/what")
	b.fill("Who", "ulf")
	b.fill("Wants to", "read")
	b.click("Ask")
	b.js("find 7", `return [...document.querySelectorAll('main td code')].some(x => x.textContent === '7');`)
	b.open("explorer/graph/docs.document/7")
	b.sees("Who reaches it")
	b.js("a drawing", `return document.querySelectorAll('svg.graph rect').length >= 3;`)
	b.clean("graph")

	// Settings are kept; a role is assigned and taken away; an access review finds it.
	b.open("organization")
	b.fill("Time zone for policies", "Europe/Berlin")
	b.fill("Color of buttons", "#123456")
	b.click("Save")
	b.sees("The settings are saved")
	b.open("organization")
	b.js("the time zone was kept", `return [...document.querySelectorAll('input')].some(e => e.value === 'Europe/Berlin');`)
	b.open("assignments")
	b.click("Assign to a group")
	b.fill("Name of the group", "Writers")
	b.fill("Role", "auditor")
	b.click("Assign")
	b.sees("Writers", "auditor")
	b.clean("assignments")
	b.open("reviews")
	b.click("Start a review")
	b.click("Start")
	b.sees("entries are open")
	b.clean("review")
	b.open("audit/role.")
	b.sees("role.assigned")
	b.click("Verify")
	b.sees("The log is whole")
	b.click("Close")

	// On a narrow screen in the dark.
	b.do(chromedp.EmulateViewport(360, 740))
	b.open("users")
	b.click("Menu")
	b.js("the menu opens", `return document.querySelector('#nav').checkVisibility();`)
	b.js("nothing sticks out", `return document.documentElement.scrollWidth <= innerWidth;`)
	b.clean("narrow screen")

	b.click("Sign out")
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
	b.sees("Needs attention")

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
	b.sees("Separation of duties", "auditor")

	// What is wrong in a dialog is said there, and what was typed stays.
	b.open("users")
	b.click("New user")
	b.fill("Username", "olga")
	b.click("Create")
	b.js("the reason is in the dialog", `return !!document.querySelector('dialog[open] [role=alert]') && document.querySelector('dialog[open] input[name=username]').value === 'olga';`)
	b.forget() // the refusal
	b.clean("dialog with a problem")
	b.fails("/users", 0)
	b.fill("Username", "ada")
	b.click("Create")
	b.sees("The server cannot be reached")
	b.fails("", 0)
	b.click("Create")
	b.sees("The invitation")
	b.js("read the invitation", `return !!document.querySelector('dialog[open] pre')`)
	ada, err := chromedp.Run(b.ctx, chromedp.Evaluate[string](`document.querySelector('dialog[open] pre').innerText`))
	if err != nil {
		t.Fatal(err)
	}
	b.click("Close")
	b.sees("invited")

	// Something dangerous asks first, and can be called off.
	b.click("Delete")
	b.click("Cancel")
	b.click("Suspend")
	b.click("Suspend")
	b.click("Activate")
	b.sees("The account is active")
	b.open("users")
	b.sees("ada")

	// Roles can be created, given for a while, and simulated away.
	b.open("roles")
	b.click("New role")
	b.fill("Name", "greeter")
	b.click("Save")
	b.sees("between 1 and 1000 permissions")
	b.forget()
	b.fill("Over your applications’ objects", "docs.document:greet")
	b.click("Save")
	b.sees("greeter")
	b.open("assignments")
	b.click("Assign to a person")
	b.fill("Username or email", "ada")
	b.fill("Role", "greeter")
	b.click("Assign")
	b.sees("ada", "greeter")

	// An application with the policies one starts from.
	b.open("apps")
	b.click("New application")
	b.fill("Short name", "docs")
	b.fill("Name", "Documents")
	b.click("Create")
	b.sees("No clients")
	b.open("apps/docs/policies/new")
	b.sees("This version is sound")
	b.js("change the policy", typing+`const e = document.querySelector('.editor textarea'); write(e, e.value + '\n// a thought'); return true;`)
	b.do(chromedp.Evaluate[chromedp.Void](`location.hash = 'users'`))
	b.sees("Leave without saving?")
	b.click("Cancel")
	b.js("the text is still there", `return document.querySelector('.editor textarea').value.endsWith('// a thought');`)
	b.js("suggestions", typing+`const e = document.querySelector('.editor textarea'); e.focus(); write(e, e.value + '\npermit (principal, action == Action::"'); return true;`)
	b.js("offers the actions of the model", `return [...document.querySelectorAll('.offer li')].some(x => x.textContent.includes('write'));`)
	b.js("mend it", typing+`const e = document.querySelector('.editor textarea'); write(e, e.value.slice(0, e.value.lastIndexOf('\npermit'))); return true;`)
	b.sees("This version is sound")
	b.click("Save the draft")
	b.sees("Version 1 draft")
	b.click("Submit for review")
	b.click("Publish")
	b.click("Publish")
	b.sees("Version 1 active")

	// The second version is compared with the first and tried before it answers.
	b.open("apps/docs/relations")
	b.click("New relationship")
	b.fill("Type of object", "docs.document")
	b.fill("Its ID", "7")
	b.fill("Relation", "viewer")
	b.fill("Person", "ada")
	b.click("Add")
	b.sees("docs.document:7#viewer@user:")
	tuple, err := chromedp.Run(b.ctx, chromedp.Evaluate[string](`[...document.querySelectorAll('main td code')].map(x => x.textContent).find(x => x.includes('#viewer@user:'))`))
	if err != nil {
		t.Fatal(err)
	}
	b.open("apps/docs/policies/new")
	b.js("forbid everything", typing+`const e = document.querySelector('.editor textarea'); write(e, e.value + '\n@id("closed") forbid (principal, action, resource);'); return true;`)
	b.sees("cannot be submitted yet", "fail") // the scenario of the owner no longer passes
	b.click("Save the draft")
	b.sees("Version 2 draft")
	b.click("Try a question")
	b.fill("Who", "ada")
	b.fill("ID of the object", "7")
	b.fill("Wants to", "read")
	b.click("Ask both")
	b.sees("The answer changes from allow to deny")
	b.js("the notices are gone", `return !document.querySelector('#toast p');`) // they may cover a button for five seconds
	b.clean("a version tried")
	b.js("the focus is not under the bar", `const e = [...document.querySelectorAll('button')].find(x => x.textContent === 'Try a question');
		scrollBy({ top: e.getBoundingClientRect().top - 5, behavior: 'instant' }); e.focus();
		return e.getBoundingClientRect().top >= document.querySelector('#top').getBoundingClientRect().bottom;`)
	b.open("apps/docs/policies/2")
	b.click("Discard")
	b.click("Remove")
	b.js("the draft is gone", `return location.hash === '#apps/docs/policies' && !document.querySelector('main table').innerText.includes('Version 2');`)

	// What if a relationship went away.
	b.open("explorer/whatif")
	b.fill("Without these relationships", tuple)
	b.fill("Who (optional)", "ada")
	b.fill("ID of the object", "7")
	b.fill("Wants to", "read")
	b.click("Compare")
	b.sees("The answer changes from allow to deny", "Who loses it")
	b.clean("what if")
	b.open("explorer/check")
	b.fill("Who", "ada")
	b.fill("ID of the object", "7")
	b.fill("Wants to", "read")
	b.click("Ask")
	b.sees("allow", "this allows it", "direct") // nothing has changed

	// A token is looked into, never kept.
	b.open("developers/tokens")
	b.fill("Token", "agt_nonsense")
	b.click("Look")
	b.sees("This token is not valid here")

	// Finding a page or a person from anywhere.
	b.click("Search or go toCtrl K")
	b.js("find ada", typing+`const e = document.querySelector('.finder input'); if (!e) return false; if (e.value !== 'ada') write(e, 'ada'); return [...document.querySelectorAll('.finder li')].some(x => x.textContent.includes('ada'));`)
	b.clean("finder")
	b.do(chromedp.KeyEvent("\r"))
	b.sees("Temporary password")

	// The choice of colors stays.
	b.js("dark", `const e = document.querySelector('.theme select'); e.value = 'dark'; e.dispatchEvent(new Event('change', { bubbles: true })); return document.documentElement.dataset.theme === 'dark';`)
	b.do(chromedp.Reload())
	b.js("still dark", `return document.documentElement.dataset.theme === 'dark' && getComputedStyle(document.body).backgroundColor === 'rgb(15, 19, 23)';`)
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
	b.sees("You are signed in as ada", "Profile")
	b.js("no way to the console", `return ![...document.querySelectorAll('a')].some(a => a.href.includes('/console/'));`)
	b.do(chromedp.Navigate("http://" + i.host + "/t/acme/console/#users"))
	b.js("not in the console", `return location.pathname === '/t/acme/account/';`)
	b.sees("There is no such page")
	b.clean("without rights")
}

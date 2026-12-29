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
	"github.com/chromedp/cdproto/log"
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

// fill types into the field with a label.
func (s *screen) fill(label, value string) {
	s.Helper()
	s.js("fill "+label, visible+`const l = [...document.querySelectorAll('label')].find(l => seen(l) && l.textContent.trim() === a); const e = l?.control; if (!e) return false;
		if (e.type === 'checkbox') { if (e.checked !== (b === 'on')) e.click(); return true; }
		e.focus(); e.value = b; e.dispatchEvent(new Event('input', { bubbles: true })); e.dispatchEvent(new Event('change', { bubbles: true })); return true;`, label, value)
}

func (s *screen) open(hash string) {
	s.Helper()
	s.do(chromedp.Evaluate[chromedp.Void](`(h => { if (location.hash === '#' + h) dispatchEvent(new HashChangeEvent('hashchange')); else location.hash = h; })(` + fmt.Sprintf("%q", hash) + `); document.getElementById('main').setAttribute('aria-busy', 'true')`))
	s.js("open "+hash, `return !document.querySelector('[aria-busy=true]') && !!document.querySelector('main h1');`)
}

// clean checks the page against WCAG 2.2 A and AA, and that nothing went wrong behind it.
func (s *screen) clean(where string) {
	s.Helper()
	found, err := chromedp.Run(s.ctx, chromedp.Evaluate[string](s.axe+`;axe.run({runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice']}).then(r => r.violations.map(v => v.id + ': ' + v.help + '\n' + v.nodes.slice(0, 3).map(n => '    ' + n.html.slice(0, 200) + '\n      ' + n.failureSummary).join('\n')).join('\n'))`, chromedp.EvalAwaitPromise))
	if err != nil {
		s.Fatal(where, err)
	}
	if found != "" {
		s.Errorf("%s is not accessible:\n%s", where, found)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.errors) > 0 {
		s.Errorf("%s: errors in the browser:\n%s", where, strings.Join(s.errors, "\n"))
		s.errors = nil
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
	b.sees("My account", "olga")
	b.clean("account")

	// Every page of the console.
	for _, hash := range []string{"account/signin", "account/sessions", "account/access", "account/applications", "account/tokens", "account/activity", "users", "groups", "services", "apps", "explorer", "roles", "assignments", "requests", "requests/unchecked", "reviews", "analysis", "organization", "connections", "webhooks", "keys", "audit", "nonsense"} {
		b.open(hash)
		b.clean(hash)
	}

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
	b.sees("This version is sound. 2 of 2 scenarios pass.")
	b.clean("studio")
	b.js("break the policy", `const e = document.querySelector('.editor textarea'); e.value += '\npermit (principal'; e.dispatchEvent(new Event('input', { bubbles: true })); return true;`)
	b.sees("cannot be submitted yet")
	b.js("mend the policy", `const e = document.querySelector('.editor textarea'); e.value = e.value.slice(0, e.value.lastIndexOf('\npermit')); e.dispatchEvent(new Event('input', { bubbles: true })); return true;`)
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

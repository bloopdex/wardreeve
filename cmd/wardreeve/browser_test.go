package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/server"
	"github.com/bloopdex/wardreeve/internal/testkit"
)

func TestMain(m *testing.M) { defer testkit.DropTemplate(); m.Run() }

// installation is a whole server on a real port, set up and used through the command line.
type installation struct {
	*testing.T
	app    *server.App
	mail   string // directory
	host   string // host:port
	origin string // http:// or https:// and the host
	ctx    context.Context

	journal journal
	log     *slog.Logger
}

// build makes a program for a test. install gives the test a home directory of its own, where the
// compiler would fetch every library again; so it gets the one from before.
func build(t *testing.T, pkg string) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), filepath.Base(pkg)+".exe") // Windows wants the ending, others do not mind
	c := exec.Command("go", "build", "-o", exe, pkg)
	c.Env = environment
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return exe
}

var environment = os.Environ()

func install(t *testing.T, cert ...tls.Certificate) *installation {
	t.Helper()
	return installOn(t, testkit.Database(t), cert...)
}

// installOn uses the database at an address, whose tables are up to date.
func installOn(t *testing.T, database string, cert ...tls.Certificate) *installation {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	i := &installation{T: t, mail: t.TempDir(), host: fmt.Sprintf("localhost:%d", port), ctx: t.Context()}
	if i.origin = "http://" + i.host; len(cert) > 0 {
		i.origin = "https://" + i.host
		ln = tls.NewListener(ln, &tls.Config{Certificates: cert})
	}
	home := t.TempDir()
	for k, v := range map[string]string{
		"WARDREEVE_DATABASE_URL": database, "WARDREEVE_MASTER_KEYS": secret.NewKey(), "WARDREEVE_PUBLIC_URL": i.origin, "WARDREEVE_DEV": "true",
		"WARDREEVE_SMTP_URL": "dir:" + i.mail, "WARDREEVE_MAIL_FROM": "wardreeve@example.com", "WARDREEVE_HASH_PARALLEL": "4", "WARDREEVE_LOG_LEVEL": "warn", "WARDREEVE_DATABASE_CONNECTIONS": "8",
		"AppData": home, "XDG_CONFIG_HOME": home, "HOME": home, "WARDREEVE_ISSUER": "", "WARDREEVE_API_TOKEN": "",
	} {
		t.Setenv(k, v)
	}
	c, err := server.Load(os.Environ())
	if err != nil {
		t.Fatal(err)
	}
	if i.app, err = server.Open(t.Context(), c, "test"); err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: i.app.Handler()}
	go s.Serve(ln)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { i.app.Worker.Run(ctx); close(done) }()
	before := slog.Default()
	i.log = slog.New(slog.NewJSONHandler(&i.journal, &slog.HandlerOptions{Level: slog.LevelDebug}))
	slog.SetDefault(i.log)
	t.Cleanup(func() {
		s.Close()
		stop()
		<-done
		i.app.Close()
		slog.SetDefault(before)
		// OP-04: whatever the test did, no password, token, code or link of it is in the log.
		i.journal.Lock()
		defer i.journal.Unlock()
		if !t.Skipped() && !strings.Contains(i.journal.b.String(), `"msg":"request"`) {
			t.Error("the log was not captured")
		}
		if found := regexp.MustCompile(`ag[a-z]_[\w-]{20}|eyJ[\w-]{20}|correct horse|[?&](token|code|state)=.`).FindString(i.journal.b.String()); found != "" {
			t.Errorf("the log has a secret: %q", found)
		}
	})
	return i
}

// journal is the log of a server under test.
type journal struct {
	sync.Mutex
	b bytes.Buffer
}

func (j *journal) Write(p []byte) (int, error) {
	j.Lock()
	defer j.Unlock()
	return j.b.Write(p)
}

// wardreeve runs a command and returns what it printed and its exit code.
func (i *installation) wardreeve(args ...string) (string, int) {
	i.Helper()
	r, w, _ := os.Pipe()
	out, errs := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	text := make(chan string)
	go func() { b, _ := io.ReadAll(r); text <- string(b) }()
	code := run(i.ctx, args)
	os.Stdout, os.Stderr = out, errs
	w.Close()
	slog.SetDefault(i.log) // commands set their own
	return <-text, code
}

func (i *installation) must(args ...string) string {
	i.Helper()
	out, code := i.wardreeve(args...)
	if code != 0 {
		i.Fatalf("wardreeve %s: exit code %d\n%s", strings.Join(args, " "), code, out)
	}
	return out
}

var links = regexp.MustCompile(`https?://localhost:\d+/\S+`)

// letter waits for a message and returns its text.
func (i *installation) letter(about string) string {
	i.Helper()
	for range 200 {
		files, _ := filepath.Glob(filepath.Join(i.mail, "*.txt"))
		for _, f := range files {
			if b, _ := os.ReadFile(f); strings.Contains(string(b), about) {
				os.Remove(f)
				// Quoted-printable, as far as these messages need it.
				return strings.ReplaceAll(strings.ReplaceAll(string(b), "=\r\n", ""), "=3D", "=")
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	i.Fatalf("no message about %q arrived", about)
	return ""
}

// person is somebody with a browser and a passkey.
type person struct {
	*installation
	http *http.Client
	key  *testkit.Authenticator
	at   *url.URL // address of the present page
	page string
	head http.Header
	code int
}

func (i *installation) person() *person {
	jar, _ := cookiejar.New(nil)
	insecure := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // the certificates of tests
	return &person{installation: i, http: &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: insecure}, key: &testkit.Authenticator{Origin: i.origin, RPID: "localhost", UV: true}}
}

func (p *person) send(r *http.Request) *person {
	p.Helper()
	a, err := p.http.Do(r)
	if err != nil {
		p.Fatal(err)
	}
	defer a.Body.Close()
	b, _ := io.ReadAll(a.Body)
	p.at, p.page, p.head, p.code = a.Request.URL, string(b), a.Header, a.StatusCode
	if strings.HasPrefix(a.Header.Get("Content-Type"), "text/html") && p.at.Host == p.host && a.Header.Get("Location") == "" {
		p.decent()
	}
	return p
}

// decent checks what must be true of every page.
func (p *person) decent() {
	p.Helper()
	csp := p.head.Get("Content-Security-Policy")
	if strings.Contains(csp, "'sha256-") && strings.Contains(csp, "default-src 'none'; frame-ancestors 'none'; base-uri 'none'") {
		return // the page of response_mode=form_post
	}
	for _, want := range []string{"default-src 'none'", "script-src 'self';", "style-src 'self';", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			p.Errorf("%s: the policy lacks %s: %s", p.at, want, csp)
		}
	}
	if p.head.Get("Cache-Control") != "no-store" || p.head.Get("X-Content-Type-Options") != "nosniff" || p.head.Get("X-Frame-Options") != "DENY" {
		p.Errorf("%s: headers are missing: %v", p.at, p.head)
	}
	if strings.Contains(csp, "require-trusted-types-for") && p.head.Get("Cross-Origin-Opener-Policy") != "same-origin" {
		p.Errorf("%s: another page can keep a hold of this window", p.at)
	}
	if regexp.MustCompile(`(?i)<script[^>]*>[^<]|\son\w+=|\sstyle=|javascript:`).MatchString(p.page) {
		p.Errorf("%s: the page contains code or styles that its policy forbids", p.at)
	}
	if n := strings.Count(p.page, "<h1>"); n > 1 || !strings.Contains(p.page, `<html lang="en">`) || !strings.Contains(p.page, "<title>") {
		p.Errorf("%s: the page lacks its language, title or has %d headings", p.at, n)
	}
	for _, m := range regexp.MustCompile(`<input[^>]*>`).FindAllString(p.page, -1) {
		id := regexp.MustCompile(` id="([^"]+)"`).FindStringSubmatch(m)
		if !strings.Contains(m, "hidden") && (id == nil || !strings.Contains(p.page, `<label for="`+id[1]+`"`)) {
			p.Errorf("%s: a field has no label: %s", p.at, m)
		}
	}
}

func (p *person) open(address string) *person {
	p.Helper()
	if strings.HasPrefix(address, "/") {
		address = p.origin + address
	}
	r, err := http.NewRequest("GET", address, nil)
	if err != nil {
		p.Fatal(err)
	}
	return p.send(r)
}

func (p *person) post(address string, form url.Values) *person {
	p.Helper()
	r, _ := http.NewRequest("POST", address, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", p.origin)
	return p.send(r)
}

var forms = regexp.MustCompile(`(?s)<form.*?</form>`)
var attr = func(tag, name string) string {
	if m := regexp.MustCompile(`[ <]` + name + `="([^"]*)"`).FindStringSubmatch(tag); m != nil {
		return html.UnescapeString(m[1])
	}
	return ""
}

// form finds the form on the page that contains a text, and its hidden values.
func (p *person) form(with string) (action string, values url.Values, all string) {
	p.Helper()
	for _, f := range forms.FindAllString(p.page, -1) {
		if !strings.Contains(f, with) {
			continue
		}
		values = url.Values{}
		for _, in := range regexp.MustCompile(`<input[^>]*>`).FindAllString(f, -1) {
			if n := attr(in, "name"); n != "" {
				values.Add(n, attr(in, "value"))
			}
		}
		u, _ := p.at.Parse(attr(f, "action"))
		return u.String(), values, f
	}
	p.Fatalf("%s has no form with %q:\n%s", p.at, with, p.page)
	return
}

// submit fills in the form that contains a text, and sends it. Values are name, value, ...
func (p *person) submit(with string, fill ...string) *person {
	p.Helper()
	action, v, _ := p.form(with)
	for n := 0; n < len(fill); n += 2 {
		v.Set(fill[n], fill[n+1])
	}
	return p.post(action, v)
}

// passkey does what passkey.js does.
func (p *person) passkey() *person {
	p.Helper()
	action, v, f := p.form("data-passkey")
	keep := *p
	raw := p.post(attr(f, "data-options"), url.Values{}).page
	if p.code != 200 {
		p.Fatalf("no options: %s", raw)
	}
	p.at, p.page = keep.at, keep.page
	var opt any
	json.Unmarshal([]byte(raw), &opt)
	if attr(f, "data-passkey") == "create" {
		v.Set("response", string(p.key.Register(opt)))
	} else {
		p.key.Count++
		v.Set("response", string(p.key.Sign(opt)))
	}
	return p.post(action, v)
}

func (p *person) sees(texts ...string) *person {
	p.Helper()
	for _, s := range texts {
		if !strings.Contains(html.UnescapeString(p.page), s) {
			p.Fatalf("%s (%d) does not show %q:\n%s", p.at, p.code, s, p.page)
		}
	}
	return p
}

func (p *person) lands(path string) *person {
	p.Helper()
	if at := p.at.String(); !strings.HasSuffix(at, path) {
		p.Fatalf("at %s (%d), not %s:\n%s", at, p.code, path, p.page)
	}
	return p
}

// accept follows an invitation and makes a passkey.
func (p *person) accept(link string) *person {
	p.Helper()
	p.open(link).sees("Continue")
	return p.submit("token").passkey()
}

// call uses the API the way the console does.
func (p *person) call(tenant, method, path string, in, out any) int {
	p.Helper()
	b, _ := json.Marshal(in)
	if in == nil {
		b = nil
	}
	r, _ := http.NewRequest(method, p.origin+"/t/"+tenant+path, bytes.NewReader(b))
	r.Header.Set("X-Requested-With", "fetch")
	r.Header.Set("Content-Type", "application/json")
	a, err := p.http.Do(r)
	if err != nil {
		p.Fatal(err)
	}
	defer a.Body.Close()
	raw, _ := io.ReadAll(a.Body)
	if a.StatusCode >= 300 {
		p.Logf("%s %s: %d %s", method, path, a.StatusCode, raw)
	} else if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			p.Fatal(err)
		}
	}
	return a.StatusCode
}

func (p *person) do(tenant, method, path string, in, out any) {
	p.Helper()
	if s := p.call(tenant, method, path, in, out); s >= 300 {
		p.Fatalf("%s %s: %d", method, path, s)
	}
}

// started is an installation with a tenant acme and its signed-in owner olga.
func started(t *testing.T, cert ...tls.Certificate) (*installation, *person) {
	t.Helper()
	return install(t, cert...).started()
}

func (i *installation) started() (*installation, *person) {
	t := i.T
	t.Helper()
	out := i.must("setup", "--owner", "olga", "--tenant", "acme", "--name", "Acme")
	invitations := slices.DeleteFunc(links.FindAllString(out, -1), func(s string) bool { return !strings.Contains(s, "token=") })
	if len(invitations) != 2 {
		t.Fatal(out)
	}
	olga := i.person()
	olga.accept(invitations[1]).sees("Keep your recovery codes")
	olga.open(attr(regexp.MustCompile(`<a class="button[^>]*>`).FindString(olga.page), "href")).sees("Now sign in with it")
	olga.passkey().lands("/t/acme/console/")
	return i, olga
}

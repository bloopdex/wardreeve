package main

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/client"
)

// The example application of every client library works with a real server: sign-in, decisions,
// relationships, lists, access tokens and both ways of signing out.
func TestExamples(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	goExample, goQuick := build(t, "../../client/example"), build(t, "../../client/example/quickstart")
	i, olga := started(t)
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "docs", "name": "Documents", "audience": "https://docs.test"}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions", m{"model": m{"types": m{"document": m{"relations": m{"owner": m{"subjects": []string{"user"}}}, "actions": m{"read": []string{"owner"}}}}}}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/submit", nil, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/activate", nil, nil)
	var ulf struct{ ID, Link string }
	olga.do("acme", "POST", "/api/v1/users", m{"username": "ulf", "status": "invited"}, &ulf)
	person := i.person()
	person.accept(ulf.Link).sees("Keep your recovery codes")

	// Another application of the same person, which uses the API of the examples.
	issuer := "http://" + i.host + "/t/acme"
	var other struct {
		ID string `json:"client_id"`
	}
	olga.do("acme", "POST", "/api/v1/applications/docs/clients", m{"client_name": "App", "redirect_uris": []string{"http://localhost:1/back"}, "token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code"}, "scopes": []string{"openid"}}, &other)
	person.http.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host == "localhost:1" {
			return http.ErrUseLastResponse
		}
		return nil
	}
	lib, err := client.New(issuer, client.Options{ClientID: other.ID})
	if err != nil {
		t.Fatal(err)
	}

	for _, x := range []struct {
		name string
		env  string // names the program that runs it; without it the example is skipped
		dir  string
		args []string
	}{
		{"go", "", ".", []string{goExample}},
		{"typescript", "WARDREEVE_TEST_NODE", "sdk/typescript", []string{"example/app.ts"}},
		{"python", "WARDREEVE_TEST_PYTHON", "sdk/python", []string{"example/app.py"}},
		{"java", "WARDREEVE_TEST_JAVA", "sdk/java", []string{"-cp", "target/classes" + string(os.PathListSeparator) + "target/lib/*", "example/App.java"}},
		{"dotnet", "WARDREEVE_TEST_DOTNET", "sdk/dotnet", []string{"example/bin/app/app.dll"}},
		{"php", "WARDREEVE_TEST_PHP", "sdk/php", []string{"-S", "localhost:PORT", "example/app.php"}},
	} {
		t.Run(x.name, func(t *testing.T) {
			if x.env != "" {
				exe := os.Getenv(x.env)
				if exe == "" {
					if os.Getenv("WARDREEVE_TEST_REQUIRE_SDKS") != "" {
						t.Fatal(x.env + " is not set")
					}
					t.Skip(x.env + " is not set")
				}
				x.args = append([]string{exe}, x.args...)
			}
			ln, err := net.Listen("tcp", "localhost:0")
			if err != nil {
				t.Fatal(err)
			}
			_, port, _ := net.SplitHostPort(ln.Addr().String())
			ln.Close()
			address := "http://localhost:" + port
			for i, a := range x.args {
				x.args[i] = strings.Replace(a, "PORT", port, 1)
			}
			var cl struct {
				ID     string `json:"client_id"`
				Secret string `json:"client_secret"`
			}
			olga.do("acme", "POST", "/api/v1/applications/docs/clients", m{"client_name": x.name, "redirect_uris": []string{address + "/callback"}, "post_logout_redirect_uris": []string{address + "/"}, "backchannel_logout_uri": address + "/signed-out",
				"grant_types": []string{"authorization_code", "client_credentials"}, "scopes": []string{"openid", "profile", "email", "authz.check", "authz.write"}}, &cl)
			cmd := exec.Command(x.args[0], x.args[1:]...)
			cmd.Dir, cmd.Stdout, cmd.Stderr = filepath.Join(root, x.dir), t.Output(), t.Output()
			cmd.Env = append(os.Environ(), "WARDREEVE_ISSUER="+issuer, "WARDREEVE_CLIENT_ID="+cl.ID, "WARDREEVE_CLIENT_SECRET="+cl.Secret, "WARDREEVE_AUDIENCE=https://docs.test", "APP_ADDRESS="+address)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			for n := 0; ; n++ {
				if a, err := http.Get(address + "/"); err == nil {
					a.Body.Close()
					break
				} else if n > 1200 {
					t.Fatal("the example does not answer", err)
				}
				time.Sleep(50 * time.Millisecond)
			}

			p := *person
			p.installation = &installation{T: t, app: i.app, mail: i.mail, host: i.host, origin: i.origin, ctx: i.ctx}
			get := func(path string, status int, text string) {
				t.Helper()
				if p.open(address + path); p.code != status || !strings.Contains(p.page, text) {
					t.Errorf("%s: %d %s, want %d %s", path, p.code, p.page, status, text)
				}
			}
			signIn := func() {
				t.Helper()
				if p.open(address + "/login"); strings.Contains(p.page, "passkey") {
					p.passkey()
				}
				if strings.Contains(p.page, "Allow access?") {
					p.submit("answer", "answer", "allow")
				}
				if p.at.String() != address+"/" || p.page != "Hello ulf" {
					t.Fatalf("sign-in ended at %s: %s", p.at, p.page)
				}
			}
			get("/", 200, "Hello stranger")
			get("/documents", 401, "")
			get("/callback?code=x&state=y", 400, "")
			signIn()
			p.post(address+"/documents", url.Values{"title": {"Plan Ü"}})
			_, rest, _ := strings.Cut(p.page, `"id":`)
			parts := strings.Split(rest, `"`)
			if p.code != 201 || len(parts) < 3 {
				t.Fatalf("no document: %d %s", p.code, p.page)
			}
			get("/documents/"+parts[1], 200, "Plan")
			get("/documents/other", 403, "")
			get("/documents", 200, "Plan")
			get("/api/documents/"+parts[1], 401, "")
			to, login := lib.Begin(client.LoginOptions{Redirect: "http://localhost:1/back", Scope: "openid"})
			if p.open(to); strings.Contains(p.page, "Allow access?") {
				p.submit("answer", "answer", "allow")
			}
			back, _ := url.Parse(p.head.Get("Location"))
			_, tokens, err := lib.Finish(t.Context(), login, back.Query())
			if err != nil {
				t.Fatal(err)
			}
			api := func(id, token string, status int, text string) {
				t.Helper()
				r, _ := http.NewRequest("GET", address+"/api/documents/"+id, nil)
				r.Header.Set("Authorization", "Bearer "+token)
				a, err := http.DefaultClient.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer a.Body.Close()
				if b, _ := io.ReadAll(a.Body); a.StatusCode != status || !strings.Contains(string(b), text) || (status == 401) != (a.Header.Get("WWW-Authenticate") != "") {
					t.Errorf("api: %d %s, want %d", a.StatusCode, b, status)
				}
			}
			api(parts[1], tokens.AccessToken, 200, "Plan")
			api("other", tokens.AccessToken, 403, "")
			api(parts[1], tokens.IDToken, 401, "")

			// The short program that the console shows to developers.
			quick := slices.Clone(x.args)
			if last := &quick[len(quick)-1]; x.name == "go" {
				*last = goQuick
			} else {
				*last = strings.NewReplacer("app/", "quickstart/", "app.", "quickstart.", "App.", "Quickstart.").Replace(*last)
			}
			if x.name == "php" {
				quick = []string{quick[0], quick[len(quick)-1]}
			}
			run := exec.CommandContext(t.Context(), quick[0], quick[1:]...)
			run.Dir, run.Env = cmd.Dir, append(slices.Clone(cmd.Env), "WARDREEVE_PERSON="+ulf.ID)
			if out, err := run.CombinedOutput(); err != nil || !strings.HasPrefix(string(out), "allowed: true") {
				t.Errorf("quickstart: %v %s", err, out)
			}

			// Signing out there ends the session here.
			olga.do("acme", "DELETE", "/api/v1/users/"+ulf.ID+"/sessions", nil, nil)
			for n := 0; p.open(address+"/").page != "Hello stranger"; n++ {
				if n > 200 {
					t.Fatal("the message of the sign-out had no effect")
				}
				time.Sleep(50 * time.Millisecond)
			}
			signIn()
			if p.open(address + "/logout"); p.at.Host != i.host || !strings.Contains(p.page, "Sign out") {
				t.Errorf("sign-out leads to %s", p.at)
			}
			p.open(address + "/")
			if p.page != "Hello stranger" {
				t.Error("still signed in here")
			}
		})
	}
}

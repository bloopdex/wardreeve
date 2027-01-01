package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/client"

	"github.com/jackc/pgx/v5"
)

type m = map[string]any

func write(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

const (
	docsModel    = `{"context":{"closed":"bool?"},"types":{"document":{"relations":{"owner":{"subjects":["user"]},"viewer":{"subjects":["user"]}},"actions":{"read":["owner","viewer"],"write":["owner"]}}}}`
	docsPolicies = "@id(\"no-sundays\")\n@message(\"Closed\")\nforbid (principal, action == Action::\"write\", resource)\nwhen { context has closed && context.closed };\n"
)

// From an empty database to a decision, with nothing but the program and a browser.
func TestCommandLine(t *testing.T) {
	i, olga := started(t)
	if out := i.must("setup", "--owner", "olga", "--tenant", "acme"); strings.Count(out, "exists already") != 2 {
		t.Errorf("setup is not repeatable: %s", out)
	}
	if out, code := i.wardreeve("whoami"); code != 1 || !strings.Contains(out, "not signed in") {
		t.Errorf("whoami without login: %d %s", code, out)
	}

	// login prints an address; the owner opens it, compares the code and allows it.
	r, w, _ := os.Pipe()
	stderr := os.Stderr
	os.Stderr = w
	done := make(chan error)
	go func() { done <- login(t.Context(), []string{"http://" + i.host + "/t/acme/"}) }()
	buf := make([]byte, 4096)
	n, _ := r.Read(buf)
	os.Stderr = stderr
	link := links.FindString(string(buf[:n]))
	olga.open(link).sees("Connect this device?", "Command line", "olga", "Manage this organization")
	olga.submit("answer", "answer", "allow").sees("The device is connected")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if out := i.must("whoami"); !strings.HasPrefix(out, "olga ") {
		t.Errorf("whoami: %s", out)
	}

	dir := t.TempDir()
	write(t, dir, modelFile, docsModel)
	write(t, dir, policyFile, docsPolicies)
	write(t, dir, scenariosFile, `{"users":{"a":{}},"tuples":["docs.document:1#owner@user:a"],"tests":[{"name":"owner writes","principal":"a","action":"write","resource":{"type":"docs.document","id":"1"},"expect":"allow"},{"name":"not when closed","principal":"a","action":"write","context":{"closed":true},"resource":{"type":"docs.document","id":"1"},"expect":"deny"}]}`)
	i.must("policy", "test", "docs", dir)
	i.must("api", "POST", "applications", `{"slug":"docs","name":"Documents"}`)
	i.must("policy", "push", "docs", dir, "--activate", "--note", "first")
	pulled := filepath.Join(t.TempDir(), "x")
	i.must("policy", "pull", "docs", pulled)
	if b, _ := os.ReadFile(filepath.Join(pulled, policyFile)); string(b) != docsPolicies {
		t.Errorf("pulled policies differ: %s", b)
	}
	write(t, dir, policyFile, "permit (principal, action, resource")
	if out, code := i.wardreeve("policy", "test", "docs", dir); code != 3 || !strings.Contains(out, "PROBLEM") {
		t.Errorf("a broken policy: %d %s", code, out)
	}

	var ulf struct{ ID string }
	json.Unmarshal([]byte(i.must("api", "post", "/api/v1/users", `{"username":"ulf"}`)), &ulf)
	if out, code := i.wardreeve("check", ulf.ID, "read", "docs.document:1"); code != 3 {
		t.Errorf("check before: %d %s", code, out)
	}
	i.must("relations", "add", "docs", "docs.document:1#viewer@user:ulf") // a name does as well as an ID
	if out, code := i.wardreeve("check", "ulf", "read", "docs.document:1"); code != 0 {
		t.Errorf("check by name: %d %s", code, out)
	}
	if out, code := i.wardreeve("check", "nobody", "read", "docs.document:1"); code != 1 || !strings.Contains(out, "there is no user") {
		t.Errorf("check for nobody: %d %s", code, out)
	}
	if out, code := i.wardreeve("check", "user:"+ulf.ID, "read", "docs.document:1", "--explain"); code != 0 {
		t.Errorf("check after: %d %s", code, out)
	}

	if out := i.must("audit", "verify", "acme"); !strings.Contains(out, `"ok": true`) {
		t.Error(out)
	}
	if out := i.must("doctor"); !strings.Contains(out, "ok   secrets and signing keys") {
		t.Error(out)
	}
	i.must("rekey")
	i.must("restored")
	i.must("tenant", "suspend", "acme")
	if olga.open("/t/acme/login"); olga.code != 404 {
		t.Errorf("a suspended tenant answers %d", olga.code)
	}
	i.must("tenant", "resume", "acme")
	i.must("tenant", "limits", "acme", "--users", "9", "--requests", "500")
	i.must("tenant", "limits", "acme", "--users", "8", "--applications", "7")                                                                       // the others stay
	if out := i.must("tenant", "limits", "acme"); !strings.Contains(out, "acme: 500 requests per minute and server, 8 users, 7 applications, 0 ") { // and looking changes nothing
		t.Error(out)
	}
	if out, code := i.wardreeve("tenant", "limits", "acme", "--users", "-1"); code == 0 {
		t.Error(out)
	}
	i.must("tenant", "limits", "acme", "--users", "0", "--requests", "0", "--applications", "0")
	if out := i.must("tenant", "list"); !strings.Contains(out, "acme\tactive") {
		t.Error(out)
	}

	i.must("logout")
	if _, code := i.wardreeve("whoami"); code != 1 {
		t.Error("still signed in after logout")
	}
	for _, bad := range [][]string{{"nonsense"}, {"check", "a"}, {"tenant", "create", "x"}, {"serve", "now"}, {"audit", "read", "acme"}, {"relations", "grow", "docs", "x"}} {
		if _, code := i.wardreeve(bad...); code != 2 {
			t.Errorf("%v: exit code %d, want 2", bad, code)
		}
	}
}

// An application signs a person in, reads their token and asks for decisions.
func TestApplication(t *testing.T) {
	i, olga := started(t)
	issuer := "http://" + i.host + "/t/acme"
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "docs", "name": "Documents", "audience": "https://docs.test"}, nil)
	var v struct{ Version int }
	olga.do("acme", "POST", "/api/v1/applications/docs/versions", m{"model": json.RawMessage(docsModel), "policies": docsPolicies}, &v)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/submit", nil, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/activate", nil, nil)
	var cl struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	const back = "http://localhost:1/back"
	olga.do("acme", "POST", "/api/v1/applications/docs/clients", m{"client_name": "Docs web", "redirect_uris": []string{back}, "post_logout_redirect_uris": []string{"http://localhost:1/bye"},
		"grant_types": []string{"authorization_code", "refresh_token", "client_credentials"}, "scopes": []string{"openid", "profile", "offline_access", "authz.check", "authz.write"}}, &cl)
	var ulf struct{ ID, Link string }
	olga.do("acme", "POST", "/api/v1/users", m{"username": "ulf", "status": "invited"}, &ulf)

	// The person accepts the invitation in one browser and signs in at the application.
	p := i.person()
	p.accept(ulf.Link).sees("Keep your recovery codes")
	stop := func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host == "localhost:1" {
			return http.ErrUseLastResponse
		}
		return nil
	}
	p.http.CheckRedirect = stop
	verifier := strings.Repeat("v", 50)
	sum := sha256.Sum256([]byte(verifier))
	authorize := issuer + "/oauth/authorize?" + url.Values{"response_type": {"code"}, "client_id": {cl.ID}, "redirect_uri": {back}, "scope": {"openid profile offline_access"}, "state": {"st"}, "nonce": {"no"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}.Encode()
	p.open(authorize).sees("Sign in", "Documents")
	p.passkey().sees("Allow access?", "Docs web", "See your name", "localhost:1")
	consent := *p
	p.submit("answer", "answer", "deny")
	if to, _ := url.Parse(p.head.Get("Location")); to.Query().Get("error") != "access_denied" || to.Query().Get("state") != "st" {
		t.Fatalf("refused consent leads to %v", to)
	}
	p.at, p.page = consent.at, consent.page
	if p.submit("answer", "answer", "allow"); p.code == 303 && strings.Contains(p.head.Get("Location"), "code=") {
		t.Error("a consent page can be answered twice")
	}
	p.open(authorize).submit("answer", "answer", "allow")
	to, _ := url.Parse(p.head.Get("Location"))
	if to.Query().Get("code") == "" || to.Query().Get("iss") != issuer {
		t.Fatalf("allowed consent leads to %v", to)
	}

	c, err := client.New(issuer, client.Options{ClientID: cl.ID, ClientSecret: cl.Secret, Audience: "https://docs.test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	grant := url.Values{"grant_type": {"authorization_code"}, "code": {to.Query().Get("code")}, "redirect_uri": {back}, "code_verifier": {verifier}}
	tok, err := c.Grant(ctx, grant)
	if err != nil {
		t.Fatal(err)
	}
	if tok.IDToken == "" || tok.RefreshToken == "" {
		t.Error("tokens are missing")
	}
	claims, err := c.Verify(ctx, tok.AccessToken)
	if err != nil || claims.Subject != ulf.ID || !claims.Has("profile") {
		t.Fatalf("%+v %v", claims, err)
	}
	if _, err := c.Verify(ctx, tok.IDToken); err != client.ErrToken {
		t.Errorf("an ID token as an access token: %v", err)
	}
	if _, err := c.Verify(ctx, tok.AccessToken[:len(tok.AccessToken)-4]+"AAAA"); err != client.ErrToken {
		t.Errorf("a forged token: %v", err)
	}

	// The application's own API, protected by the library.
	docs := http.NewServeMux()
	docs.Handle("/doc/{id}", c.Authenticate(c.Authorize("read", func(r *http.Request) (client.Resource, error) {
		return client.Resource{Type: "docs.document", ID: r.PathValue("id")}, nil
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, _ := client.From(r.Context())
		w.Write([]byte(who.Subject + client.DecisionFrom(r.Context()).Reason))
	}))))
	read := func(token string) int {
		r := httptest.NewRequest("GET", "/doc/1", nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		docs.ServeHTTP(w, r)
		return w.Code
	}
	if a, b, d := read(""), read("nonsense"), read(tok.AccessToken); a != 401 || b != 401 || d != 403 {
		t.Errorf("no token %d, bad token %d, no access %d", a, b, d)
	}
	doc := client.Tuple{Object: client.Ref{Type: "docs.document", ID: "1"}, Relation: "viewer", Subject: client.Subject{Type: "user", ID: ulf.ID}}
	rev, err := c.Write(ctx, "docs", []client.Tuple{doc}, nil)
	if err != nil || rev == "" {
		t.Fatal(rev, err)
	}
	if s := read(tok.AccessToken); s != 200 {
		t.Errorf("with access: %d", s)
	}
	ds, err := c.CheckAll(ctx, rev, client.Question{Principal: ulf.ID, Action: "read", Resource: client.Resource{Type: "docs.document", ID: "1"}},
		client.Question{Principal: ulf.ID, Action: "write", Resource: client.Resource{Type: "docs.document", ID: "1"}})
	if err != nil || !ds[0].Allowed || ds[1].Allowed {
		t.Errorf("%+v %v", ds, err)
	}
	if l, err := c.ListObjects(ctx, client.Question{Principal: ulf.ID, Action: "read", Resource: client.Resource{Type: "docs.document"}}); err != nil || len(l.IDs) != 1 || !l.Complete {
		t.Errorf("%+v %v", l, err)
	}
	if err := c.Forget(ctx, "docs", "document", "1"); err != nil {
		t.Error(err)
	}
	if s := read(tok.AccessToken); s != 403 {
		t.Errorf("after the object is gone: %d", s)
	}

	// Signing out asks first, ends the session, and the application's tokens with it.
	p.open(issuer + "/oauth/logout?" + url.Values{"client_id": {cl.ID}, "post_logout_redirect_uri": {"http://localhost:1/bye"}, "state": {"s"}}.Encode()).sees("Sign out?")
	p.submit("answer", "answer", "yes")
	if l := p.head.Get("Location"); p.code == 303 && l != "http://localhost:1/bye?state=s" {
		t.Errorf("signed out to %s", l)
	}
	// Offline access outlives the session on purpose, until the person withdraws it.
	if _, err := c.Grant(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.RefreshToken}}); err != nil {
		t.Errorf("offline access ended with the session: %v", err)
	}
	if p.open("/t/acme/oauth/authorize?prompt=none&" + strings.SplitN(authorize, "?", 2)[1]); !strings.Contains(p.head.Get("Location"), "login_required") {
		t.Errorf("still signed in: %s", p.head.Get("Location"))
	}
}

// Every way through the sign-in pages.
func TestSignInPages(t *testing.T) {
	i, olga := started(t)
	olga.do("acme", "PATCH", "/api/v1/tenant", m{"settings": m{"branding": m{"color": "#ffcc00", "support": "<b>Ask</b> Uli"}, "login": m{"email_code": true, "sign_up": true, "mfa": "optional"}, "password": m{"min_length": 12}}}, nil)

	// Registration.
	p := i.person()
	p.open("/t/acme/signup").submit("username", "username", "erin", "email", "erin@example.com", "password", "short")
	if p.sees("at least 12").code != 400 || attr(regexp.MustCompile(`<input id="email"[^>]*>`).FindString(p.page), "value") != "erin@example.com" {
		t.Error("a refused registration forgets what was typed")
	}
	const secret = "correct horse battery"
	p.submit("username", "password", secret).sees("Look into your mailbox")
	link := links.FindString(i.letter("/link?token=3D"))
	p.open(link).sees("Finish your registration", "If it was not you").submit("token").sees("Your address is confirmed")
	p.submit(`name="password"`, "login", "erin", "password", secret)
	p = i.person()
	p.open("/t/acme/login?to=x")
	p.sees("<b>Ask</b> Uli")
	if strings.Contains(p.page, "<b>Ask") {
		t.Error("settings are not escaped")
	}

	// Password: wrong, empty, right. The place to come back to stays inside the console.
	p.open("/t/acme/login?to=" + url.QueryEscape("//evil.example/?x=\"><script>")).sees("Sign in")
	p.submit(`name="password"`, "login", "erin", "password", "wrong wrong wrong").sees("Sign in")
	if p.code != 401 {
		t.Errorf("a wrong password answers %d", p.code)
	}
	if p.submit(`name="password"`, "login", "er\x00in", "password", "wrong wrong wrong"); p.code != 401 && p.code != 400 {
		t.Errorf("a name with a NUL character answers %d", p.code)
	}
	p.open("/t/acme/login")
	p.submit(`name="password"`, "login", "erin").sees("Enter your password")
	p.submit(`name="password"`, "login", "erin", "password", secret)
	if p.at.Path != "/t/acme/account/" || p.at.Host != i.host {
		t.Errorf("landed at %s", p.at)
	}

	// A code by email, in another browser.
	q := i.person()
	q.open("/t/acme/login").submit("Email me", "login", "erin@example.com") // Enter would send the password form; the button names its own address
	action, v, _ := q.form(`name="password"`)
	v.Set("login", "erin@example.com")
	v.Set("kind", "email")
	q.post(strings.Replace(action, "/password", "/send", 1), v).sees("a code is on its way")
	code := regexp.MustCompile(`\b\d{6,8}\b`).FindString(i.letter("Subject: Your code"))
	page := *q
	q.submit(`name="code"`, "code", "000000")
	if q.code != 401 {
		t.Errorf("a wrong code answers %d", q.code)
	}
	q.at, q.page = page.at, page.page
	q.submit(`name="code"`, "code", code).lands("/t/acme/account/")

	// Forms of another site, of another sign-in, and without a sign-in.
	x := i.person()
	x.open("/t/acme/login")
	first := *x
	r, _ := http.NewRequest("POST", "http://"+i.host+"/t/acme/login/password", strings.NewReader("login=erin&password=x"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://evil.example")
	if x.send(r); x.code != 403 {
		t.Errorf("a form of another site: %d", x.code)
	}
	r.Header.Del("Origin")
	r.Body = http.NoBody
	if x.send(r); x.code != 403 {
		t.Errorf("a form without origin: %d", x.code)
	}
	x.open("/t/acme/login?to=other")
	x.at, x.page = first.at, first.page
	if x.submit(`name="password"`, "login", "erin", "password", secret); x.code != 400 {
		t.Errorf("a form of an older sign-in: %d", x.code)
	}

	// Recovery ends all sessions and makes a new password; the link works once.
	x.open("/t/acme/recover").submit("login", "login", "nobody").sees("If the account exists")
	x.open("/t/acme/recover").submit("login", "login", "erin").sees("If the account exists")
	link = links.FindString(i.letter("/link?token=3D"))
	x.open(link).sees("Recover your account").submit("token").sees("Choose how to sign in")
	x.submit(`name="password"`, "password", "a wholly new secret").sees("Now sign in with it")
	if x.open(link); x.code != 404 && x.code != 400 {
		t.Errorf("a used link: %d", x.code)
	}
	if s := p.call("acme", "GET", "/api/v1/me", nil, nil); s != 401 {
		t.Errorf("a session after recovery: %d", s)
	}
	x.open("/t/acme/login?to=").submit(`name="password"`, "login", "erin", "password", secret)
	if x.code != 401 {
		t.Errorf("the old password: %d", x.code)
	}
	x.submit(`name="password"`, "login", "erin", "password", "a wholly new secret").lands("/account/")

	// Pages that need nothing.
	for path, want := range map[string]string{"/nonsense": "There is no such page", "/device": "Enter the code", "/device?user_code=XXXX-XXXX": "That code is not known", "/link?token=x": "This did not work"} {
		x.open("/t/acme" + path).sees(want)
	}
	x.open("/t/acme/brand.css").sees("--brand:#ffcc00;--on-brand:#000")
	x.open(regexp.MustCompile(`/t/acme/assets/\w+/app.css`).FindString(first.page)).sees(".card")
	if !strings.Contains(x.head.Get("Cache-Control"), "immutable") {
		t.Error("static files are not kept")
	}
}

// One tenant is the identity provider of another: the client and the server side of OpenID
// Connect meet on real connections.
func TestFederation(t *testing.T) {
	i, olga := started(t)
	out := i.must("tenant", "create", "corp", "--owner", "carl")
	carl := i.person()
	carl.accept(links.FindAllString(out, -1)[1]).sees("Keep your recovery codes")
	carl.open("/t/corp/login").passkey().lands("/t/corp/console/")

	base := "http://" + i.host
	carl.do("corp", "POST", "/api/v1/applications", m{"slug": "acme", "name": "Acme"}, nil)
	var cl struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	carl.do("corp", "POST", "/api/v1/applications/acme/clients", m{"client_name": "Acme", "trusted": true, "redirect_uris": []string{base + "/t/acme/login/callback/corp"},
		"grant_types": []string{"authorization_code"}, "scopes": []string{"openid", "profile", "email"}}, &cl)
	conn := m{"slug": "corp", "kind": "oidc", "name": "Corp Login", "enabled": true, "secret": cl.Secret, "settings": m{"issuer": base + "/t/corp", "client_id": cl.ID, "scopes": []string{"openid", "profile", "email"}}}
	olga.do("acme", "POST", "/api/v1/connections", conn, nil)

	// Carl has a session at corp, so the way through it needs no further page.
	carl.open("/t/acme/login").sees("Continue with Corp Login")
	carl.submit("Corp Login").lands("/t/acme/account/")
	var me struct {
		User struct{ Username, ID string }
	}
	carl.do("acme", "GET", "/api/v1/me", nil, &me)
	if !strings.HasPrefix(me.User.Username, "carl") {
		t.Errorf("arrived as %+v", me)
	}
	id := me.User.ID
	// Who is signed in and opens the page signs in again, and that means at corp, too.
	carl.open("/t/acme/login").submit("Corp Login").passkey().lands("/t/acme/account/")
	if carl.do("acme", "GET", "/api/v1/me", nil, &me); me.User.ID != id {
		t.Error("the second sign-in made another account")
	}

	// The same without a secret that somebody could copy: acme signs, and corp reads the key at acme's address.
	var saved struct{ Items []struct{ ID string } }
	olga.do("acme", "GET", "/api/v1/connections", nil, &saved)
	var with struct {
		Keys string `json:"jwks_uri"`
	}
	olga.do("acme", "PATCH", "/api/v1/connections/"+saved.Items[0].ID, m{"settings": m{"client_auth": "key"}}, &with)
	carl.do("corp", "PATCH", "/api/v1/applications/acme/clients/"+cl.ID, m{"settings": m{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": with.Keys}}, nil)
	carl.open("/t/acme/login").submit("Corp Login").passkey().lands("/t/acme/account/")
	if carl.do("acme", "GET", "/api/v1/me", nil, &me); me.User.ID != id {
		t.Error("the sign-in with a key made another account")
	}

	// The owner connects an account from the console: only with a fresh sign-in, and by JSON.
	olga.open("/t/corp/login") // olga has no account there
	r, _ := http.NewRequest("POST", base+"/t/acme/login/link/corp", nil)
	r.Header.Set("Origin", base)
	if olga.send(r).sees(`"location"`); olga.code != 200 {
		t.Errorf("connect: %d", olga.code)
	}
	again := func(who *person, want int, what string) {
		t.Helper()
		r, _ := http.NewRequest("POST", base+"/t/acme/login/link/corp", nil)
		r.Header.Set("Origin", base)
		if who.send(r); who.code != want {
			t.Errorf("connect %s: %d %s", what, who.code, who.page)
		}
	}
	again(i.person(), 400, "without a session")
	sql, err := pgx.Connect(t.Context(), os.Getenv("WARDREEVE_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer sql.Close(context.Background())
	for _, x := range []struct{ set, what string }{{"auth_time = now() - interval '2 hours'", "long after signing in"}, {"auth_time = now(), aal = 1", "without the second factor"}} {
		if _, err := sql.Exec(t.Context(), "UPDATE sessions SET "+x.set); err != nil {
			t.Fatal(err)
		}
		again(olga, 403, x.what)
	}
	// The console sends her here for the second factor; coming back without it would be a circle.
	olga.open("/t/acme/login?level=2&to=").sees(`value="olga"`).passkey().lands("/t/acme/console/")
	again(olga, 200, "after signing in again")

	// An answer that nobody asked for.
	if i.person().open("/t/acme/login/callback/corp?code=x&state=y").code != 400 {
		t.Error("an answer without a question was taken")
	}
}

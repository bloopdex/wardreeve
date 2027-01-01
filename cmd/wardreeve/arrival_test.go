package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/client"
)

// An application sends somebody to register, gets them back, and shows them their own account.
func TestArrivalFromAnApplication(t *testing.T) {
	i, olga := started(t)
	issuer := "http://" + i.host + "/t/acme"
	olga.do("acme", "PATCH", "/api/v1/tenant", m{"settings": m{"login": m{"sign_up": true, "mfa": "optional"}, "password": m{"min_length": 12}}}, nil)
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "docs", "name": "Documents"}, nil)
	const back, begin = "http://localhost:1/back", "http://localhost:1/begin"
	olga.do("acme", "POST", "/api/v1/applications/docs/versions", m{"model": json.RawMessage(docsModel)}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/submit", nil, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/activate", nil, nil)
	var cl, wiki struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	reg := m{"client_name": "Docs web", "redirect_uris": []string{back}, "client_uri": "http://localhost:1/", "initiate_login_uri": begin,
		"post_logout_redirect_uris": []string{"http://localhost:1/bye"},
		"grant_types":               []string{"authorization_code", "refresh_token", "client_credentials"}, "scopes": []string{"openid", "account", "authz.check"}}
	for _, bad := range []string{"http://docs.example/begin", "javascript:alert(1)", "/begin"} {
		reg["initiate_login_uri"] = bad
		if s := olga.call("acme", "POST", "/api/v1/applications/docs/clients", reg, nil); s != 400 {
			t.Errorf("%s is accepted as the way back: %d", bad, s)
		}
	}
	reg["initiate_login_uri"] = begin
	olga.do("acme", "POST", "/api/v1/applications/docs/clients", reg, &cl)

	p := i.person()
	p.http.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host == "localhost:1" {
			return http.ErrUseLastResponse
		}
		return nil
	}
	verifier := strings.Repeat("v", 50)
	sum := sha256.Sum256([]byte(verifier))
	authorize := func(more ...string) string {
		v := url.Values{"response_type": {"code"}, "client_id": {cl.ID}, "redirect_uri": {back}, "scope": {"openid account"},
			"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
		for n := 0; n < len(more); n += 2 {
			v.Set(more[n], more[n+1])
		}
		return issuer + "/oauth/authorize?" + v.Encode()
	}
	home := func(what string) {
		t.Helper()
		if l := p.head.Get("Location"); p.code != 303 || l != begin {
			t.Errorf("%s: %d, on to %q, want %q", what, p.code, l, begin)
		}
	}

	// Registration comes first when the application asks for it.
	const first, second = "correct horse battery", "correct horse stable"
	p.open(authorize("prompt", "create")).lands("/t/acme/signup").sees("At least 12 characters")
	p.submit("username", "username", "erin", "email", "erin@example.com", "password", first).sees("Look into your mailbox")
	p.open(links.FindString(i.letter("/link?token=3D"))).submit("token").sees("Your address is confirmed")
	p.submit(`name="password"`, "login", "erin", "password", first)
	home("after registering")

	// So does recovery.
	p.open(authorize("prompt", "login")).lands("/t/acme/login")
	p.open("/t/acme/recover").submit("login", "login", "erin").sees("If the account exists")
	p.open(links.FindString(i.letter("/link?token=3D"))).submit("token").sees("Choose how to sign in")
	p.submit(`name="password"`, "password", second).sees("Now sign in with it")
	p.submit(`name="password"`, "login", "erin", "password", second)
	home("after recovering")

	// The token of the application reads and tidies the account, and no more.
	p.open(authorize()).sees("Allow access?", "Docs web").submit("answer", "answer", "allow")
	to, _ := url.Parse(p.head.Get("Location"))
	c, err := client.New(issuer, client.Options{ClientID: cl.ID, ClientSecret: cl.Secret, Scopes: []string{"authz.check"}})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := c.Grant(t.Context(), url.Values{"grant_type": {"authorization_code"}, "code": {to.Query().Get("code")}, "redirect_uri": {back}, "code_verifier": {verifier}})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(method, path string) int {
		r, _ := http.NewRequest(method, issuer+"/api/v1/"+path, strings.NewReader("{}"))
		r.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		r.Header.Set("Content-Type", "application/json")
		a, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		a.Body.Close()
		return a.StatusCode
	}
	for _, path := range []string{"me", "me/sessions", "me/activity", "me/consents", "me/delegations"} {
		if s := ask("GET", path); s != 200 {
			t.Errorf("GET %s with the scope account: %d", path, s)
		}
	}
	for _, x := range [][2]string{{"PUT", "me/password"}, {"POST", "me/totp"}, {"POST", "me/passkeys/options"}, {"POST", "me/recovery-codes"}, {"POST", "me/delegations"}, {"GET", "users"}, {"GET", "tenant"}, {"POST", "check"}} {
		if s := ask(x[0], x[1]); s != 401 && s != 403 {
			t.Errorf("%s %s with the scope account: %d", x[0], x[1], s)
		}
	}

	// The same token says whose decision is asked for: to the application whose client got it, and to no other.
	of := func(typ string) client.Question {
		return client.Question{Token: tok.AccessToken, Action: "read", Resource: client.Resource{Type: typ, ID: "1"}}
	}
	if d, err := c.Check(t.Context(), of("docs.document")); err != nil || d.Allowed || d.Reason != "no_match" {
		t.Errorf("a decision about the person of the token: %+v %v", d, err)
	}
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "wiki", "name": "Wiki"}, nil)
	olga.do("acme", "POST", "/api/v1/applications/wiki/clients", m{"client_name": "Wiki", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.check"}}, &wiki)
	other, err := client.New(issuer, client.Options{ClientID: wiki.ID, ClientSecret: wiki.Secret, Scopes: []string{"authz.check"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Check(t.Context(), of("wiki.page")); err == nil || !strings.Contains(err.Error(), "invalid_subject_token") {
		t.Errorf("another application uses the person's token: %v", err)
	}

	// Ending all sessions keeps the one that the application acts for.
	elsewhere := i.person()
	elsewhere.open("/t/acme/login").submit(`name="password"`, "login", "erin", "password", second).lands("/t/acme/account/")
	if s := ask("DELETE", "me/sessions"); s != 204 && s != 200 {
		t.Errorf("ending the other sessions: %d", s)
	}
	if s := elsewhere.call("acme", "GET", "/api/v1/me", nil, nil); s != 401 {
		t.Errorf("the other session goes on: %d", s)
	}
	if s := ask("GET", "me"); s != 200 {
		t.Errorf("the application's own session ended: %d", s)
	}

	// With the ID token there is no question; the token ends with the session.
	p.open(c.SignOutURL("http://localhost:1/bye", tok.IDToken))
	if l := p.head.Get("Location"); l != "http://localhost:1/bye" {
		t.Errorf("signed out to %q: %s", l, p.page)
	}
	if s := ask("GET", "me"); s != 401 {
		t.Errorf("the token after signing out: %d", s)
	}
}

// The ID of a passkey as the list gives it is the one that removes it, whatever its bytes are.
func TestRemovePasskey(t *testing.T) {
	i, olga := started(t)
	type account struct {
		Factors struct{ Passkeys []struct{ ID string } }
	}
	list := func() (a account) { olga.do("acme", "GET", "/api/v1/me", nil, &a); return }
	olga.do("acme", "PUT", "/api/v1/me/password", map[string]string{"password": "correct horse battery"}, nil)
	a := list()
	if len(a.Factors.Passkeys) != 1 {
		t.Fatalf("%+v", a)
	}
	id := a.Factors.Passkeys[0].ID
	if strings.ContainsAny(id, "+/=") {
		t.Errorf("%q cannot stand in an address", id)
	}
	if s := olga.call("acme", "DELETE", "/api/v1/me/passkeys/AAAA", nil, nil); s != 404 {
		t.Errorf("another one: %d", s)
	}
	olga.do("acme", "DELETE", "/api/v1/me/passkeys/"+id, nil, nil)
	if a = list(); len(a.Factors.Passkeys) != 0 {
		t.Errorf("still there: %+v", a)
	}
	// The device still offers it. The page then tells the browser to forget it, and nobody else learns why.
	again := i.person()
	again.key = olga.key
	again.open(i.origin+"/t/acme/login").passkey().sees("This passkey was removed from the account", `data-lost="`+id+`"`, `data-domain="localhost"`)
	again.key.Of(make([]byte, 16)) // nobody here
	if again.passkey(); strings.Contains(again.page, "data-lost") || !strings.Contains(again.page, "did not match") {
		t.Errorf("a passkey of nobody here:\n%s", again.page)
	}
}

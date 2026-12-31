package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A program without any sign-in stands behind oauth2-proxy with the settings that docs/integrations/proxy.md shows.
// WARDREEVE_TEST_OAUTH2_PROXY names the program.
func TestSignInProxy(t *testing.T) {
	exe := os.Getenv("WARDREEVE_TEST_OAUTH2_PROXY")
	if exe == "" {
		t.Skip("WARDREEVE_TEST_OAUTH2_PROXY is not set")
	}
	i, olga := started(t)
	asked := 0
	wiki := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		fmt.Fprintf(w, "wiki for %s %s %s", r.Header.Get("X-Forwarded-User"), r.Header.Get("X-Forwarded-Email"), r.Header.Get("X-Forwarded-Groups"))
	}))
	defer wiki.Close()
	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	at := strings.Replace(ln.Addr().String(), "127.0.0.1", "localhost", 1)
	ln.Close()

	var app struct{ ID string }
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "wiki", "name": "Wiki", "audience": "https://wiki.test", "settings": m{"require_assignment": true}}, &app)
	var cl struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	olga.do("acme", "POST", "/api/v1/applications/wiki/clients", m{"client_name": "Wiki", "redirect_uris": []string{"http://" + at + "/oauth2/callback"}, "scopes": []string{"openid", "email", "groups"}}, &cl)
	var ulf, group struct{ ID, Link string }
	olga.do("acme", "POST", "/api/v1/users", m{"username": "ulf", "status": "invited"}, &ulf)
	olga.do("acme", "POST", "/api/v1/groups", m{"name": "Writers"}, &group)

	cmd := exec.Command(exe, "--config", "../../deploy/oauth2-proxy.cfg")
	cmd.Stdout, cmd.Stderr = t.Output(), t.Output()
	cmd.Env = append(os.Environ(), "OAUTH2_PROXY_OIDC_ISSUER_URL="+i.origin+"/t/acme", "OAUTH2_PROXY_CLIENT_ID="+cl.ID, "OAUTH2_PROXY_CLIENT_SECRET="+cl.Secret, "OAUTH2_PROXY_COOKIE_SECRET=0123456789abcdef0123456789abcdef",
		"OAUTH2_PROXY_REDIRECT_URL=http://"+at+"/oauth2/callback", "OAUTH2_PROXY_UPSTREAMS="+wiki.URL, "OAUTH2_PROXY_HTTP_ADDRESS="+at, "OAUTH2_PROXY_COOKIE_SECURE=false") // without TLS, only here
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer cmd.Process.Kill()
	for n := 0; ; n++ {
		if a, err := http.Get("http://" + at + "/ping"); err == nil {
			a.Body.Close()
			break
		} else if n > 200 {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	p := i.person()
	p.accept(ulf.Link).sees("Keep your recovery codes")
	olga.do("acme", "PATCH", "/api/v1/users/"+ulf.ID, m{"email": "ulf@acme.test", "email_verified": true}, nil)
	enter := func() *person {
		if p.open("http://" + at + "/page"); strings.Contains(p.page, "passkey") {
			p.passkey()
		}
		if strings.Contains(p.page, "Allow access?") {
			p.submit("answer", "answer", "allow")
		}
		return p
	}
	if enter(); asked != 0 || strings.Contains(p.page, "wiki for") {
		t.Fatalf("somebody without a role came in: %s", p.page)
	}
	olga.do("acme", "PUT", "/api/v1/groups/"+group.ID+"/members/user/"+ulf.ID, m{"relation": "member"}, nil)
	olga.do("acme", "POST", "/api/v1/assignments", m{"role": "app_user", "scope": m{"type": "application", "id": app.ID}, "subject": m{"type": "group", "id": group.ID, "relation": "member"}}, nil)
	if enter(); !strings.Contains(p.page, "wiki for "+ulf.ID+" ulf@acme.test Writers") {
		t.Fatalf("%s: %d %s", p.at, p.code, p.page)
	}
	r, _ := http.NewRequest("GET", "http://"+at+"/page", nil) // a stranger who says who they are
	r.Header.Set("X-Forwarded-User", ulf.ID)
	seen := asked
	if a, err := http.DefaultTransport.RoundTrip(r); err != nil || a.StatusCode/100 == 2 || asked != seen {
		t.Error("a stranger came in", a, err)
	}
}

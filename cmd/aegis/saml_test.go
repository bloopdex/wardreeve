package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/bloopdex/aegis/internal/secret"
)

// bridge is the real program aegis-saml in its own process.
type bridge struct {
	t                  *testing.T
	exe, dir, url, cfg string
	cmd                *exec.Cmd
}

func newBridge(t *testing.T, exe string) *bridge {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	b := &bridge{t: t, exe: exe, dir: t.TempDir()}
	_, port, _ := net.SplitHostPort(addr)
	b.url = "http://localhost:" + port
	b.file("secret", secret.NewKey())
	if out, err := exec.Command(exe, "keygen", b.dir).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Cleanup(b.stop)
	return b
}

func (b *bridge) file(name, text string) string {
	b.t.Helper()
	if err := os.WriteFile(filepath.Join(b.dir, name), []byte(text), 0o600); err != nil {
		b.t.Fatal(err)
	}
	return name
}

func (b *bridge) stop() {
	if b.cmd != nil {
		b.cmd.Process.Kill()
		b.cmd.Wait()
		b.cmd = nil
	}
}

func (b *bridge) run(more m) {
	b.t.Helper()
	b.stop()
	u, _ := url.Parse(b.url)
	c := m{"url": b.url, "listen": "127.0.0.1:" + u.Port(), "secret_file": "secret", "key_file": "saml.key", "cert_file": "saml.crt"}
	for k, v := range more {
		c[k] = v
	}
	raw, _ := json.Marshal(c)
	b.cmd = exec.Command(b.exe, "serve", filepath.Join(b.dir, b.file("config.json", string(raw))))
	b.cmd.Stderr = b.t.Output()
	if err := b.cmd.Start(); err != nil {
		b.t.Fatal(err)
	}
	for range 100 {
		if a, err := http.Get(b.url + "/health"); err == nil {
			a.Body.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	b.t.Fatal("the bridge does not answer")
}

func (b *bridge) get(path string) string {
	b.t.Helper()
	a, err := http.Get(b.url + path)
	if err != nil || a.StatusCode != 200 {
		b.t.Fatal(path, a, err)
	}
	defer a.Body.Close()
	raw, _ := io.ReadAll(a.Body)
	return string(raw)
}

// The tenant corp gives access to the tenant acme through SAML: one bridge is corp's identity
// provider, the other is acme's service provider.
func TestSAML(t *testing.T) {
	i, olga := started(t)
	i.must("tenant", "create", "corp", "--owner", "carl", "--email", "carl@corp.test")
	carl := i.person()
	carl.accept(links.FindString(i.letter("/t/corp/"))).sees("Keep your recovery codes")
	carl.open("/t/corp/login").passkey().lands("/t/corp/console/")

	exe := filepath.Join(t.TempDir(), "aegis-saml")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", exe, "../aegis-saml").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	idp, sp := newBridge(t, exe), newBridge(t, exe)
	idp.run(nil)
	base := "http://" + i.host

	pass := secret.Token()
	sp.file("idp.xml", idp.get("/saml/metadata"))
	sp.file("client", pass)
	sp.run(m{"upstreams": m{"corp": m{"metadata_file": "idp.xml", "client_id": "acme", "client_secret_file": "client", "redirect_uris": []string{base + "/t/acme/login/callback/corp"}}}})
	olga.do("acme", "POST", "/api/v1/connections", m{"slug": "corp", "kind": "oidc", "name": "Corp Login", "enabled": true, "secret": pass,
		"settings": m{"issuer": sp.url + "/idp/corp", "client_id": "acme", "scopes": []string{"openid"}, "domains": []string{"corp.test"}, "trust_email": true, "mfa": "claim"}}, nil)

	var cl struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	carl.do("corp", "POST", "/api/v1/applications", m{"slug": "acme", "name": "Acme"}, nil)
	carl.do("corp", "POST", "/api/v1/applications/acme/clients", m{"client_name": "Acme", "trusted": true, "redirect_uris": []string{idp.url + "/saml/callback"},
		"grant_types": []string{"authorization_code"}, "scopes": []string{"openid", "profile", "email", "groups"}}, &cl)
	idp.file("sp.xml", sp.get("/idp/corp/metadata"))
	idp.file("client", cl.Secret)
	idp.run(m{"issuer": base + "/t/corp", "apps": m{"acme": m{"metadata_file": "sp.xml", "client_id": cl.ID, "client_secret_file": "client"}}})

	arrive := func() {
		t.Helper()
		carl.open("/t/acme/login").submit("Corp Login").sees("SAMLResponse")
		if carl.code != 200 || carl.at.Host == i.host {
			t.Fatalf("at %s", carl.at)
		}
		carl.submit("SAMLResponse").lands("/t/acme/console/")
	}
	arrive()
	var me struct {
		User struct {
			Username, ID, Email string
			Verified            bool `json:"email_verified"`
		}
	}
	carl.do("acme", "GET", "/api/v1/me", nil, &me)
	if me.User.Username != "carl" || me.User.Email != "carl@corp.test" || !me.User.Verified {
		t.Errorf("arrived as %+v", me)
	}
	id := me.User.ID
	arrive()
	if carl.do("acme", "GET", "/api/v1/me", nil, &me); me.User.ID != id {
		t.Error("the second sign-in made another account")
	}

	// Who may not use the application at corp does not arrive.
	carl.do("corp", "PATCH", "/api/v1/applications/acme", m{"settings": m{"require_assignment": true}}, nil)
	var u struct{ ID string }
	var link struct{ Link string }
	carl.do("corp", "POST", "/api/v1/users", m{"username": "una", "status": "invited"}, &u)
	carl.do("corp", "POST", "/api/v1/users/"+u.ID+"/invite", nil, &link)
	una := i.person()
	una.accept(link.Link)
	una.open("/t/corp/login").passkey()
	una.open("/t/acme/login").submit("Corp Login")
	if slices.Contains([]string{""}, una.page) || una.at.Host == i.host {
		t.Fatalf("at %s: %s", una.at, una.page)
	}
	una.submit("SAMLResponse").sees("did not work")
	if una.call("acme", "GET", "/api/v1/me", nil, nil) != 401 {
		t.Error("una is signed in")
	}
}

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/secret"
)

// keycloak is another vendor's identity platform, in both roles.
type keycloak struct {
	*testing.T
	url, token string
}

func newKeycloak(t *testing.T) *keycloak {
	dir := os.Getenv("WARDREEVE_TEST_KEYCLOAK")
	if dir == "" {
		t.Skip("WARDREEVE_TEST_KEYCLOAK, a directory with Keycloak, is not set")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	run := filepath.Join(dir, "bin", "kc.sh")
	if runtime.GOOS == "windows" {
		run = filepath.Join(dir, "bin", "kc.bat")
	}
	pass := secret.Token()
	c := exec.Command(run, "start-dev", "--db=dev-mem", "--http-host=127.0.0.1", "--http-port="+port, "--hostname=http://localhost:"+port)
	c.Env = append(os.Environ(), "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "KC_BOOTSTRAP_ADMIN_PASSWORD="+pass)
	log := new(bytes.Buffer)
	c.Stdout, c.Stderr = log, log
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if runtime.GOOS == "windows" { // the batch file is only the parent
			exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(c.Process.Pid)).Run()
		}
		c.Process.Kill()
		c.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	})
	k := &keycloak{T: t, url: "http://localhost:" + port}
	for end := time.Now().Add(3 * time.Minute); ; time.Sleep(time.Second) {
		a, err := http.PostForm(k.url+"/realms/master/protocol/openid-connect/token", url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"admin"}, "password": {pass}})
		if err == nil && a.StatusCode == 200 {
			var tok struct {
				Token string `json:"access_token"`
			}
			json.NewDecoder(a.Body).Decode(&tok)
			a.Body.Close()
			k.token = tok.Token
			break
		}
		if time.Now().After(end) {
			t.Fatalf("Keycloak does not answer: %v\n%s", err, log)
		}
	}
	k.do("POST", "", m{"realm": "corp", "enabled": true, "accessTokenLifespan": 3600})
	k.do("POST", "/corp/users", m{"username": "kim", "firstName": "Kim", "lastName": "Keys", "email": "kim@corp.test", "emailVerified": true, "enabled": true, "credentials": []m{{"type": "password", "value": "kims-password", "temporary": false}}})
	return k
}

// do calls the administration of Keycloak. A body that is not JSON is given with its type.
func (k *keycloak) do(method, path string, in any, typ ...string) []byte {
	k.Helper()
	b, raw := in.([]byte)
	if !raw && in != nil {
		b, _ = json.Marshal(in)
		typ = []string{"application/json"}
	}
	r, _ := http.NewRequest(method, k.url+"/admin/realms"+path, bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer "+k.token)
	if len(typ) > 0 {
		r.Header.Set("Content-Type", typ[0])
	}
	a, err := http.DefaultClient.Do(r)
	if err != nil {
		k.Fatal(err)
	}
	defer a.Body.Close()
	out, _ := io.ReadAll(a.Body)
	if a.StatusCode >= 300 {
		k.Fatalf("%s %s: %d %s", method, path, a.StatusCode, out)
	}
	return out
}

func (k *keycloak) get(path string) string {
	k.Helper()
	a, err := http.Get(k.url + path)
	if err != nil {
		k.Fatal(err)
	}
	defer a.Body.Close()
	out, _ := io.ReadAll(a.Body)
	if a.StatusCode != 200 {
		k.Fatalf("%s: %d %s", path, a.StatusCode, out)
	}
	return string(out)
}

// Keycloak signs people in to Wardreeve over OpenID Connect and over SAML, and Wardreeve signs people in to
// Keycloak over both.
func TestKeycloak(t *testing.T) {
	k := newKeycloak(t)
	i, olga := started(t)
	base := i.origin + "/t/acme"
	who := func(p *person) (out struct {
		User struct {
			Username, ID, Email string
			Verified            bool `json:"email_verified"`
		}
	}) {
		t.Helper()
		p.do("acme", "GET", "/api/v1/me", nil, &out)
		return out
	}

	// Upstream over OpenID Connect.
	k.do("POST", "/corp/clients", m{"clientId": "acme", "protocol": "openid-connect", "secret": "oidc-secret-of-the-connection", "redirectUris": []string{base + "/login/callback/kc"}, "attributes": m{"pkce.code.challenge.method": "S256", "backchannel.logout.url": base + "/login/callback/kc/ended", "backchannel.logout.session.required": "true"}})
	olga.do("acme", "POST", "/api/v1/connections", m{"slug": "kc", "kind": "oidc", "name": "Keycloak", "enabled": true, "secret": "oidc-secret-of-the-connection",
		"settings": m{"issuer": k.url + "/realms/corp", "client_id": "acme", "scopes": []string{"openid", "profile", "email"}, "domains": []string{"corp.test"}, "trust_email": true}}, nil)
	kim := i.person()
	kim.open("/t/acme/login").submit("Keycloak").submit("password", "username", "kim", "password", "kims-password").lands("/t/acme/account/")
	first := who(kim)
	if first.User.Email != "kim@corp.test" || !first.User.Verified {
		t.Errorf("arrived as %+v", first)
	}

	// Keycloak ends the session there, and tells: it ends here too. Another person stays.
	var there []struct{ ID string }
	json.Unmarshal(k.do("GET", "/corp/users?username=kim", nil), &there)
	k.do("POST", "/corp/users/"+there[0].ID+"/logout", nil)
	gone := false
	for range 50 {
		if kim.call("acme", "GET", "/api/v1/me", nil, nil) == 401 {
			gone = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !gone {
		t.Error("kim was signed out at Keycloak and goes on here")
	}
	who(olga)

	// The same with a key of Wardreeve's instead of a secret, which Keycloak reads at Wardreeve's address.
	k.do("POST", "/corp/clients", m{"clientId": "acme-key", "protocol": "openid-connect", "clientAuthenticatorType": "client-jwt", "redirectUris": []string{base + "/login/callback/kckey"}, "attributes": m{"pkce.code.challenge.method": "S256", "use.jwks.url": "true", "jwks.url": base + "/login/callback/kckey/keys", "token.endpoint.auth.signing.alg": "RS256"}})
	olga.do("acme", "POST", "/api/v1/connections", m{"slug": "kckey", "kind": "oidc", "name": "Keycloak by key", "enabled": true,
		"settings": m{"issuer": k.url + "/realms/corp", "client_id": "acme-key", "client_auth": "key", "scopes": []string{"openid", "profile", "email"}, "domains": []string{"corp.test"}, "trust_email": true}}, nil)
	key := i.person()
	key.open("/t/acme/login").submit("Keycloak by key").submit("password", "username", "kim", "password", "kims-password").lands("/t/acme/account/")

	// Upstream over SAML, through the bridge.
	exe := build(t, "../wardreeve-saml")
	sp, pass := newBridge(t, exe), secret.Token()
	sp.file("client", pass)
	sp.file("idp.xml", k.get("/realms/corp/protocol/saml/descriptor"))
	sp.run(m{"upstreams": m{"corp": m{"metadata_file": "idp.xml", "client_id": "acme", "client_secret_file": "client", "redirect_uris": []string{base + "/login/callback/kcsaml"}, "claims": m{"email": "email", "name": "first"}}}})
	var client m
	json.Unmarshal(k.do("POST", "/corp/client-description-converter", []byte(sp.get("/idp/corp/metadata")), "application/xml"), &client)
	client["protocolMappers"] = []m{
		{"name": "email", "protocol": "saml", "protocolMapper": "saml-user-property-mapper", "config": m{"user.attribute": "email", "attribute.name": "email", "attribute.nameformat": "Basic"}},
		{"name": "first", "protocol": "saml", "protocolMapper": "saml-user-property-mapper", "config": m{"user.attribute": "firstName", "attribute.name": "first", "attribute.nameformat": "Basic"}}}
	k.do("POST", "/corp/clients", client)
	olga.do("acme", "POST", "/api/v1/connections", m{"slug": "kcsaml", "kind": "oidc", "name": "Corp over SAML", "enabled": true, "secret": pass,
		"settings": m{"issuer": sp.url + "/idp/corp", "client_id": "acme", "scopes": []string{"openid"}, "domains": []string{"corp.test"}, "trust_email": true, "mfa": "claim"}}, nil)
	sam := i.person()
	sam.open("/t/acme/login").submit("Corp over SAML")
	sam.submit("password", "username", "kim", "password", "kims-password").sees("SAMLResponse")
	sam.submit("SAMLResponse").lands("/t/acme/account/")
	if x := who(sam); x.User.ID != first.User.ID || x.User.Email != "kim@corp.test" {
		t.Errorf("over SAML, kim arrived as %+v, not %+v", x, first)
	}
	if a := client["attributes"].(m); a["saml.encrypt"] != "true" || a["saml.client.signature"] != "true" {
		t.Errorf("the metadata of the bridge asks for neither encryption nor signatures: %v", a)
	}

	// The other way: Wardreeve is the provider of Keycloak's realm.
	walk := func(p *person, alias string) *person {
		t.Helper()
		p.open(k.url + "/realms/corp/protocol/openid-connect/auth?client_id=account-console&response_type=code&scope=openid&redirect_uri=" + url.QueryEscape(k.url+"/realms/corp/account/") + "&code_challenge=" + strings.Repeat("a", 43) + "&code_challenge_method=S256&kc_idp_hint=" + alias)
		return p
	}
	redirect := k.url + "/realms/corp/broker/wardreeve/endpoint"
	var cl struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	olga.do("acme", "PATCH", "/api/v1/me", m{"name": "Olga Owner"}, nil)
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "kc", "name": "Keycloak"}, nil)
	olga.do("acme", "POST", "/api/v1/applications/kc/clients", m{"client_name": "Keycloak", "trusted": true, "redirect_uris": []string{redirect}, "grant_types": []string{"authorization_code"}, "scopes": []string{"openid", "profile", "email"}}, &cl)
	var found m
	json.Unmarshal(k.do("POST", "/corp/identity-provider/import-config", m{"providerId": "oidc", "fromUrl": base + "/.well-known/openid-configuration"}), &found)
	found["clientId"], found["clientSecret"], found["clientAuthMethod"] = cl.ID, cl.Secret, "client_secret_basic"
	found["pkceEnabled"], found["pkceMethod"], found["defaultScope"] = "true", "S256", "openid profile email"
	k.do("POST", "/corp/identity-provider/instances", m{"alias": "wardreeve", "providerId": "oidc", "enabled": true, "config": found})
	walk(olga, "wardreeve").sees("Update Account Information", `value="olga"`, `value="Olga"`)

	idp := newBridge(t, exe)
	idp.run(nil)
	form := new(bytes.Buffer)
	w := multipart.NewWriter(form)
	w.WriteField("providerId", "saml")
	f, _ := w.CreateFormFile("file", "idp.xml")
	io.WriteString(f, idp.get("/saml/metadata"))
	w.Close()
	found = nil
	json.Unmarshal(k.do("POST", "/corp/identity-provider/import-config", form.Bytes(), w.FormDataContentType()), &found)
	k.do("POST", "/corp/identity-provider/instances", m{"alias": "wardreeve-saml", "providerId": "saml", "enabled": true, "config": found})
	idp.file("sp.xml", k.get("/realms/corp/broker/wardreeve-saml/endpoint/descriptor"))
	olga.do("acme", "POST", "/api/v1/applications/kc/clients", m{"client_name": "Keycloak over SAML", "trusted": true, "redirect_uris": []string{idp.url + "/saml/callback"}, "grant_types": []string{"authorization_code"}, "scopes": []string{"openid", "profile", "email", "groups"}}, &cl)
	idp.file("client", cl.Secret)
	idp.run(m{"issuer": base, "apps": m{"kc": m{"metadata_file": "sp.xml", "client_id": cl.ID, "client_secret_file": "client"}}})
	walk(olga, "wardreeve-saml").submit("SAMLRequest").submit("SAMLResponse").sees("Update Account Information", `value="`+who(olga).User.ID+`"`)
	if found["validateSignature"] != "true" {
		t.Errorf("Keycloak read from the metadata of the bridge: %v", found)
	}
}

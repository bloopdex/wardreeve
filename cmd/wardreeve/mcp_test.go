package main

import (
	"bufio"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/client"
	"github.com/bloopdex/wardreeve/internal/testkit"
)

// The official client library of the Model Context Protocol, which knows nothing but the address of an API, finds
// Wardreeve, signs somebody in and renews its token. WARDREEVE_TEST_MCP is a directory where @modelcontextprotocol/client is installed.
func TestMCPClient(t *testing.T) {
	dir, node := os.Getenv("WARDREEVE_TEST_MCP"), os.Getenv("WARDREEVE_TEST_NODE")
	if dir == "" || node == "" {
		t.Skip("WARDREEVE_TEST_MCP and WARDREEVE_TEST_NODE are not set")
	}
	const back = "http://localhost:3333/callback"
	var doc m
	home := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(doc)
	}))
	defer home.Close()
	id := home.URL + "/client.json"
	doc = m{"client_id": id, "client_name": "Assistant", "redirect_uris": []string{back}, "grant_types": []string{"authorization_code", "refresh_token"}, "token_endpoint_auth_method": "none"}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: home.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WARDREEVE_OUTBOUND_CA", ca)
	i, olga := installOn(t, testkit.Database(t)).started()

	var c *client.Client
	mux := http.NewServeMux()
	api := httptest.NewServer(mux)
	defer api.Close()
	audience := api.URL + "/mcp"
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "tools", "name": "Tools", "audience": audience,
		"settings": m{"published_clients": m{"hosts": []string{"127.0.0.1"}, "scopes": []string{"tools.use", "offline_access"}}}}, nil)
	c, err := client.New(i.origin+"/t/acme", client.Options{Audience: audience, Described: true})
	if err != nil {
		t.Fatal(err)
	}
	_, description, err := c.Describe("tools.use")
	if err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(description)
	})
	mux.Handle("/mcp", c.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("tool")) })))

	script, _ := filepath.Abs("testdata/mcp-client.mjs")
	cmd := exec.CommandContext(t.Context(), node, script, audience, id, back)
	cmd.Dir, cmd.Stderr = dir, t.Output()
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer cmd.Process.Kill()
	lines := bufio.NewScanner(out)
	type said struct {
		Result, To, Client string
		Tokens             struct {
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
		}
		Renewed bool
	}
	hear := func(want string) (s said) {
		t.Helper()
		if !lines.Scan() || json.Unmarshal(lines.Bytes(), &s) != nil || s.Result != want {
			t.Fatalf("the client said %q, want %s", lines.Text(), want)
		}
		return s
	}
	first := hear("REDIRECT")
	if first.Client != id {
		t.Errorf("it calls itself %q, not by its document", first.Client)
	}

	var ulf struct{ Link string }
	olga.do("acme", "POST", "/api/v1/users", m{"username": "ulf", "status": "invited"}, &ulf)
	p := i.person()
	p.accept(ulf.Link).sees("Keep your recovery codes")
	p.http.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host == "localhost:3333" {
			return http.ErrUseLastResponse
		}
		return nil
	}
	if p.open(first.To); strings.Contains(p.page, "passkey") && !strings.Contains(p.page, "Assistant") {
		p.passkey()
	}
	p.sees("Assistant").submit("answer", "answer", "allow")
	answer, err := url.Parse(p.head.Get("Location"))
	if err != nil || answer.Query().Get("code") == "" || answer.Query().Get("state") != "st" {
		t.Fatal(p.code, p.page, answer)
	}
	json.NewEncoder(in).Encode(m{"code": answer.Query().Get("code"), "iss": answer.Query().Get("iss")})
	got := hear("AUTHORIZED")
	use := func(token string, want int) {
		t.Helper()
		r, _ := http.NewRequest("POST", audience, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		if a, err := http.DefaultClient.Do(r); err != nil || a.StatusCode != want {
			t.Error(a, err)
		}
	}
	use(got.Tokens.Access, 200)
	use("x", 401)
	json.NewEncoder(in).Encode(m{})
	if again := hear("AUTHORIZED"); !again.Renewed {
		t.Error("the token was not renewed")
	} else {
		use(again.Tokens.Access, 200)
	}
}

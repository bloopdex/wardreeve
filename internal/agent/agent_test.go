package agent

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(file, []byte("s3cret\n"), 0o600)
	good := []string{"WARDREEVE_ISSUER=https://id.test/t/a/", "WARDREEVE_AGENT_APPLICATION=docs", "WARDREEVE_AGENT_CLIENT_ID=c", "WARDREEVE_AGENT_CLIENT_SECRET_FILE=" + file, "WARDREEVE_DATABASE_URL=not ours", "PATH=x"}
	c, err := Load(good)
	if err != nil || c.Issuer != "https://id.test/t/a" || c.ClientSecret != "s3cret" || c.Listen != "127.0.0.1:8181" || c.MaxAge != time.Minute {
		t.Errorf("%+v %v", c, err)
	}
	for _, more := range []string{"WARDREEVE_AGENT_LISTEN=0.0.0.0:8181", "WARDREEVE_AGENT_LISTEN=:8181", "WARDREEVE_AGENT_LISTEN=example.com:1", "WARDREEVE_AGENT_LISTEN=x", "WARDREEVE_AGENT_MAX_AGE=29", "WARDREEVE_AGENT_MAX_AGE=x", "WARDREEVE_AGENT_MAX_AGE=86401",
		"WARDREEVE_AGENT_MAXAGE=60", "WARDREEVE_AGENT_TLS_CERT=cert.pem", "WARDREEVE_AGENT_CLIENT_SECRET=twice", "WARDREEVE_AGENT_TOKEN_FILE=/not/there"} {
		if _, err := Load(append(good, more)); err == nil {
			t.Errorf("%s passes", more)
		}
	}
	if _, err := Load(append(good, "WARDREEVE_AGENT_LISTEN=0.0.0.0:8181", "WARDREEVE_AGENT_TOKEN="+strings.Repeat("x", 32))); err != nil {
		t.Error(err)
	}
	if _, err := Load(nil); err == nil {
		t.Error("nothing is enough")
	}
}

// Who may ask, before anything is decided.
func TestCallers(t *testing.T) {
	a, err := New(Config{Issuer: "http://127.0.0.1:1", Application: "docs", ClientID: "c", ClientSecret: "s", MaxAge: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(host, typ, auth, body string) int {
		r := httptest.NewRequest("POST", "http://"+host+"/api/v1/check", strings.NewReader(body))
		r.Header.Set("Content-Type", typ)
		r.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), `"allowed":true`) {
			t.Errorf("a permit from nowhere: %s", w.Body)
		}
		return w.Code
	}
	const q = `{"requests":[{"principal":"p","action":"read","resource":{"type":"docs.document","id":"1"}}]}`
	for _, x := range []struct {
		host, typ, body string
		want            int
	}{
		{"localhost:8181", "application/json", q, 200}, // a refusal: there is neither a copy nor a server
		{"127.0.0.1", "application/json", q, 200},
		{"[::1]:8181", "application/json", q, 200},
		{"evil.test:8181", "application/json", q, 421},
		{"localhost", "text/plain", q, 415},
		{"localhost", "application/json", `{"requests":[]}`, 400},
		{"localhost", "application/json", `{"requests":[{"prinzipal":"p"}]}`, 400},
		{"localhost", "application/json", q + "{}", 400},
	} {
		if got := ask(x.host, x.typ, "", x.body); got != x.want {
			t.Errorf("%s %s %s: %d, want %d", x.host, x.typ, x.body, got, x.want)
		}
	}
	a.c.Token = "secret"
	if ask("agent.test", "application/json", "Bearer wrong", q) != 401 || ask("localhost", "application/json", "", q) != 401 || ask("agent.test", "application/json", "Bearer secret", q) != 200 {
		t.Error("the token does not count")
	}
}

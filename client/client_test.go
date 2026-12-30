package client_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/client"
	"github.com/bloopdex/wardreeve/internal/contract"
)

// The cases that every client library must pass; see internal/contract.
func TestContract(t *testing.T) {
	var h http.Handler
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	defer s.Close()
	fake := contract.New(s.URL)
	h = fake
	cs := fake.Cases
	connect := func(issuer, agent string, observe ...func(context.Context, client.Exchange)) *client.Client {
		o := client.Options{ClientID: cs.ClientID, ClientSecret: cs.ClientSecret, Audience: cs.Audience, Agent: agent, AgentToken: "agent-token", RequestID: func(context.Context) string { return "caller-1" }}
		if len(observe) > 0 {
			o.Observe = observe[0]
		}
		c, err := client.New(issuer, o)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, x := range cs.Verify {
		cl, err := connect(x.Issuer, "").Verify(t.Context(), x.Token)
		if x.OK && (err != nil || cl.Subject != x.Subject) || !x.OK && (err == nil || errors.Is(err, client.ErrToken) == x.Unavailable) {
			t.Errorf("verify: %s: %+v %v", x.Name, cl, err)
		}
	}
	for _, x := range cs.SignedOut {
		session, subject, err := connect(x.Issuer, "").SignedOut(t.Context(), x.Token)
		if (err == nil) != x.OK || session != x.Session || subject != x.Subject {
			t.Errorf("signed out: %s: %s %s %v", x.Name, session, subject, err)
		}
	}
	for _, x := range cs.Finish {
		l := client.Login{State: x.Login.State, Nonce: x.Login.Nonce, Verifier: x.Login.Verifier, Redirect: x.Login.Redirect, Strong: x.Login.Strong}
		if x.Login.After > 0 {
			l.After = time.Unix(x.Login.After, 0)
		}
		q, _ := url.ParseQuery(x.Query)
		who, tok, err := connect(x.Issuer, "").Finish(t.Context(), l, q)
		var oe *client.OAuthError
		code := ""
		if errors.As(err, &oe) {
			code = oe.Code
		}
		if (err == nil) != x.OK || code != x.Code || x.OK && (who.Username != "ulf" || who.Name != "Ulf Ü" || len(who.Groups) != 1 || tok.AccessToken == "") || !x.OK && (who.Subject != "" || tok.AccessToken != "") {
			t.Errorf("finish: %s: %+v %v", x.Name, who, err)
		}
	}
	for _, x := range cs.Calls {
		var heard []client.Exchange
		c := connect(x.Issuer, x.Agent, func(_ context.Context, e client.Exchange) { heard = append(heard, e) })
		var err error
		switch x.Do {
		case "check":
			var ds []client.Decision
			q := client.Question{Principal: "p", Action: "read", Resource: client.Resource{Type: "docs.document", ID: "1"}}
			if ds, err = c.CheckAll(t.Context(), "", q, q); err == nil && (len(ds) != 2 || !ds[0].Allowed) {
				t.Errorf("%s: %+v", x.Name, ds)
			}
		case "post":
			_, err = c.Do(t.Context(), "POST", "/api/v1/things", map[string]any{}, nil)
		case "delete":
			_, err = c.Do(t.Context(), "DELETE", "/api/v1/things/1", nil, nil)
		}
		var e *client.Error
		status, code := 0, ""
		if errors.As(err, &e) {
			status, code = e.Status, e.Code
		}
		if len(heard) != x.Events || x.Status != 0 && (e == nil || heard[len(heard)-1].RequestID != e.RequestID || e.RequestID == "" || heard[len(heard)-1].Status != x.Status) || heard[len(heard)-1].Attempt != len(heard) {
			t.Errorf("call: %s: heard of %+v", x.Name, heard)
		}
		r, _ := http.Get(x.Issuer + "/count")
		n, _ := io.ReadAll(r.Body)
		if (err == nil) != x.OK || status != x.Status || x.Code != "" && code != x.Code || string(n) != fmt.Sprint(x.Requests) {
			t.Errorf("call: %s: %v after %s requests", x.Name, err, n)
		}
	}

	for _, bad := range []string{"", "id.example.com", "http://id.example.com/t/a", "ftp://localhost"} {
		if _, err := client.New(bad, client.Options{}); err == nil {
			t.Errorf("the issuer %q passes", bad)
		}
	}
	if _, err := client.New("https://id.example.com/t/a", client.Options{Agent: "http://agent:8181"}); err == nil {
		t.Error("tokens would go to the agent in the clear")
	}
	address, l := connect("https://id.example.com/t/a", "").Begin(client.LoginOptions{Redirect: "https://app.test/callback", Strong: true})
	u, _ := url.Parse(address)
	if q := u.Query(); u.Path != "/t/a/oauth/authorize" || q.Get("state") != l.State || q.Get("nonce") != l.Nonce || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == l.Verifier || q.Get("acr_values") != "aal2" || len(l.Verifier) < 43 {
		t.Errorf("begin: %s %+v", address, l)
	}
	if address, _ = connect("https://id.example.com/t/a", "").Begin(client.LoginOptions{Create: true}); !strings.Contains(address, "prompt=create") {
		t.Error(address)
	}
	if a := connect("https://id.example.com/t/a", "").SignOutURL("https://app.test/", "x.y"); !strings.Contains(a, "id_token_hint=x.y") {
		t.Error(a)
	}
	if a := connect("https://id.example.com/t/a", "").AccountURL(); !strings.HasPrefix(a, "https://id.example.com/t/a/console/?from=") || !strings.HasSuffix(a, "#account/signin") {
		t.Error(a)
	}
}

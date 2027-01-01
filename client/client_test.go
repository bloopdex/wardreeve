package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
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
	for _, x := range cs.Own {
		c, browser := connect(x.Issuer, ""), client.Browser{IP: "198.51.100.7", UserAgent: "Test Browser", Languages: "ja"}
		at, err := c.SignIn(browser).Begin(t.Context(), client.Wanted{Strong: x.Strong})
		if err != nil || at.Step != "identify" || len(at.Methods) != 2 || at.Providers[0] != (client.Provider{ID: "p1", Slug: "corp", Name: "Corp", Provider: "okta"}) || at.Person != nil {
			t.Fatalf("own pages: %s: %+v %v", x.Name, at, err)
		}
		done, err := c.SignIn(browser).Answer(t.Context(), at.Attempt, client.Answer{Method: "password", Login: "ulf", Password: x.Password})
		var e *client.Error
		if errors.As(err, &e); (err == nil) != x.OK || !x.OK && (done.Person != nil || (e != nil) != (x.Code != "") || e != nil && e.Code != x.Code) {
			t.Errorf("own pages: %s: %+v %v", x.Name, done, err)
		}
		if x.OK {
			me, err := c.Account(done.Person.Tokens.AccessToken, browser).Get(t.Context())
			if err != nil || me.User.Username != "ulf" || done.Person.Name != "Ulf Ü" || done.Step != "done" {
				t.Errorf("own pages: %s: %+v %+v %v", x.Name, done, me, err)
			}
		}
	}
	if strong, ok := client.Confirm(&client.Error{Code: "step_up_required", Required: []client.Obligation{{Kind: "require_aal", Args: []string{"2"}}}}); !strong || !ok {
		t.Error("the second factor is not asked for")
	}
	if strong, ok := client.Confirm(&client.Error{Code: "step_up_required", Required: []client.Obligation{{Kind: "reauthenticate"}}}); strong || !ok {
		t.Error("a new sign-in is not asked for")
	}
	if _, ok := client.Confirm(errors.New("x")); ok {
		t.Error("any error asks for a sign-in")
	}
	for _, x := range cs.Webhooks {
		h := http.Header{}
		for k, v := range x.Headers {
			h.Set(k, v)
		}
		if e, err := client.Webhook(x.Secret, h, []byte(x.Body)); (err == nil) != x.OK || x.OK && (e.ID != "e1" || e.Type != "user.created" || e.Target != "user:2" || !strings.Contains(string(e.Data), "Ü")) || errors.Is(err, client.ErrWebhook) != (!x.OK && x.Secret != "whsec_") {
			t.Errorf("webhook: %s: %+v %v", x.Name, e, err)
		}
	}
	for _, x := range cs.Visible {
		var d client.Decision
		raw, _ := json.Marshal(x.Decision)
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		got, err := d.Visible(x.Record)
		if (err == nil) != x.OK || !maps.Equal(got, x.Want) || len(x.Record) != 3 || x.Record["iban"] == nil {
			t.Errorf("visible: %s: %v %v", x.Name, got, err)
		}
	}
	for _, x := range cs.Lists {
		var o client.Objects
		var object client.Ref
		var inside []client.Ref
		for from, to := range map[any]any{&x.List: &o, &x.Object: &object, &x.Inside: &inside} {
			raw, _ := json.Marshal(from)
			if err := json.Unmarshal(raw, to); err != nil {
				t.Fatal(err)
			}
		}
		if yes, sure := o.Allows(object, inside...); yes != (x.Want == "yes") || sure != (x.Want != "ask") {
			t.Errorf("list: %s: %v %v", x.Name, yes, sure)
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
		case "name":
			err = c.Name(t.Context(), "docs", "document", map[string]string{"1": "Budget"})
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
	if a, _ := connect("https://id.example.com/t/a", "").Begin(client.LoginOptions{Redirect: "https://app.test/", Language: "fr"}); !strings.Contains(a, "ui_locales=fr") {
		t.Error(a)
	}
	if a := connect("https://id.example.com/t/a", "").SignOutURL("https://app.test/", "x.y"); !strings.Contains(a, "id_token_hint=x.y") {
		t.Error(a)
	}
	if a := connect("https://id.example.com/t/a", "").AccountURL(); !strings.HasPrefix(a, "https://id.example.com/t/a/account/?from=") {
		t.Error(a)
	}
}

// An API tells programs that know only its address where to sign in.
func TestDescribe(t *testing.T) {
	c, _ := client.New("https://id.example.com/t/a", client.Options{Audience: "https://tools.example.com/mcp", Described: true})
	address, d, err := c.Describe("tools.use")
	if raw, _ := json.Marshal(d); err != nil || address != "https://tools.example.com/.well-known/oauth-protected-resource/mcp" ||
		string(raw) != `{"authorization_servers":["https://id.example.com/t/a"],"bearer_methods_supported":["header"],"resource":"https://tools.example.com/mcp","scopes_supported":["tools.use"]}` {
		t.Error(address, string(raw), err)
	}
	for token, want := range map[string]string{"": `Bearer resource_metadata="` + address + `"`, "Bearer x": `Bearer error="invalid_token", resource_metadata="` + address + `"`} {
		w, r := httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", token)
		c.Authenticate(nil).ServeHTTP(w, r)
		if got := w.Header().Get("WWW-Authenticate"); w.Code != 401 || got != want {
			t.Error(w.Code, got)
		}
	}
	c, _ = client.New("https://id.example.com/t/a", client.Options{Audience: "app:docs", Described: true})
	if _, _, err := c.Describe(); err == nil {
		t.Error("a name is not an address")
	}
}

// What the browser sends as an ID is no step to another address, such as from one session to the whole account, and a redirect takes no token along.
func TestNothingGoesElsewhere(t *testing.T) {
	asked := ""
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked += r.Method + " " + r.URL.Path + "\n"
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	c, err := client.New(s.URL, client.Options{APIToken: "agt_x", HTTP: &http.Client{}, Attempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	a := c.Account("token", client.Browser{})
	for _, id := range []string{".", ".."} {
		if a.EndSession(t.Context(), id) == nil || c.Forget(t.Context(), "docs", "document", id) == nil {
			t.Error(id, "is an ID")
		}
	}
	if _, err := c.Do(t.Context(), "DELETE", "/api/v1/me/sessions/%2E%2e?x", nil, nil); err == nil || asked != "" {
		t.Error(err, asked)
	}
	if err := a.EndSession(t.Context(), "..."); err == nil || asked != "DELETE /api/v1/me/sessions/...\n" {
		t.Error("followed a redirect:", err, asked)
	}
	for _, x := range []any{client.Question{Token: "hush"}, client.Tokens{AccessToken: "hush"}, client.Login{State: "hush"}, client.Attempt{Flow: "hush"}, client.DeviceCode{DeviceCode: "hush"}} {
		if s := fmt.Sprintf("%v %+v", x, x); strings.Contains(s, "hush") {
			t.Error(s)
		}
	}
}

// Two rules guard one address: what each permit asks for reaches the handler.
func TestObligationsAddUp(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		field := "iban"
		if strings.Contains(string(body), `"list"`) {
			field = "salary"
		}
		fmt.Fprintf(w, `{"decisions":[{"allowed":true,"obligations":[{"kind":"mask_fields","args":[%q]}]}]}`, field)
	}))
	defer s.Close()
	c, err := client.New("https://id.test/t/acme", client.Options{Agent: s.URL})
	if err != nil {
		t.Fatal(err)
	}
	one := func(*http.Request) (client.Resource, error) { return client.Resource{Type: "hr.person", ID: "1"}, nil }
	var got map[string]any
	show := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got, err = client.DecisionFrom(r.Context()).Visible(map[string]any{"iban": "x", "salary": 1, "name": "n"})
	})
	w := httptest.NewRecorder()
	c.Authorize("read", one, c.Authorize("list", one, show, "mask_fields"), "mask_fields").ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 200 || err != nil || got["iban"] != nil || got["salary"] != nil || got["name"] != "n" {
		t.Error(w.Code, w.Body, got, err)
	}
}

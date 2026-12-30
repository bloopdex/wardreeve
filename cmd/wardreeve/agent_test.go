package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/client"
	"github.com/bloopdex/wardreeve/internal/agent"
)

// wire is a connection to the server that can be cut or tampered with.
type wire struct {
	mu   sync.Mutex
	turn func(path string, body []byte) ([]byte, error)
	full []byte // the last whole bundle
	hits map[string]int
}

func (w *wire) set(f func(path string, body []byte) ([]byte, error)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.turn = f
}

func (w *wire) RoundTrip(r *http.Request) (*http.Response, error) {
	path := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
	a, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	defer a.Body.Close()
	b, err := io.ReadAll(a.Body)
	if err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hits[path]++
	if a.StatusCode == 200 {
		if path == "bundle" && !bytes.Contains(b, []byte(`"after":`)) {
			w.full = b
		}
	}
	if w.turn != nil {
		if b, err = w.turn(path, b); err != nil {
			return nil, err
		}
	}
	a.Body, a.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
	a.Header.Del("Content-Length")
	return a, nil
}

// An agent decides next to the application, follows changes, and refuses once it cannot know better.
func TestAgent(t *testing.T) {
	i, olga := started(t)
	issuer := "http://" + i.host + "/t/acme"
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "docs", "name": "Documents", "audience": "https://docs.test"}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions", m{"model": json.RawMessage(docsModel), "policies": docsPolicies}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/submit", nil, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/activate", nil, nil)
	olga.do("acme", "PATCH", "/api/v1/tenant", m{"settings": m{"decisions": m{"log_permits": true}}}, nil)
	var cl, web struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	olga.do("acme", "POST", "/api/v1/applications/docs/clients", m{"client_name": "Agent", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.check", "authz.sync"}}, &cl)
	olga.do("acme", "POST", "/api/v1/applications/docs/clients", m{"client_name": "Backend", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.check", "authz.write"}}, &web)
	var ulf struct{ ID string }
	olga.do("acme", "POST", "/api/v1/users", m{"username": "ulf"}, &ulf)
	olga.do("acme", "PATCH", "/api/v1/users/"+ulf.ID, m{"status": "active"}, nil)

	if out, code := i.wardreeve("agent"); code != 1 || !strings.Contains(out, "WARDREEVE_AGENT_CLIENT_ID") {
		t.Errorf("an agent without settings: %d %s", code, out)
	}
	line := &wire{hits: map[string]int{}}
	const maxAge = 3 * time.Second
	a, err := agent.New(agent.Config{Issuer: issuer, Application: "docs", ClientID: cl.ID, ClientSecret: cl.Secret, MaxAge: maxAge, HTTP: &http.Client{Transport: line, Timeout: 10 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, ln) }()
	at := "http://" + ln.Addr().String()
	c, err := client.New(issuer, client.Options{ClientID: web.ID, ClientSecret: web.Secret, Agent: at})
	if err != nil {
		t.Fatal(err)
	}
	doc := func(who, action string) client.Question {
		return client.Question{Principal: who, Action: action, Resource: client.Resource{Type: "docs.document", ID: "1"}}
	}
	eventually := func(what string, f func() bool) {
		t.Helper()
		for end := time.Now().Add(15 * time.Second); !f(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("never: %s", what)
			}
		}
	}
	metric := func(name string) string {
		r, err := http.Get(at + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		_, rest, _ := strings.Cut(string(b), "\nwardreeve_agent_"+name+" ")
		v, _, _ := strings.Cut(rest, "\n")
		return v
	}
	ready := func() bool {
		r, err := http.Get(at + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode == 200
	}
	check := func(q client.Question) client.Decision {
		t.Helper()
		d, err := c.Check(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	viewer := []client.Tuple{{Object: client.Ref{Type: "docs.document", ID: "1"}, Relation: "viewer", Subject: client.Subject{Type: "user", ID: ulf.ID}}}

	// It answers itself, and a change that the caller has seen counts at once: until the copy has it, the server answers.
	eventually("ready", ready)
	if d := check(doc(ulf.ID, "read")); d.Allowed {
		t.Error("a permit without a relation")
	}
	rev, err := c.Write(t.Context(), "docs", viewer, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ds, err := c.CheckAll(t.Context(), rev, doc(ulf.ID, "read"), doc(ulf.ID, "write")); err != nil || !ds[0].Allowed || ds[1].Allowed {
		t.Errorf("right after the change: %+v %v", ds, err)
	}
	eventually("the change arrives", func() bool { return check(doc(ulf.ID, "read")).Allowed })
	before, local := line.count("check"), metric("answers_local_total")
	if !check(doc(ulf.ID, "read")).Allowed || line.count("check") != before || metric("answers_local_total") == local {
		t.Error("the server was asked although the copy can answer")
	}
	// The person's own token, and what only the server can answer.
	self, err := client.New(issuer, client.Options{ClientID: web.ID, ClientSecret: web.Secret})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := self.Grant(t.Context(), map[string][]string{"grant_type": {"client_credentials"}, "resource": {"https://docs.test"}})
	if err != nil {
		t.Fatal(err)
	}
	before = line.count("check")
	if d := check(client.Question{Token: tok.AccessToken, Action: "read", Resource: client.Resource{Type: "docs.document", ID: "1"}}); d.Allowed || line.count("check") != before {
		t.Errorf("a service's token: %+v", d)
	}
	var refused *client.Error
	if _, err := c.Check(t.Context(), client.Question{Token: tok.AccessToken + "x", Action: "read", Resource: client.Resource{Type: "docs.document", ID: "1"}}); !errors.As(err, &refused) || refused.Code != "invalid_subject_token" {
		t.Errorf("a forged token: %v", err)
	}
	other := doc(ulf.ID, "read")
	other.Resource.Type = "tenant"
	if _, err := c.Check(t.Context(), other); !errors.As(err, &refused) || refused.Status != 403 {
		t.Errorf("another application's object: %v", err)
	}

	// Decisions made here are in the server's log; it was never asked about this object.
	two := doc(ulf.ID, "read")
	two.Resource.ID = "2"
	check(two)
	eventually("a local decision in the log", func() bool {
		var log struct {
			Items []struct{ Principal, Result, Object string }
		}
		olga.do("acme", "GET", "/api/v1/applications/docs/decisions?limit=100", nil, &log)
		for _, x := range log.Items {
			if x.Principal == ulf.ID && x.Result == "deny" && x.Object == "docs.document:2" {
				return true
			}
		}
		return false
	})

	// An answer that somebody changed or replayed is not believed, and does not renew the copy.
	for name, f := range map[string]func([]byte) []byte{
		"changed": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"status":"active"`), []byte(`"status":"activE"`), 1)
		},
		"unsigned": func(b []byte) []byte { return bytes.Replace(b, []byte(`"manifest":"e`), []byte(`"manifest":"f`), 1) },
	} {
		line.set(func(path string, b []byte) ([]byte, error) {
			if path == "bundle" {
				b = f(b)
			}
			return b, nil
		})
		eventually(name+": not ready", func() bool { return !ready() })
		if !check(doc(ulf.ID, "read")).Allowed {
			t.Errorf("%s: the server could still have answered", name)
		}
		line.set(nil)
		eventually(name+": ready again", ready)
	}
	olga.do("acme", "PATCH", "/api/v1/users/"+ulf.ID, m{"status": "suspended"}, nil)
	eventually("a suspension arrives", func() bool { return !check(doc(ulf.ID, "read")).Allowed })
	line.set(func(path string, b []byte) ([]byte, error) {
		if path == "bundle" {
			b = line.full
		}
		return b, nil
	})
	eventually("replayed: not ready", func() bool { return !ready() })
	if check(doc(ulf.ID, "read")).Allowed {
		t.Error("an old answer gave access back")
	}
	line.set(nil)
	olga.do("acme", "PATCH", "/api/v1/users/"+ulf.ID, m{"status": "active"}, nil)
	eventually("active again", func() bool { return ready() && check(doc(ulf.ID, "read")).Allowed })

	// Without the server: right for a while, then refusals, then right again.
	cut := time.Now()
	line.set(func(string, []byte) ([]byte, error) { return nil, errors.New("cut") })
	if !check(doc(ulf.ID, "read")).Allowed {
		t.Error("the copy does not bridge an outage")
	}
	if d := check(client.Question{Principal: ulf.ID, Action: "read", Resource: client.Resource{Type: "docs.document", ID: "1"}, Explain: true}); d.Allowed || d.Reason != "center_unreachable" {
		t.Errorf("a question for the server during the outage: %+v", d)
	}
	if _, err := self.Write(t.Context(), "docs", nil, viewer); err != nil {
		t.Fatal(err)
	}
	eventually("refusals", func() bool {
		d := check(doc(ulf.ID, "read"))
		if d.Allowed && time.Since(cut) > maxAge+time.Second {
			t.Fatal("access that was taken away outlives the copy's age")
		}
		return !d.Allowed && d.Reason == "stale"
	})
	if metric("answers_refused_total") == "0" {
		t.Error("refusals are not counted")
	}
	line.set(nil)
	eventually("recovery", ready)
	if d := check(doc(ulf.ID, "read")); d.Allowed || d.Reason == "stale" {
		t.Errorf("after the outage: %+v", d)
	}

	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func (w *wire) count(path string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.hits[path]
}

// A session that ends takes its access tokens with it at the agent too, long before they expire.
func TestAgentAndEndedSessions(t *testing.T) {
	i, olga := started(t)
	issuer := "http://" + i.host + "/t/acme"
	const back = "http://localhost:1/back"
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "docs", "name": "Documents", "audience": "https://docs.test"}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions", m{"model": json.RawMessage(docsModel), "policies": docsPolicies}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/submit", nil, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/activate", nil, nil)
	var cl, web struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	olga.do("acme", "POST", "/api/v1/applications/docs/clients", m{"client_name": "Agent", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.check", "authz.sync"}}, &cl)
	olga.do("acme", "POST", "/api/v1/applications/docs/clients", m{"client_name": "Web", "redirect_uris": []string{back}, "grant_types": []string{"authorization_code", "client_credentials"}, "scopes": []string{"openid", "authz.check", "authz.write"}}, &web)
	self, err := client.New(issuer, client.Options{ClientID: web.ID, ClientSecret: web.Secret, Audience: "https://docs.test"})
	if err != nil {
		t.Fatal(err)
	}
	var me struct {
		User struct{ ID string }
	}
	olga.do("acme", "GET", "/api/v1/me", nil, &me)
	if _, err := self.Write(t.Context(), "docs", []client.Tuple{{Object: client.Ref{Type: "docs.document", ID: "1"}, Relation: "viewer", Subject: client.Subject{Type: "user", ID: me.User.ID}}}, nil); err != nil {
		t.Fatal(err)
	}
	olga.http.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host == "localhost:1" {
			return http.ErrUseLastResponse
		}
		return nil
	}
	token := func() string {
		address, login := self.Begin(client.LoginOptions{Redirect: back, Scope: "openid"})
		if olga.open(address); olga.code == 200 {
			olga.submit("answer", "answer", "allow")
		}
		to, _ := url.Parse(olga.head.Get("Location"))
		_, tok, err := self.Finish(t.Context(), login, to.Query())
		if err != nil {
			t.Fatal(err)
		}
		return tok.AccessToken
	}

	// Two agents: one follows from before the end, the other starts after it.
	line := &wire{hits: map[string]int{}}
	alone := func(path string, b []byte) ([]byte, error) { // the server is out of reach for questions, not for the copy
		if path == "check" {
			return nil, errors.New("cut")
		}
		return b, nil
	}
	line.set(alone)
	run := func() func(token string) client.Decision {
		a, err := agent.New(agent.Config{Issuer: issuer, Application: "docs", ClientID: cl.ID, ClientSecret: cl.Secret, MaxAge: 30 * time.Second, HTTP: &http.Client{Transport: line, Timeout: 40 * time.Second}})
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx, ln) }()
		t.Cleanup(func() { stop(); <-done })
		c, err := client.New(issuer, client.Options{ClientID: web.ID, ClientSecret: web.Secret, Agent: "http://" + ln.Addr().String()})
		if err != nil {
			t.Fatal(err)
		}
		return func(token string) client.Decision {
			d, err := c.Check(t.Context(), client.Question{Token: token, Action: "read", Resource: client.Resource{Type: "docs.document", ID: "1"}})
			if err != nil {
				t.Fatal(err)
			}
			return d
		}
	}
	until := func(what string, f func() bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); !f(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("never: %s", what)
			}
		}
	}
	old, first := token(), run()
	until("the copy answers", func() bool { return first(old).Allowed })
	var sessions struct{ Items []struct{ ID string } }
	olga.do("acme", "GET", "/api/v1/me/sessions", nil, &sessions)
	olga.do("acme", "DELETE", "/api/v1/me/sessions/"+sessions.Items[0].ID, nil, nil)
	until("the agent hears of the end", func() bool { return !first(old).Allowed })
	if d := first(old); d.Reason != "center_unreachable" {
		t.Errorf("after the end: %+v", d)
	}
	if ds, err := self.CheckAll(t.Context(), "", client.Question{Principal: me.User.ID, Action: "read", Resource: client.Resource{Type: "docs.document", ID: "1"}}); err != nil || !ds[0].Allowed {
		t.Errorf("the person themselves keeps the access: %+v %v", ds, err)
	}
	late := run()
	until("the second copy is there", func() bool { return late("x").Reason == "center_unreachable" })
	time.Sleep(300 * time.Millisecond)
	if d := late(old); d.Allowed {
		t.Errorf("an agent that started later believes the token: %+v", d)
	}
}

// With certificate files the agent speaks HTTPS and nothing else.
func TestAgentHTTPS(t *testing.T) {
	pair, dir := selfSigned(t), t.TempDir()
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	write(t, dir, "cert.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})))
	write(t, dir, "key.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at := ln.Addr().String()
	ln.Close()
	for k, v := range map[string]string{"WARDREEVE_ISSUER": "http://localhost:1/t/acme", "WARDREEVE_AGENT_APPLICATION": "docs", "WARDREEVE_AGENT_CLIENT_ID": "c", "WARDREEVE_AGENT_CLIENT_SECRET": "s", "WARDREEVE_AGENT_LISTEN": at,
		"WARDREEVE_AGENT_TLS_CERT": filepath.Join(dir, "cert.pem"), "WARDREEVE_AGENT_TLS_KEY": filepath.Join(dir, "key.pem")} {
		t.Setenv(k, v)
	}
	before := slog.Default()
	defer slog.SetDefault(before)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- runAgent(ctx, nil) }()
	defer func() { stop(); <-done }()
	roots := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	roots.AddCert(leaf)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"}}}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		r, err := c.Get("https://" + at + "/healthz")
		if err == nil && r.StatusCode == 200 {
			r.Body.Close()
			break
		}
		if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	if r, err := http.Get("http://" + at + "/healthz"); err == nil && r.StatusCode == 200 {
		t.Error("it answers without encryption too")
	}
}

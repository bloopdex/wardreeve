// Package agent decides beside an application, from a copy of what decisions need. The copy follows
// the server and is good for a limited time; what it cannot answer, the server does, and if that is
// out of reach the answer is a refusal.
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bloopdex/wardreeve/client"
	"github.com/bloopdex/wardreeve/internal/api"
	"github.com/bloopdex/wardreeve/internal/authz"
)

// Settings lists the environment variables, like server.Settings.
var Settings = []struct{ Name, Default, Help string }{
	{"ISSUER", "", "Address of the tenant, such as https://id.example.com/t/acme. Required."},
	{"AGENT_APPLICATION", "", "Short name of the application whose questions the agent answers. Required."},
	{"AGENT_CLIENT_ID", "", "Client of the application with the scopes authz.check and authz.sync. Required."},
	{"AGENT_CLIENT_SECRET", "", "Its secret; or WARDREEVE_AGENT_CLIENT_SECRET_FILE. Required."},
	{"AGENT_LISTEN", "127.0.0.1:8181", "Address and port for the application."},
	{"AGENT_TOKEN", "", "What the application sends as a bearer token. Needed unless the address is local to the machine."},
	{"AGENT_TLS_CERT", "", "Certificate chain in a PEM file, to answer the application over HTTPS. A changed file is picked up by itself."},
	{"AGENT_TLS_KEY", "", "Its key file."},
	{"AGENT_MAX_AGE", "60", "Seconds after which the copy no longer counts if the server cannot be reached. 30 to 86400. Access that was taken away can last this long during an outage."},
}

// Config is what the settings say.
type Config struct {
	Issuer, Application, ClientID, ClientSecret, Listen, Token string
	TLSCert, TLSKey                                            string
	MaxAge                                                     time.Duration
	Version                                                    string       // for the server's status
	HTTP                                                       *http.Client // for connections to the server; default: one with a timeout of 55 seconds
}

// Load reads the settings.
func Load(env []string) (c Config, err error) {
	vars := map[string]string{}
	for _, s := range Settings {
		vars[s.Name] = s.Default
	}
	given := map[string]bool{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		name, ours := strings.CutPrefix(k, "WARDREEVE_")
		if !ours || v == "" || !strings.HasPrefix(name, "AGENT_") && strings.TrimSuffix(name, "_FILE") != "ISSUER" {
			continue
		}
		if base, file := strings.CutSuffix(name, "_FILE"); file {
			b, e := os.ReadFile(v)
			if e != nil {
				err = errors.Join(err, fmt.Errorf("%s: %w", k, e))
			}
			name, v = base, strings.TrimSpace(string(b))
		}
		if _, known := vars[name]; !known || given[name] {
			err = errors.Join(err, fmt.Errorf("%s: there is no such setting, or it is given twice", k))
		}
		given[name], vars[name] = true, v
	}
	get := func(name string) string { return vars[name] }
	c = Config{Issuer: strings.TrimRight(get("ISSUER"), "/"), Application: get("AGENT_APPLICATION"), ClientID: get("AGENT_CLIENT_ID"), ClientSecret: get("AGENT_CLIENT_SECRET"), Listen: get("AGENT_LISTEN"), Token: get("AGENT_TOKEN"), TLSCert: get("AGENT_TLS_CERT"), TLSKey: get("AGENT_TLS_KEY")}
	if c.Issuer == "" || c.Application == "" || c.ClientID == "" || c.ClientSecret == "" {
		err = errors.Join(err, errors.New("WARDREEVE_ISSUER, WARDREEVE_AGENT_APPLICATION, WARDREEVE_AGENT_CLIENT_ID and WARDREEVE_AGENT_CLIENT_SECRET are needed"))
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		err = errors.Join(err, errors.New("WARDREEVE_AGENT_TLS_CERT and WARDREEVE_AGENT_TLS_KEY belong together"))
	}
	n, e := strconv.Atoi(get("AGENT_MAX_AGE"))
	if e != nil || n < 30 || n > 86400 {
		err = errors.Join(err, errors.New("WARDREEVE_AGENT_MAX_AGE must be between 30 and 86400"))
	}
	c.MaxAge = time.Duration(n) * time.Second
	if host, _, e := net.SplitHostPort(c.Listen); e != nil {
		err = errors.Join(err, fmt.Errorf("WARDREEVE_AGENT_LISTEN: %w", e))
	} else if !loopback(host) && len(c.Token) < 32 {
		err = errors.Join(err, errors.New("WARDREEVE_AGENT_LISTEN can be reached from other machines, so WARDREEVE_AGENT_TOKEN with at least 32 characters is needed"))
	}
	return c, err
}

func loopback(host string) bool { return host == "localhost" || net.ParseIP(host).IsLoopback() }

// Agent is one running agent.
type Agent struct {
	c        Config
	api      *client.Client
	instance string

	mu     sync.RWMutex
	r      authz.Replica
	fresh  time.Time      // the copy was right at this moment or later
	tokens *client.Client // checks the tokens of people; made when the audience is known

	out     sync.Mutex
	made    []api.MadeDecision
	dropped atomic.Int64
	local   atomic.Int64
	central atomic.Int64
	refused atomic.Int64
}

// New makes an agent; Run starts it.
func New(c Config) (*Agent, error) {
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 55 * time.Second}
	}
	host, err := os.Hostname()
	if err != nil {
		host = "agent"
	}
	a := &Agent{c: c, instance: host[:min(len(host), 60)] + "-" + strconv.FormatUint(rand.Uint64()%1e6, 10)}
	a.api, err = client.New(c.Issuer, client.Options{ClientID: c.ClientID, ClientSecret: c.ClientSecret, Scopes: []string{"authz.check", "authz.sync"}, Attempts: 1, HTTP: c.HTTP})
	return a, err
}

// Run follows the server and answers the application until ctx ends.
func (a *Agent) Run(ctx context.Context, ln net.Listener) error {
	s := &http.Server{Handler: a.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn)}
	done := make(chan error, 1)
	go func() { done <- s.Serve(ln) }()
	var wg sync.WaitGroup
	wg.Go(func() { a.follow(ctx) })
	wg.Go(func() { a.report(ctx) })
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		err = s.Shutdown(end)
		wg.Wait()
		a.flush(end)
	}
	return err
}

// ---------------------------------------------------------------- following the server

func (a *Agent) follow(ctx context.Context) {
	pause := time.Duration(0)
	for ctx.Err() == nil {
		err := a.sync(ctx)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			pause = 100 * time.Millisecond // many changes in a row arrive together
		} else {
			slog.Warn("the copy could not be renewed", "error", err)
			pause = min(max(2*pause, time.Second), 15*time.Second)
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause/2 + rand.N(pause/2)):
		}
	}
}

func (a *Agent) age() time.Duration {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return since(a.fresh)
}

// since counts the time that a machine slept, too, which the clock that Go compares with leaves out on most systems. If somebody
// puts the clock back, the other one counts.
func since(t time.Time) time.Duration { return max(time.Since(t), time.Since(t.Round(0))) }

func (a *Agent) sync(ctx context.Context) error {
	a.mu.RLock()
	have := a.r.Revision
	a.mu.RUnlock()
	// What arrives was true at some moment after this one, so its age counts from here. No clock but
	// ours is involved.
	start := time.Now()
	var b api.SignedBundle
	wait := int(min(a.c.MaxAge/3, 20*time.Second).Seconds())
	if _, err := a.api.Do(ctx, http.MethodGet, "/api/v1/applications/"+url.PathEscape(a.c.Application)+"/bundle?"+url.Values{"after": {have}, "wait": {strconv.Itoa(wait)}, "instance": {a.instance}, "version": {a.c.Version}, "sessions": {"true"}}.Encode(), nil, &b); err != nil {
		return err
	}
	var m api.BundleManifest
	if err := a.api.Signed(ctx, b.Manifest, api.BundleType, &m); err != nil {
		return fmt.Errorf("the signature of the bundle: %w", err)
	}
	if sum := sha256.Sum256(b.Data); hex.EncodeToString(sum[:]) != m.SHA256 {
		return errors.New("the bundle is not the one that was signed")
	}
	if have != "" && m.Revision != have && authz.AtLeast(have, m.Revision) {
		return fmt.Errorf("the bundle is of %s, older than the copy at %s", m.Revision, have)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	audience := a.r.App.Audience
	if err := a.r.Apply(b.Data); err != nil {
		if errors.Is(err, authz.ErrGap) {
			a.r = authz.Replica{}
		}
		if a.r.Revision == "" {
			a.fresh = time.Time{} // start over
		}
		return err
	}
	if a.r.App.Audience != audience || a.tokens == nil {
		t, err := client.New(a.c.Issuer, client.Options{Audience: a.r.App.Audience, Attempts: 1, HTTP: a.c.HTTP})
		if err != nil {
			return err
		}
		a.tokens = t
	}
	a.fresh = start
	if a.r.Revision != have {
		slog.Info("the copy was renewed", "revision", a.r.Revision)
	}
	return nil
}

// ---------------------------------------------------------------- answering

type asked struct {
	Requests    []api.Question `json:"requests"`
	MinRevision string         `json:"min_revision,omitempty"`
}

type answer struct {
	Decisions []authz.Decision `json:"decisions"`
}

// Handler serves the application.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/check", a.check)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if age := a.age(); age > a.c.MaxAge {
			http.Error(w, "the copy is too old", http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /metrics", a.metrics)
	return mux
}

func problem(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(api.Problem{Type: "about:blank", Title: http.StatusText(status), Status: status, Code: code, Detail: detail})
}

func (a *Agent) check(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Web pages in a browser on this machine must not reach the agent. They cannot send this content
	// type to another origin without asking first, and a name of theirs that points here is not local.
	if t, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); t != "application/json" {
		problem(w, http.StatusUnsupportedMediaType, "invalid", "Send application/json.")
		return
	}
	if a.c.Token == "" {
		if !loopback((&url.URL{Host: r.Host}).Hostname()) {
			problem(w, http.StatusMisdirectedRequest, "invalid", "Without a token, the agent answers only to localhost.")
			return
		}
	} else {
		got, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(a.c.Token)) != 1 {
			problem(w, http.StatusUnauthorized, "invalid_token", "The agent's token is missing or wrong.")
			return
		}
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		problem(w, http.StatusRequestEntityTooLarge, "too_large", "The questions are too long.")
		return
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	d.UseNumber()
	var in asked
	if err := d.Decode(&in); err != nil || d.More() || len(in.Requests) == 0 || len(in.Requests) > 200 {
		problem(w, http.StatusBadRequest, "invalid", "Send between 1 and 200 questions as the API describes them.")
		return
	}
	qs, ds, why := a.decide(r.Context(), in)
	if why != "" {
		a.central.Add(1)
		a.forward(w, r, raw, len(in.Requests), why)
		return
	}
	a.local.Add(1)
	a.record(qs, ds)
	reply(w, ds)
}

func reply(w http.ResponseWriter, ds []authz.Decision) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Authz-Revision", ds[0].Revision)
	json.NewEncoder(w).Encode(answer{ds})
}

// decide answers all questions from one state of the copy, or says why it cannot.
func (a *Agent) decide(ctx context.Context, in asked) ([]authz.Request, []authz.Decision, string) {
	a.mu.RLock()
	tokens := a.tokens
	a.mu.RUnlock()
	qs, sessions := make([]authz.Request, len(in.Requests)), []string{}
	for i, q := range in.Requests {
		r := authz.Request{Principal: q.Principal, Action: q.Action, Resource: q.Resource, Context: q.Context, Supports: q.Supports, Capability: q.Capability, OnBehalfOf: q.OnBehalfOf, Explain: q.Explain,
			Session: authz.Session{Client: a.c.ClientID}}
		if q.Token != "" {
			if tokens == nil {
				return nil, nil, authz.ReasonStale
			}
			// Only the server knows opaque, bound and revoked tokens, and why a token is not good.
			cl, err := tokens.Verify(ctx, q.Token)
			if err != nil || q.Principal != "" && q.Principal != cl.Subject {
				return nil, nil, authz.ReasonUnreachable
			}
			r.Principal, r.Session = cl.Subject, authz.Session{Client: cl.Client}
			sessions = append(sessions, cl.Session)
			if cl.AuthTime > 0 {
				r.Session = authz.Session{AAL: 1, AMR: cl.AMR, AuthAt: time.Unix(cl.AuthTime, 0), Client: cl.Client, Present: true}
				if cl.ACR == "aal2" {
					r.Session.AAL = 2
				}
			}
		} else if q.Principal == "" {
			return nil, nil, authz.ReasonUnreachable
		}
		qs[i] = r
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if since(a.fresh) > a.c.MaxAge || in.MinRevision != "" && !authz.AtLeast(a.r.Revision, in.MinRevision) {
		return nil, nil, authz.ReasonStale
	}
	if slices.ContainsFunc(sessions, a.r.Ended) { // most of these tokens are worth nothing now; the server knows the exceptions
		return nil, nil, authz.ReasonUnreachable
	}
	now := time.Now()
	out := make([]authz.Decision, len(qs))
	for i, q := range qs {
		var ok bool
		if out[i], ok = a.r.Decide(q, now); !ok {
			return nil, nil, authz.ReasonUnreachable
		}
	}
	return qs, out, ""
}

// forward asks the server. Out of its reach, every question is refused.
func (a *Agent) forward(w http.ResponseWriter, r *http.Request, raw []byte, n int, why string) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var out json.RawMessage
	rev, err := a.api.Do(ctx, http.MethodPost, "/api/v1/check", json.RawMessage(raw), &out)
	var e *client.Error
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Authz-Revision", rev)
		w.Write(out)
	case errors.As(err, &e) && e.Status < 500 && e.Status != http.StatusUnauthorized && e.Status != http.StatusTooManyRequests:
		problem(w, e.Status, e.Code, e.Detail)
	default:
		slog.Warn("a question was refused, because the server cannot be reached", "reason", why, "error", err)
		a.refused.Add(1)
		a.mu.RLock()
		at := a.r.Revision
		a.mu.RUnlock()
		ds := make([]authz.Decision, n)
		for i := range ds {
			ds[i] = authz.Decision{Result: authz.Indeterminate, Reason: why, Revision: at}
		}
		reply(w, ds)
	}
}

// ---------------------------------------------------------------- reporting

const maxMade = 20000

func (a *Agent) record(qs []authz.Request, ds []authz.Decision) {
	a.out.Lock()
	defer a.out.Unlock()
	now := time.Now()
	for i, d := range ds {
		if len(a.made) >= maxMade {
			a.dropped.Add(1)
			continue
		}
		a.made = append(a.made, api.MadeDecision{At: now, Principal: qs[i].Principal, Action: qs[i].Action, Object: qs[i].Resource.String(), Result: d.Result, Reason: d.Reason, Version: d.Version, Revision: d.Revision})
	}
}

func (a *Agent) report(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.flush(ctx)
		}
	}
}

// flush sends what was decided. What cannot be sent now is kept for the next time.
func (a *Agent) flush(ctx context.Context) {
	for {
		a.out.Lock()
		part := slices.Clone(a.made[:min(len(a.made), 1000)])
		a.out.Unlock()
		if len(part) == 0 {
			return
		}
		_, err := a.api.Do(ctx, http.MethodPost, "/api/v1/applications/"+url.PathEscape(a.c.Application)+"/decisions", map[string]any{"decisions": part}, nil)
		var e *client.Error
		if err != nil && !(errors.As(err, &e) && e.Status == http.StatusBadRequest) {
			return
		}
		if err != nil { // the server will never take these
			slog.Error("decisions were not reported", "error", err)
			a.dropped.Add(int64(len(part)))
		}
		a.out.Lock()
		a.made = slices.Delete(a.made, 0, len(part))
		a.out.Unlock()
	}
}

func (a *Agent) metrics(w http.ResponseWriter, r *http.Request) {
	one := func(name, typ, help string, v any) {
		fmt.Fprintf(w, "# HELP wardreeve_agent_%s %s\n# TYPE wardreeve_agent_%s %s\nwardreeve_agent_%s %v\n", name, help, name, typ, name, v)
	}
	a.mu.RLock()
	loaded, age := a.r.Revision != "", since(a.fresh).Seconds()
	a.mu.RUnlock()
	if loaded {
		one("copy_age_seconds", "gauge", "Time since the copy was known to be current.", age)
	}
	one("answers_local_total", "counter", "Requests answered from the copy.", a.local.Load())
	one("answers_central_total", "counter", "Requests that were left to the server.", a.central.Load())
	one("answers_refused_total", "counter", "Of those, requests refused because the server could not be reached.", a.refused.Load())
	one("reports_dropped_total", "counter", "Decisions missing from the server's log.", a.dropped.Load())
}

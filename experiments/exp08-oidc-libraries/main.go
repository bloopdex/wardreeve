// EXP-08: what happens when N clients redeem one authorization code at the same time?
// Probes two Go OpenID Provider libraries with (a) their own sample/default storage and
// (b) storage that consumes the code atomically. Research prototype, not Aegis code.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/luikyv/go-oidc/pkg/goidc"
	"github.com/luikyv/go-oidc/pkg/provider"
	"github.com/zitadel/oidc/v3/example/server/exampleop"
	"github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const redirect = "http://localhost:9999/cb"
const parallel = 32
const rounds = 20

var verifier = strings.Repeat("v", 50)

func challenge(v string) string {
	h := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// ---- zitadel/oidc ----

type atomicZitadel struct {
	*storage.Storage
	mu   sync.Mutex
	used map[string]bool
}

func (a *atomicZitadel) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.used[code] {
		return nil, errors.New("code already used")
	}
	r, err := a.Storage.AuthRequestByCode(ctx, code)
	if err == nil {
		a.used[code] = true
	}
	return r, err
}

func zitadel(atomic bool) (base, authPath, tokenPath, client string, login func(*http.Client, *url.URL) *url.URL) {
	var h http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	storage.RegisterClients(storage.NativeClient("native", redirect))
	st := storage.NewStorage(storage.NewUserStore(srv.URL))
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	if atomic {
		h = exampleop.SetupServer(srv.URL, &atomicZitadel{Storage: st, used: map[string]bool{}}, quiet, false)
	} else {
		h = exampleop.SetupServer(srv.URL, st, quiet, false)
	}
	return srv.URL, "/auth", "/oauth/token", "native", func(c *http.Client, at *url.URL) *url.URL {
		id := at.Query().Get("authRequestID")
		res := must(c.PostForm(srv.URL+"/login/username", url.Values{"username": {"test-user2"}, "password": {"verysecure"}, "id": {id}}))
		res.Body.Close()
		return must(res.Location())
	}
}

// ---- luikyv/go-oidc ----

// casManager hands out copies and rejects a save made from a stale copy.
type casManager struct {
	mu       sync.Mutex
	sessions map[string]*goidc.AuthnSession
	grants   map[string]goidc.Grant
	version  map[string]int
	loaded   map[*goidc.Grant]int
}

func (m *casManager) SaveSession(_ context.Context, s *goidc.AuthnSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.ID] = s
	return nil
}
func (m *casManager) Session(_ context.Context, id string) (*goidc.AuthnSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[id]; ok {
		return s, nil
	}
	return nil, goidc.ErrNotFound
}
func (m *casManager) find(match func(goidc.Grant) bool) (*goidc.Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, g := range m.grants {
		if match(g) {
			c := g
			m.loaded[&c] = m.version[id]
			return &c, nil
		}
	}
	return nil, goidc.ErrNotFound
}
func (m *casManager) Grant(_ context.Context, id string) (*goidc.Grant, error) {
	return m.find(func(g goidc.Grant) bool { return g.ID == id })
}
func (m *casManager) GrantByAuthCode(_ context.Context, code string) (*goidc.Grant, error) {
	return m.find(func(g goidc.Grant) bool { return g.AuthCode == code })
}
func (m *casManager) SaveGrant(_ context.Context, g *goidc.Grant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.version[g.ID] != m.loaded[g] {
		return errors.New("stale grant")
	}
	m.version[g.ID]++
	m.loaded[g] = m.version[g.ID]
	m.grants[g.ID] = *g
	return nil
}

func goOIDC(atomic bool) (base, authPath, tokenPath, client string, login func(*http.Client, *url.URL) *url.URL) {
	var h http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	key := must(rsa.GenerateKey(rand.Reader, 2048))
	cfg := provider.Config{Issuer: srv.URL, IDTokenAlgs: []goidc.SignatureAlgorithm{goidc.SigAlgRS256},
		JWKS: func(context.Context) (goidc.JSONWebKeySet, error) {
			return goidc.JSONWebKeySet{Keys: []goidc.JSONWebKey{{Key: key, KeyID: "k", Algorithm: string(jose.RS256), Use: "sig"}}}, nil
		}}
	code := provider.AuthCodeGrantConfig{ResponseTypes: []goidc.ResponseType{goidc.ResponseTypeCode}}
	if atomic {
		m := &casManager{sessions: map[string]*goidc.AuthnSession{}, grants: map[string]goidc.Grant{}, version: map[string]int{}, loaded: map[*goidc.Grant]int{}}
		cfg.Manager, code.Manager = m, m
	}
	policy := goidc.NewPolicy("auto",
		func(*http.Request, *goidc.AuthnSession, *goidc.Client) bool { return true },
		func(_ http.ResponseWriter, _ *http.Request, s *goidc.AuthnSession, _ *goidc.Client) (goidc.Status, error) {
			s.Subject = "u1"
			s.GrantedScopes = s.Scopes
			return goidc.StatusSuccess, nil
		})
	p := must(provider.New(cfg,
		provider.WithScopes(goidc.ScopeOpenID),
		provider.WithNoneAuthn(),
		provider.WithAuthCodeGrant(code,
			provider.WithPKCE([]goidc.CodeChallengeMethod{goidc.CodeChallengeMethodSHA256}, provider.WithPKCERequired()),
			provider.WithIssuerResponseParameter(),
			provider.WithAuthPolicies(policy)),
		provider.WithStaticClients(&goidc.Client{ID: "native", ClientMeta: goidc.ClientMeta{
			RedirectURIs: []string{redirect}, ScopeIDs: "openid",
			GrantTypes: []goidc.GrantType{goidc.GrantAuthorizationCode}, ResponseTypes: []goidc.ResponseType{goidc.ResponseTypeCode},
			TokenAuthnMethod: goidc.AuthnMethodNone}}),
	))
	h = p.Handler()
	return srv.URL, "/authorize", "/token", "native", nil
}

// ---- probe ----

func getCode(base, authPath, client string, login func(*http.Client, *url.URL) *url.URL, extra url.Values) (string, url.Values) {
	jar := must(cookiejar.New(nil))
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	q := url.Values{"client_id": {client}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {"openid"}, "state": {"s"}, "nonce": {"n"}}
	for k, v := range extra {
		q[k] = v
	}
	next := base + authPath + "?" + q.Encode()
	for i := 0; i < 6; i++ {
		res := must(c.Get(next))
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		loc, err := res.Location()
		if err != nil {
			return "", url.Values{"error": {fmt.Sprint(res.StatusCode, " ", strings.TrimSpace(string(body)))}}
		}
		if login != nil && strings.HasPrefix(loc.Path, "/login") {
			loc = login(c, loc)
		}
		if strings.HasPrefix(loc.String(), redirect) {
			return loc.Query().Get("code"), loc.Query()
		}
		next = loc.String()
	}
	return "", url.Values{"error": {"too many redirects"}}
}

func redeem(c *http.Client, u, client, code, v string) (int, string) {
	f := url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "code": {code}, "redirect_uri": {redirect}}
	if v != "" {
		f.Set("code_verifier", v)
	}
	res, err := c.PostForm(u, f)
	if err != nil {
		return 0, err.Error()
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

type result struct {
	Library, Storage                                   string
	Rounds, Parallel                                   int
	RoundsWithDoubleRedemption, MaxSuccesses, MinSuccesses int
	SequentialReplay, WrongVerifier, NoChallenge, IssParam string
	PKCEMethods                                        any
}

var errRe = regexp.MustCompile(`"error":\s*"([^"]+)"`)

func short(code int, body string) string {
	if m := errRe.FindStringSubmatch(body); m != nil {
		return fmt.Sprint(code, " ", m[1])
	}
	return fmt.Sprint(code)
}

func probe(name, st string, setup func(bool) (string, string, string, string, func(*http.Client, *url.URL) *url.URL), atomic bool) result {
	base, authPath, tokenPath, client, login := setup(atomic)
	r := result{Library: name, Storage: st, Rounds: rounds, Parallel: parallel, MinSuccesses: parallel}
	pk := url.Values{"code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"}}
	hc := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: parallel}, Timeout: 20 * time.Second}
	for i := 0; i < rounds; i++ {
		code, q := getCode(base, authPath, client, login, pk)
		if code == "" {
			panic(fmt.Sprint(name, " no code: ", q))
		}
		if i == 0 {
			r.IssParam = fmt.Sprint(q.Get("iss") == base)
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok := 0
		gate := make(chan struct{})
		for j := 0; j < parallel; j++ {
			wg.Go(func() {
				<-gate
				if s, _ := redeem(hc, base+tokenPath, client, code, verifier); s == 200 {
					mu.Lock()
					ok++
					mu.Unlock()
				}
			})
		}
		close(gate)
		wg.Wait()
		if ok > 1 {
			r.RoundsWithDoubleRedemption++
		}
		r.MaxSuccesses, r.MinSuccesses = max(r.MaxSuccesses, ok), min(r.MinSuccesses, ok)
	}
	code, _ := getCode(base, authPath, client, login, pk)
	s1, _ := redeem(hc, base+tokenPath, client, code, verifier)
	s2, b2 := redeem(hc, base+tokenPath, client, code, verifier)
	r.SequentialReplay = fmt.Sprint(s1, " then ", short(s2, b2))
	code, _ = getCode(base, authPath, client, login, pk)
	r.WrongVerifier = short(redeem(hc, base+tokenPath, client, code, strings.Repeat("x", 50)))
	if code, q := getCode(base, authPath, client, login, nil); code == "" || q.Get("error") != "" {
		r.NoChallenge = "refused at authorization: " + q.Get("error")
	} else {
		r.NoChallenge = "code issued; redeem without verifier → " + short(redeem(hc, base+tokenPath, client, code, ""))
	}
	res := must(hc.Get(base + "/.well-known/openid-configuration"))
	var md map[string]any
	_ = json.NewDecoder(res.Body).Decode(&md)
	res.Body.Close()
	r.PKCEMethods = md["code_challenge_methods_supported"]
	return r
}

func main() {
	out := []result{
		probe("zitadel/oidc", "library's example storage", zitadel, false),
		probe("zitadel/oidc", "consume-on-read storage", zitadel, true),
		probe("luikyv/go-oidc", "library's default in-memory storage", goOIDC, false),
		probe("luikyv/go-oidc", "compare-and-set storage", goOIDC, true),
	}
	e := json.NewEncoder(os.Stdout)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	_ = e.Encode(out)
}

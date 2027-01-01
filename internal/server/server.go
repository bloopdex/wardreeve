package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bloopdex/wardreeve/internal/api"
	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/governance"
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/mail"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/ops"
	"github.com/bloopdex/wardreeve/internal/safehttp"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/bloopdex/wardreeve/internal/web"
)

// App is a running installation: all services on one database.
type App struct {
	Config Config
	DB     *db.DB
	Box    *secret.Box
	OAuth  *oauth.Server
	Fed    *federation.Service
	Gov    *governance.Service
	Worker *ops.Worker
	API    *api.Server

	pages   *web.Pages
	api     func(http.ResponseWriter, *http.Request, oauth.Site)
	limit   *limiter
	tenants allowances
	metrics metrics
	started time.Time

	certificates *certificates // if it serves TLS itself
}

// Open connects and assembles everything. The version is what the build was tagged with.
func Open(ctx context.Context, c Config, version string) (*App, error) {
	box, err := secret.NewBox(c.MasterKeys...)
	if err != nil {
		return nil, fmt.Errorf("WARDREEVE_MASTER_KEYS: %w", err)
	}
	address := c.DatabaseURL
	if c.Connections == 0 {
		c.Connections = 4 * runtime.GOMAXPROCS(0)
	}
	if u, err := url.Parse(address); err == nil && !u.Query().Has("pool_max_conns") {
		q := u.Query()
		q.Set("pool_max_conns", fmt.Sprint(c.Connections))
		u.RawQuery = q.Encode()
		address = u.String()
	}
	d, err := db.Open(ctx, address, c.Dev)
	if err != nil {
		return nil, err
	}
	if c.HashParallel == 0 {
		c.HashParallel = runtime.GOMAXPROCS(0) // what a container may use, not what the machine has
	}
	client := safehttp.New(c.Outbound, c.Dev, c.OutboundCAs)
	eng := authz.NewEngine(d)
	dir := &directory.Directory{Authz: eng}
	an := &authn.Service{DB: d, Box: box, Dir: dir, Hash: authn.NewHasher(c.HashParallel), SMS: c.SMSURL != ""}
	if c.Breached != "" {
		if err := client.CheckURL(c.Breached); err != nil {
			d.Pool.Close()
			return nil, fmt.Errorf("WARDREEVE_BREACHED_PASSWORDS_URL: %w", err)
		}
		an.Breached = &authn.Breached{URL: strings.TrimSuffix(c.Breached, "/") + "/", Do: client.Do}
	}
	a := &App{Config: c, DB: d, Box: box, started: time.Now(), limit: newLimiter(c.RateLimit)}
	a.Fed = &federation.Service{DB: d, Box: box, Dir: dir, Net: client, Authn: an}
	an.Outside = a.Fed.Outside
	a.Gov = &governance.Service{Authz: eng, Authn: an}
	a.OAuth = &oauth.Server{DB: d, Keys: &keys.Service{Box: box}, Authn: an, Authz: eng, Net: client, ClientCAs: c.ClientCAs, Record: newLimiter(c.RateLimit).allow}
	a.pages = web.New(a.OAuth, a.Fed)
	a.OAuth.UI = a.pages
	a.Worker = &ops.Worker{OAuth: a.OAuth, Fed: a.Fed, Gov: a.Gov, Box: box, Net: client}
	if a.Worker.Email, a.Worker.SMS, err = senders(c, client); err != nil {
		d.Pool.Close()
		return nil, err
	}
	a.API = &api.Server{OAuth: a.OAuth, Fed: a.Fed, Gov: a.Gov, Box: box, Net: client, LookupTXT: net.DefaultResolver.LookupTXT, SiteOf: a.Site, Version: version, Platform: a.platform}
	a.api = a.API.Handler()
	return a, nil
}

// Close ends the connections.
func (a *App) Close() { a.DB.Pool.Close() }

func senders(c Config, client *safehttp.Client) (email, sms mail.Sender, err error) {
	if dir, ok := strings.CutPrefix(c.SMTP, "dir:"); ok {
		email = mail.Dir(dir)
	} else if c.SMTP != "" {
		u, err := url.Parse(c.SMTP)
		if err != nil || u.Scheme != "smtp" && u.Scheme != "smtps" {
			return nil, nil, errors.New("WARDREEVE_SMTP_URL: must begin with smtps:// or smtp://") // without the value, which has a password
		}
		email = mail.SMTP{URL: u, From: c.MailFrom, Roots: c.OutboundCAs}
	}
	if c.SMSURL != "" {
		if err := client.CheckURL(c.SMSURL); err != nil {
			return nil, nil, fmt.Errorf("WARDREEVE_SMS_URL: %w", err)
		}
		sms = mail.Gateway{URL: c.SMSURL, Token: c.SMSToken, Do: client.Do}
	}
	return email, sms, nil
}

// Site is a tenant at its address on this server.
func (a *App) Site(t tenant.Tenant) oauth.Site {
	return a.at(t, a.Config.Public.String(), "/t/"+t.Slug)
}

func (a *App) at(t tenant.Tenant, origin, prefix string) oauth.Site {
	host := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	s := oauth.Site{Site: authn.Site{Origin: origin, Base: origin + prefix, Host: host, Name: t.Name}, Tenant: t}
	if d := t.Settings.Login.PasskeyDomain; strings.HasSuffix(host, "."+d) {
		s.RP = d
	}
	if a.Config.MTLSURL != "" {
		s.MTLS = a.Config.MTLSURL + "/t/" + t.Slug
	}
	return s
}

// ---------------------------------------------------------------- requests

// Handler serves the public address.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.alive)
	mux.HandleFunc("GET /readyz", a.ready)
	mux.HandleFunc("/", a.route)
	return a.outer(mux)
}

func (a *App) alive(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) }

func (a *App) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := a.DB.Answers(ctx); err != nil {
		slog.WarnContext(ctx, "not ready", "error", err)
		http.Error(w, "the database does not answer", http.StatusServiceUnavailable)
		return
	}
	w.Write([]byte("ok\n"))
}

// route finds the tenant of a request: by the path on the public host, else by the host itself.
func (a *App) route(w http.ResponseWriter, r *http.Request) {
	host, path := strings.ToLower(r.Host), r.URL.Path
	own := host == a.Config.Public.Host || a.Config.MTLSURL != "" && "https://"+host == a.Config.MTLSURL
	var t tenant.Tenant
	var err error
	origin, prefix, name := a.Config.Public.String(), "", host
	overdone := func() bool {
		if a.tenants.take(name) {
			return false
		}
		a.metrics.limited.Add(1)
		w.Header().Set("Retry-After", strconv.Itoa(60-time.Now().Second()))
		refuse(w, r, http.StatusTooManyRequests, "too_many_requests", "This tenant has used up its requests for this minute.")
		return true
	}
	if own {
		// RFC 8414 puts the well-known part before the path of the issuer.
		if name, rest, ok := strings.Cut(strings.TrimPrefix(path, "/.well-known/"), "/t/"); ok && strings.HasPrefix(path, "/.well-known/") && !strings.Contains(rest, "/") {
			path = "/t/" + rest + "/.well-known/" + name
		}
		rest, ok := strings.CutPrefix(path, "/t/")
		slug, tail, slash := strings.Cut(rest, "/")
		if !ok || slug == "" {
			notHere(w)
			return
		}
		if !slash {
			http.Redirect(w, r, origin+"/t/"+url.PathEscape(slug)+"/", http.StatusPermanentRedirect)
			return
		}
		prefix, path = "/t/"+slug, "/"+tail
		if name = prefix; overdone() {
			return
		}
		t, err = tenant.BySlug(r.Context(), a.DB, slug)
	} else {
		h, port, e := net.SplitHostPort(host)
		if e == nil {
			name = h
		}
		if overdone() {
			return
		}
		// The address goes into links that are mailed, and a proxy may pass on any port that somebody writes.
		if origin = a.Config.Public.Scheme + "://" + name; port != "" && port == a.Config.Public.Port() {
			origin += ":" + port
		}
		t, err = tenant.ByHost(r.Context(), a.DB, name)
	}
	if errors.Is(err, db.ErrNotFound) || err == nil && t.Status != "active" {
		notHere(w)
		return
	} else if err != nil {
		slog.Log(r.Context(), db.Severity(r.Context()), "tenant lookup failed", "error", err)
		refuse(w, r, http.StatusServiceUnavailable, "unavailable", "Please try again.")
		return
	}
	a.tenants.learn(name, t.ID, t.Limits.Requests)
	note(r, "tenant", t.Slug)
	site := a.at(t, origin, prefix)
	u := *r.URL
	// From here on, paths begin at the tenant. An escaped slash stays one: it belongs to an ID.
	raw, whole := strings.CutPrefix(u.RawPath, prefix)
	if u.Path, u.RawPath = path, raw; !whole {
		u.RawPath = ""
	}
	r2 := web.For(r, site)
	r2.URL = &u
	a.tenant(w, r2, site)
}

// refuse answers what the server itself refuses: programs that use the API get the form that they know from there.
func refuse(w http.ResponseWriter, r *http.Request, status int, code, text string) {
	if !strings.Contains(r.URL.Path, "/api/v1/") {
		http.Error(w, text, status)
		return
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(api.Problem{Type: "about:blank", Title: http.StatusText(status), Status: status, Code: code, Detail: text})
}

func notHere(w http.ResponseWriter) {
	http.Error(w, "There is nothing at this address.", http.StatusNotFound)
}

// tenant hands a request to the part of the server that answers it.
func (a *App) tenant(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	p := r.URL.Path
	if name, ok := strings.CutPrefix(p, "/oauth/"); ok {
		h, methods := map[string]struct {
			fn      func(http.ResponseWriter, *http.Request, oauth.Site)
			methods string
		}{
			"authorize": {a.OAuth.Authorize, "GET POST"}, "logout": {a.OAuth.Logout, "GET POST"}, "userinfo": {a.OAuth.UserInfo, "GET POST OPTIONS"}, "jwks": {a.OAuth.JWKS, "GET OPTIONS"},
			"token": {a.OAuth.Token, "POST OPTIONS"}, "par": {a.OAuth.PAR, "POST OPTIONS"}, "introspect": {a.OAuth.Introspect, "POST OPTIONS"}, "revoke": {a.OAuth.Revoke, "POST OPTIONS"}, "device": {a.OAuth.Device, "POST OPTIONS"},
		}[name], r.Method
		if methods == http.MethodHead {
			methods = http.MethodGet
		}
		switch {
		case h.fn == nil:
			http.Error(w, "There is no such endpoint.", http.StatusNotFound)
		case !strings.Contains(h.methods, methods):
			w.Header().Set("Allow", strings.ReplaceAll(h.methods, " ", ", "))
			http.Error(w, "Use "+strings.ReplaceAll(h.methods, " ", " or ")+".", http.StatusMethodNotAllowed)
		default:
			h.fn(w, r, site)
		}
		return
	}
	switch {
	case p == "/.well-known/openid-configuration", p == "/.well-known/oauth-authorization-server":
		a.OAuth.Metadata(w, r, site)
	case p == "/.well-known/webauthn" && site.Base == site.Origin:
		a.OAuth.PasskeyOrigins(w, r, site)
	case p == "/.well-known/change-password" && site.Base == site.Origin: // where password managers send people
		http.Redirect(w, r, site.Base+"/account/#signin", http.StatusFound)
	case strings.HasPrefix(p, "/api/"), strings.HasPrefix(p, "/scim/"), strings.HasPrefix(p, "/access/"), strings.HasPrefix(p, "/.well-known/"):
		a.api(w, r, site)
	default:
		if (r.Method == http.MethodPost || p == "/device") && !a.limit.allow(audit.IP(r.Context())) {
			w.Header().Set("Retry-After", "60")
			a.pages.Problem(w, r, site, http.StatusTooManyRequests, "Too many requests came from your network. Please wait a minute.")
			return
		}
		a.pages.ServeHTTP(w, r)
	}
}

type notesKey struct{}

// note adds a value to the log line of a request.
func note(r *http.Request, k string, v any) {
	if n, ok := r.Context().Value(notesKey{}).(*[]any); ok {
		*n = append(*n, k, v)
	}
}

type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *recorder) WriteHeader(s int) {
	if r.status == 0 {
		r.status = s
	}
	r.ResponseWriter.WriteHeader(s)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// outer is around everything: who is asking, limits, headers, the log line and the metrics.
func (a *App) outer(next http.Handler) http.Handler {
	hsts := a.Config.Public.Scheme == "https"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ip, proxied := a.origin(r)
		theirs := r.Header.Get("X-Request-Id")
		if len(theirs) > 100 || strings.ContainsFunc(theirs, func(c rune) bool { return c <= ' ' || c > '~' }) {
			theirs = ""
		}
		trace := r.Header.Get("Traceparent")
		if !traceRE.MatchString(trace) || strings.Trim(trace[3:35], "0") == "" || strings.Trim(trace[36:52], "0") == "" { // all zeros mean nothing
			trace = ""
		}
		id := theirs
		if !proxied || id == "" {
			b := make([]byte, 12)
			rand.Read(b)
			id = hex.EncodeToString(b)
		}
		h := w.Header()
		h.Set("X-Request-Id", id)
		notes := []any{"id", id, "method", r.Method, "path", r.URL.Path, "ip", ip} // never the query: it can hold codes
		if trace != "" {
			notes = append(notes, "trace", trace[3:35])
		}
		if theirs != "" && theirs != id {
			notes = append(notes, "callers_id", theirs)      // the client libraries send the ID of the request that they serve
			if strings.Contains(r.URL.Path, "/access/v1/") { // AuthZEN wants its own back
				h.Set("X-Request-Id", theirs)
			}
		}
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Referrer-Policy", "no-referrer") // the pages choose their own
		if hsts {
			h.Set("Strict-Transport-Security", "max-age=63072000")
		}
		ctx := context.WithValue(r.Context(), notesKey{}, &notes)
		ctx = safehttp.WithTrace(audit.WithRequest(audit.WithOrigin(ctx, "", ip, r.UserAgent()), id), trace)
		if c := a.certificate(r, proxied); c != nil {
			ctx = oauth.WithClientCert(ctx, c)
		}
		if !strings.HasSuffix(r.URL.Path, "/export") {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
		} else {
			http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Hour))
		}
		rec := &recorder{ResponseWriter: w}
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				buf := make([]byte, 16<<10)
				slog.ErrorContext(ctx, "panic", "id", id, "value", fmt.Sprint(v), "stack", string(buf[:runtime.Stack(buf, false)]))
				if rec.status == 0 {
					refuse(rec, r, http.StatusInternalServerError, "internal", "Something went wrong here.")
				}
			}
			if rec.status >= 500 && errors.Is(r.Context().Err(), context.Canceled) {
				rec.status = 499 // the caller went away; as nginx counts it
			}
			took := time.Since(start)
			a.metrics.request(area(r.URL.Path), rec.status, took)
			slog.InfoContext(ctx, "request", append(notes, "status", rec.status, "bytes", rec.bytes, "ms", took.Milliseconds())...)
		}()
		next.ServeHTTP(rec, r.WithContext(ctx))
	})
}

// traceRE is a traceparent of W3C Trace Context, version 00.
var traceRE = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)

// area groups paths for the metrics, without letting callers invent new series.
func area(p string) string {
	if rest, ok := strings.CutPrefix(p, "/t/"); ok {
		_, p, _ = strings.Cut(rest, "/")
		p = "/" + p
	}
	for _, x := range []string{"/oauth/authorize", "/oauth/token", "/oauth/", "/api/v1/check", "/api/v1/list-", "/api/", "/access/", "/scim/", "/login", "/console", "/assets", "/.well-known/"} {
		if strings.HasPrefix(p, x) {
			return strings.Trim(x, "/-")
		}
	}
	return "other"
}

// origin returns the caller's address. Behind trusted proxies it is the last address in
// X-Forwarded-For that is not one of them; anything before it could be invented.
func (a *App) origin(r *http.Request) (ip string, proxied bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap().WithZone("")
	if !a.trusted(addr) {
		return addr.String(), false
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		if addr = hop.Unmap().WithZone(""); !a.trusted(addr) {
			break
		}
	}
	return addr.String(), true
}

func (a *App) trusted(ip netip.Addr) bool {
	for _, p := range a.Config.Proxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// certificate is the client's certificate from the TLS connection, or from a trusted proxy in the
// header of RFC 9440.
func (a *App) certificate(r *http.Request, proxied bool) *x509.Certificate {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return r.TLS.PeerCertificates[0]
	}
	if v := r.Header.Get("Client-Cert"); proxied && len(v) > 2 && len(v) < 16<<10 {
		if raw, err := base64.StdEncoding.DecodeString(strings.Trim(v, ":")); err == nil {
			if c, err := x509.ParseCertificate(raw); err == nil {
				return c
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- listening

// Run serves until ctx ends, then lets running requests finish.
func (a *App) Run(ctx context.Context) error {
	c := a.Config
	type listener struct {
		name, address string
		handler       http.Handler
		tls           *tls.Config
	}
	ls := []listener{{"public", c.Listen, a.Handler(), nil}}
	if len(c.TLSCert) > 0 {
		a.certificates = &certificates{cert: c.TLSCert, key: c.TLSKey}
		t, err := a.certificates.config()
		if err != nil {
			return err
		}
		ls[0].tls = t
		if c.MTLSListen != "" {
			// The certificate is only asked for here: browsers would bother people with it. Who signed
			// it is checked where it is used, because self-signed ones have their place too.
			t = t.Clone()
			t.ClientAuth = tls.RequestClientCert
			ls = append(ls, listener{"mtls", c.MTLSListen, a.Handler(), t})
		}
	}
	if c.Metrics != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /healthz", a.alive)
		mux.HandleFunc("GET /readyz", a.ready)
		mux.HandleFunc("GET /metrics", a.serveMetrics)
		ls = append(ls, listener{"metrics", c.Metrics, mux, nil})
	}
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	a.API.Stopping = ctx.Done()
	var wg sync.WaitGroup
	if c.Jobs {
		wg.Go(func() { a.Worker.Run(ctx) })
	} else {
		wg.Go(func() { a.OAuth.Authz.RunLog(ctx) })
	}
	var servers []*http.Server
	for _, l := range ls {
		ln, err := net.Listen("tcp", l.address)
		if err != nil {
			stop(err)
			break
		}
		if l.tls != nil {
			ln = tls.NewListener(ln, l.tls)
		}
		s := &http.Server{Handler: l.handler, TLSConfig: l.tls, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
			ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
		servers = append(servers, s)
		slog.Info("listening", "for", l.name, "address", ln.Addr().String(), "tls", l.tls != nil)
		wg.Go(func() {
			if err := s.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
				stop(err)
			}
		})
	}
	<-ctx.Done()
	slog.Info("stopping")
	end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	for _, s := range servers {
		if s.Shutdown(end) != nil {
			s.Close()
		}
	}
	wg.Wait()
	last, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second) // requests may have used up the other time
	defer done()
	a.OAuth.Authz.FlushLog(last)
	if err := context.Cause(ctx); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// TLS serves with certificates from files.
func TLS(cert, key []string) (*tls.Config, error) {
	return (&certificates{cert: cert, key: key}).config()
}

// certificates reads certificate files again when they change, so that renewal needs no restart.
type certificates struct {
	cert, key []string

	mu      sync.Mutex
	checked time.Time
	changed []time.Time
	loaded  []tls.Certificate
}

func (c *certificates) config() (*tls.Config, error) {
	_, err := c.get(nil)
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: c.get, NextProtos: []string{"h2", "http/1.1"}}, err
}

// ends is when the first of those in use ends.
func (c *certificates) ends() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	first := c.loaded[0].Leaf.NotAfter
	for _, x := range c.loaded {
		if x.Leaf.NotAfter.Before(first) {
			first = x.Leaf.NotAfter
		}
	}
	return first
}

func (c *certificates) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.checked) > time.Minute {
		c.checked = time.Now()
		if err := c.reload(); err != nil {
			if c.loaded == nil {
				return nil, err
			}
			slog.Error("the new certificate cannot be used; the old one stays", "error", err)
		}
	}
	if hello != nil {
		for i := range c.loaded {
			if hello.SupportsCertificate(&c.loaded[i]) == nil {
				return &c.loaded[i], nil
			}
		}
	}
	return &c.loaded[0], nil
}

func (c *certificates) reload() error {
	var when []time.Time
	for _, f := range append(append([]string{}, c.cert...), c.key...) {
		s, err := os.Stat(f)
		if err != nil {
			return err
		}
		when = append(when, s.ModTime())
	}
	same := len(when) == len(c.changed)
	for i := range when {
		same = same && when[i].Equal(c.changed[i])
	}
	if same {
		return nil
	}
	var out []tls.Certificate
	for i := range c.cert {
		x, err := tls.LoadX509KeyPair(c.cert[i], c.key[i])
		if err != nil {
			return fmt.Errorf("%s: %w", c.cert[i], err)
		}
		out = append(out, x)
	}
	c.loaded, c.changed = out, when
	return nil
}

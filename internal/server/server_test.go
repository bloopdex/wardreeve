package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/bloopdex/wardreeve/internal/api"
	"github.com/bloopdex/wardreeve/internal/db"
	"image"
	"image/png"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/safehttp"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/jackc/pgx/v5"
)

func TestMain(m *testing.M) { defer testkit.DropTemplate(); m.Run() }

func setup(t *testing.T, env ...string) *App {
	t.Helper()
	c, err := Load(append([]string{"WARDREEVE_DEV=true", "WARDREEVE_PUBLIC_URL=http://localhost:8080", "WARDREEVE_DATABASE_URL=" + testkit.Database(t), "WARDREEVE_MASTER_KEYS=" + secret.NewKey(), "WARDREEVE_DATABASE_CONNECTIONS=4"}, env...))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Open(t.Context(), c, "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	testkit.Tenant(t, a.DB, "acme")
	return a
}

func get(a *App, target string, change ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", target, nil)
	r.RemoteAddr = "192.0.2.1:1234"
	for _, f := range change {
		f(r)
	}
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	return w
}

func TestConfig(t *testing.T) {
	key := secret.NewKey()
	good := []string{"WARDREEVE_DATABASE_URL=postgres://x", "WARDREEVE_MASTER_KEYS=" + key, "WARDREEVE_PUBLIC_URL=https://ID.example.com/"}
	c, err := Load(good)
	if err != nil || c.Public.String() != "https://id.example.com" || c.Listen != "127.0.0.1:8080" || !c.Jobs || c.RateLimit != 300 || len(c.Outbound) != 0 {
		t.Fatalf("%+v %v", c, err)
	}
	file := filepath.Join(t.TempDir(), "key")
	os.WriteFile(file, []byte(key+"\n"), 0o600)
	if c, err := Load([]string{good[0], good[2], "WARDREEVE_MASTER_KEYS_FILE=" + file}); err != nil || c.MasterKeys[0] != key {
		t.Errorf("from a file: %v", err)
	}
	if _, err := Load(nil); err == nil || strings.Count(err.Error(), "required") != 3 {
		t.Errorf("everything that is missing is named at once: %v", err)
	}
	for add, want := range map[string]string{
		"WARDREEVE_LISTNE=x":                            "LISTNE: there is no such setting",
		"WARDREEVE_MASTER_KEYS_FILE=" + file:            "given twice",
		"WARDREEVE_TRUSTED_PROXIES=10.0.0.0/8,proxy":    `"proxy" is not a network`,
		"WARDREEVE_JOBS=maybe":                          "true or false",
		"WARDREEVE_RATE_LIMIT=-1":                       "not a number",
		"WARDREEVE_LISTEN=8080":                         "address and port",
		"WARDREEVE_TLS_CERT=a.pem":                      "one key for each",
		"WARDREEVE_MTLS_LISTEN=:9443":                   "needs TLS_CERT",
		"WARDREEVE_DEV=true":                            "only for a server at localhost",
		"WARDREEVE_SMTP_URL=smtps://u:hush@mail.test":   "MAIL_FROM: is required",
		"WARDREEVE_CLIENT_CA=" + file:                   "holds no certificate",
		"WARDREEVE_OUTBOUND_CA=" + file:                 "holds no certificate",
		"WARDREEVE_MTLS_URL=https://x.test/path?query=": "must look like",
	} {
		if _, err := Load(append(good, add)); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "hush") || strings.Contains(err.Error(), key) {
			t.Errorf("%s: %v", add, err)
		}
	}
	for _, public := range []string{"http://id.example.com", "id.example.com", "https://id.example.com/path", "https://u@id.example.com", "http://localhost:80"} {
		if _, err := Load([]string{good[0], good[1], "WARDREEVE_PUBLIC_URL=" + public}); err == nil {
			t.Errorf("%s was accepted", public)
		}
	}
}

func TestRouting(t *testing.T) {
	a := setup(t)
	other := testkit.Tenant(t, a.DB, "other")
	if err := a.DB.InPlatform(t.Context(), func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `INSERT INTO tenant_domains (host, tenant_id, token, verified_at) VALUES ('login.other.test', $1, 'x', now()), ('soon.other.test', $1, 'y', NULL)`, other)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	const base = "http://localhost:8080"
	for target, want := range map[string]int{
		base + "/": 404, base + "/t/": 404, base + "/t/nobody/login": 404, base + "/t/acme": 308, base + "/t/acme/": 303, base + "/t/acme/console/": 200,
		base + "/t/acme/oauth/nothing": 404, base + "/t/acme/oauth/token": 405, base + "/t/acme/api/v1/me": 401, base + "/t/acme/api/v1/nothing": 404, base + "/healthz": 200, base + "/readyz": 200, base + "/metrics": 404,
		"http://login.other.test/console/": 200, "http://soon.other.test/console/": 404, "http://unknown.test/console/": 404, "http://login.other.test/t/acme/console/": 404,
	} {
		if w := get(a, target); w.Code != want {
			t.Errorf("%s: %d, want %d", target, w.Code, want)
		}
	}
	issuer := func(target string) string {
		var v struct{ Issuer string }
		json.Unmarshal(get(a, target).Body.Bytes(), &v)
		return v.Issuer
	}
	for target, want := range map[string]string{
		base + "/t/acme/.well-known/openid-configuration":            base + "/t/acme",
		base + "/.well-known/openid-configuration/t/acme":            base + "/t/acme",
		base + "/.well-known/oauth-authorization-server/t/other":     base + "/t/other",
		"http://login.other.test/.well-known/openid-configuration":   "http://login.other.test",
		"http://LOGIN.other.test/.well-known/openid-configuration":   "http://login.other.test",
		"http://localhost:8080/.well-known/openid-configuration/t/x": "",
	} {
		if got := issuer(target); got != want {
			t.Errorf("%s: issuer %q, want %q", target, got, want)
		}
	}
	// Nor does a port that somebody wrote: behind a proxy of its own, links would lead there.
	if got := func() string {
		var v struct{ Issuer string }
		json.Unmarshal(get(a, "http://login.other.test/.well-known/openid-configuration", func(r *http.Request) { r.Host = "login.other.test:4444" }).Body.Bytes(), &v)
		return v.Issuer
	}(); got != "http://login.other.test" {
		t.Error("the address has a port that somebody chose:", got)
	}
	a.Config.Public.Host = "localhost:8443"
	if got := issuer("http://login.other.test:8443/.well-known/openid-configuration"); got != "http://login.other.test:8443" {
		t.Error("the port of the installation is missing:", got)
	}
	a.Config.Public.Host = "localhost:8080"
	// A name in the Host header must not turn up in links of another tenant.
	if w := get(a, base+"/t/acme/login", func(r *http.Request) { r.Host = "evil.test" }); w.Code != 404 {
		t.Errorf("a foreign host name: %d", w.Code)
	}
	if err := tenant.SetStatus(authz.AsSystem(t.Context()), a.DB, other, "suspended"); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{base + "/t/other/console/", "http://login.other.test/console/", base + "/t/other/.well-known/openid-configuration", base + "/t/other/oauth/jwks"} {
		if w := get(a, target); w.Code != 404 {
			t.Errorf("suspended, but %s answers %d", target, w.Code)
		}
	}
}

func TestCallerAddress(t *testing.T) {
	a := &App{Config: Config{Proxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}}}
	for _, c := range []struct{ peer, forwarded, want string }{
		{"203.0.113.5:1", "", "203.0.113.5"},
		{"203.0.113.5:1", "198.51.100.1", "203.0.113.5"}, // not a proxy of ours
		{"10.0.0.1:1", "198.51.100.1", "198.51.100.1"},
		{"10.0.0.1:1", "6.6.6.6, 198.51.100.1", "198.51.100.1"},
		{"10.0.0.1:1", "6.6.6.6, 198.51.100.1, 10.0.0.7", "198.51.100.1"},
		{"10.0.0.1:1", "198.51.100.1, nonsense", "10.0.0.1"},
		{"10.0.0.1:1", "", "10.0.0.1"},
		{"[fd00::1]:1", "2001:db8::5", "2001:db8::5"},
		{"[::ffff:10.0.0.1]:1", "::ffff:198.51.100.1", "198.51.100.1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		if c.forwarded != "" {
			r.Header.Set("X-Forwarded-For", c.forwarded)
		}
		if got, _ := a.origin(r); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

func TestHeadersOfEveryAnswer(t *testing.T) {
	a := setup(t, "WARDREEVE_TRUSTED_PROXIES=10.1.2.3")
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	w := get(a, "http://localhost:8080/t/acme/api/v1/me", func(r *http.Request) { r.Header.Set("X-Request-Id", "invented") })
	slog.SetDefault(before)
	id := w.Header().Get("X-Request-Id")
	if id == "invented" || len(id) != 24 {
		t.Errorf("a stranger chose the request ID: %q", id)
	}
	if !strings.Contains(log.String(), "id="+id) || !strings.Contains(log.String(), "callers_id=invented") {
		t.Errorf("the log does not connect the caller's ID with ours: %s", log.String())
	}
	for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Strict-Transport-Security": ""} {
		if got := w.Header().Get(k); got != v {
			t.Errorf("%s: %q", k, got)
		}
	}
	if h := get(a, "http://localhost:8080/t/acme/console/").Header(); h.Get("Cross-Origin-Opener-Policy") != "same-origin" {
		t.Error("another page can keep a hold of the console's window")
	}
	if id := get(a, "http://localhost:8080/t/acme/access/v1/evaluation", func(r *http.Request) { r.Header.Set("X-Request-Id", "theirs") }).Header().Get("X-Request-Id"); id != "theirs" {
		t.Errorf("AuthZEN: the caller's request ID came back as %q", id)
	}
	proxy := func(id string) func(*http.Request) {
		return func(r *http.Request) { r.RemoteAddr = "10.1.2.3:5"; r.Header["X-Request-Id"] = []string{id} }
	}
	if id := get(a, "/healthz", proxy("abc-1")).Header().Get("X-Request-Id"); id != "abc-1" {
		t.Errorf("the proxy's request ID was lost: %q", id)
	}
	if id := get(a, "/healthz", proxy("a\nb")).Header().Get("X-Request-Id"); id == "a\nb" {
		t.Error("a request ID with a line break")
	}
	a.Config.Public.Scheme = "https"
	if get(a, "/healthz").Header().Get("Strict-Transport-Security") == "" {
		t.Error("no HSTS with https")
	}
}

func TestNoisyTenant(t *testing.T) {
	a := setup(t)
	other := testkit.Tenant(t, a.DB, "other")
	_ = other
	noisy, err := tenant.BySlug(t.Context(), a.DB, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := tenant.SetLimits(t.Context(), a.DB, noisy.ID, tenant.Limits{Requests: 3}); err != nil {
		t.Fatal(err)
	}
	ask := func(slug string) int { return get(a, "http://localhost:8080/t/"+slug+"/oauth/jwks").Code }
	limited := 0
	for range 20 {
		if ask("acme") == 429 {
			limited++
		}
		if c := ask("other"); c != 200 {
			t.Fatal("the quiet tenant is refused:", c)
		}
	}
	if limited < 14 { // 17, unless a minute began in between
		t.Error("refused:", limited)
	}
	for range 5 {
		if w := get(a, "http://localhost:8080/t/acme/api/v1/me"); w.Code == 429 {
			var p api.Problem
			if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.Code != "too_many_requests" || w.Header().Get("Retry-After") == "" {
				t.Error("programs cannot read it:", w.Body)
			}
			break
		}
	}
	if c := ask("nowhere"); c != 404 {
		t.Error(c)
	}
	// Without the limit it goes on in the next minute.
	if err := tenant.SetLimits(t.Context(), a.DB, noisy.ID, tenant.Limits{}); err != nil {
		t.Fatal(err)
	}
	a.tenants.minute--
	for range 5 {
		if c := ask("acme"); c != 200 {
			t.Error("still limited:", c)
		}
	}
}

// A request that belongs to a trace says so in the log; nonsense does not get there.
func TestTrace(t *testing.T) {
	a := setup(t)
	var b bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&b, nil)))
	defer slog.SetDefault(old)
	for parent, want := range map[string]bool{"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01": true, "00-00000000000000000000000000000000-00f067aa0ba902b7-01": false,
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01 x=y": false, "ff": false, "": false, "00-1-1-01": false,
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01": false, "00-4bf92f3577b34da6a3ce929d0e0e47360-00f067aa0ba902b-01": false} {
		b.Reset()
		get(a, "http://localhost:8080/healthz", func(r *http.Request) { r.Header.Set("Traceparent", parent) })
		if strings.Contains(b.String(), "trace=4bf92f3577b34da6a3ce929d0e0e4736") != want {
			t.Errorf("%q: %s", parent, b.String())
		}
	}
}

func TestLogo(t *testing.T) {
	a := setup(t)
	acme, err := tenant.BySlug(t.Context(), a.DB, "acme")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	png.Encode(&b, image.NewGray(image.Rect(0, 0, 4, 4)))
	if err := a.DB.InTenant(t.Context(), acme.ID, func(tx *db.Tx) error { return tenant.SetLogo(t.Context(), tx, b.Bytes()) }); err != nil {
		t.Fatal(err)
	}
	// Uploading another one meanwhile does not take back what somebody else is changing.
	uploaded := make(chan error, 1)
	if err := a.DB.InTenant(t.Context(), acme.ID, func(tx *db.Tx) error {
		now, err := tenant.Get(t.Context(), tx)
		if err != nil {
			return err
		}
		now.Settings.Branding.Color = "#123456"
		if err := tenant.Update(t.Context(), tx, "Acme & Co", now.Settings); err != nil {
			return err
		}
		go func() {
			uploaded <- a.DB.InTenant(t.Context(), acme.ID, func(tx *db.Tx) error { return tenant.SetLogo(t.Context(), tx, b.Bytes()) })
		}()
		testkit.Waiting(t, a.DB, 1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-uploaded; err != nil {
		t.Error(err)
	}
	if now, err := tenant.BySlug(t.Context(), a.DB, "acme"); err != nil || now.Name != "Acme & Co" || now.Settings.Branding.Color != "#123456" || now.Settings.Branding.Logo == "" {
		t.Errorf("%+v %v", now, err)
	}
	page := get(a, "http://localhost:8080/t/acme/recover")
	address := regexp.MustCompile(`<img src="(http://localhost:8080/t/acme/logo/[0-9a-f]+)"`).FindStringSubmatch(page.Body.String())
	if csp := page.Header().Get("Content-Security-Policy"); address == nil || !strings.Contains(csp, "img-src 'self' data:;") {
		t.Fatal(csp, page.Body)
	}
	if w := get(a, address[1]); w.Code != 200 || w.Header().Get("Content-Type") != "image/png" || !bytes.Equal(w.Body.Bytes(), b.Bytes()) || !strings.Contains(w.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Error(w.Code, w.Header())
	}
	testkit.Tenant(t, a.DB, "other")
	if w := get(a, strings.Replace(address[1], "/acme/", "/other/", 1)); w.Code != 404 {
		t.Error("another tenant shows it:", w.Code)
	}
}

func TestLimitAndMetrics(t *testing.T) {
	a := setup(t, "WARDREEVE_RATE_LIMIT=5")
	post := func(ip string) int {
		return get(a, "http://localhost:8080/t/acme/login/password", func(r *http.Request) { r.Method = "POST"; r.RemoteAddr = ip }).Code
	}
	last := time.Now().Unix() / 60
	for range 5 {
		post("192.0.2.1:1")
	}
	if c := post("192.0.2.1:9"); c != 429 && last == time.Now().Unix()/60 {
		t.Errorf("the sixth post in a minute: %d", c)
	}
	if c := post("192.0.2.2:1"); c == 429 {
		t.Error("another address is limited too")
	}
	l := newLimiter(1)
	if !l.allow("2001:db8::1") || l.allow("2001:db8::2") || !l.allow("2001:db8:0:1::1") {
		t.Error("an IPv6 customer has one /64")
	}
	get(a, "http://localhost:8080/t/acme/login", func(r *http.Request) { // the caller hangs up
		ctx, cancel := context.WithCancel(r.Context())
		cancel()
		*r = *r.WithContext(ctx)
	})
	w := httptest.NewRecorder()
	a.serveMetrics(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, want := range []string{`wardreeve_http_requests_total{area="login",status="429"}`, `wardreeve_http_requests_total{area="login",status="499"}`, "wardreeve_db_up 1", "wardreeve_outbox_waiting 0", `wardreeve_build_info{version="1.2.3 go`, `le="+Inf"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("metrics lack %s:\n%s", want, w.Body)
		}
	}
	for _, p := range []string{"/t/x/anything/else", "/wp-admin", "/t/x"} {
		if got := area(p); got != "other" {
			t.Errorf("%s makes the series %q", p, got)
		}
	}
}

func certificate(t *testing.T, dir, name string) (cert, key string, c *x509.Certificate) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ = x509.ParseCertificate(der)
	raw, _ := x509.MarshalPKCS8PrivateKey(k)
	cert, key = filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key")
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0o600)
	return cert, key, c
}

func TestClientCertificate(t *testing.T) {
	_, _, c := certificate(t, t.TempDir(), "job")
	a := &App{}
	with := func(h string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Client-Cert", h)
		return r
	}
	good := ":" + base64.StdEncoding.EncodeToString(c.Raw) + ":"
	if a.certificate(with(good), false) != nil {
		t.Error("a certificate that a stranger put into a header was believed")
	}
	if got := a.certificate(with(good), true); got == nil || !got.Equal(c) {
		t.Error("the proxy's certificate was lost")
	}
	for _, bad := range []string{"", "::", ":x:", ":" + base64.StdEncoding.EncodeToString([]byte("no certificate")) + ":"} {
		if a.certificate(with(bad), true) != nil {
			t.Errorf("%q made a certificate", bad)
		}
	}
}

func free(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// The real listeners: TLS, client certificates only on their own port, renewal, metrics, stopping.
func TestRun(t *testing.T) {
	dir := t.TempDir()
	cert, key, first := certificate(t, dir, "server")
	public, mtls, metrics := free(t), free(t), free(t)
	a := setup(t, "WARDREEVE_LISTEN="+public, "WARDREEVE_TLS_CERT="+cert, "WARDREEVE_TLS_KEY="+key, "WARDREEVE_MTLS_LISTEN="+mtls, "WARDREEVE_MTLS_URL=https://localhost:9443", "WARDREEVE_METRICS_LISTEN="+metrics)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()

	dcert, dkey, _ := certificate(t, dir, "client")
	pair, _ := tls.LoadX509KeyPair(dcert, dkey)
	asked := false
	client := func() *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true, DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { asked = true; return &pair, nil }}}}
	}
	fetch := func(at string) *http.Response {
		t.Helper()
		var a *http.Response
		var err error
		for range 100 {
			if a, err = client().Get(at); err == nil {
				a.Body.Close()
				return a
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal(err)
		return nil
	}
	if r := fetch("https://" + public + "/healthz"); r.StatusCode != 200 || asked || r.ProtoMajor != 2 || !r.TLS.PeerCertificates[0].Equal(first) {
		t.Errorf("public: %v, certificate asked %v", r.Status, asked)
	}
	if fetch("https://" + mtls + "/healthz"); !asked {
		t.Error("the second port does not ask for a certificate")
	}
	if r := fetch("http://" + metrics + "/metrics"); r.StatusCode != 200 {
		t.Error("metrics:", r.Status)
	}
	w := httptest.NewRecorder()
	if a.serveMetrics(w, httptest.NewRequest("GET", "/metrics", nil)); !strings.Contains(w.Body.String(), "\nwardreeve_tls_certificate_expires_timestamp_seconds ") {
		t.Error("nobody learns when the certificate ends")
	}
	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it does not stop")
	}

	// A renewed certificate is taken; a broken one leaves the old in place.
	cs := &certificates{cert: []string{cert}, key: []string{key}}
	cs.get(nil)
	certificate(t, dir, "server")
	os.Chtimes(cert, time.Now(), time.Now().Add(time.Second))
	cs.checked = time.Time{}
	if c, err := cs.get(nil); err != nil || string(c.Certificate[0]) == string(first.Raw) {
		t.Error("the renewed certificate is not used", err)
	}
	now := cs.loaded[0].Certificate[0]
	os.WriteFile(key, []byte("broken"), 0o600)
	os.Chtimes(key, time.Now(), time.Now().Add(2*time.Second))
	cs.checked = time.Time{}
	if c, err := cs.get(nil); err != nil || string(c.Certificate[0]) != string(now) {
		t.Error("a broken file took the certificate away", err)
	}

	// A port that is taken ends the program instead of leaving half of it.
	l, _ := net.Listen("tcp", public)
	defer l.Close()
	if err := a.Run(t.Context()); err == nil {
		t.Error("started on a port in use")
	}
}

func TestPanicIsOneFailedRequest(t *testing.T) {
	a := &App{Config: Config{Public: &url.URL{Scheme: "http", Host: "localhost"}}}
	h := a.outer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(fmt.Errorf("oh")) }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if b, _ := io.ReadAll(w.Body); w.Code != 500 || strings.Contains(string(b), "oh") {
		t.Errorf("%d %s", w.Code, b)
	}
}

func TestSenders(t *testing.T) {
	c := safehttp.New(nil, false)
	if _, _, err := senders(Config{SMTP: "http://user:hunter2@mail.test"}, c); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Error("another protocol, or an error with the password:", err)
	}
	if _, _, err := senders(Config{SMSURL: "https://169.254.169.254/"}, c); err == nil {
		t.Error("codes go to an address inside the network")
	}
	if e, s, err := senders(Config{}, c); e != nil || s != nil || err != nil {
		t.Error("senders that nobody set up:", e, s, err)
	}
	if e, s, err := senders(Config{SMTP: "smtps://mail.test", SMSURL: "https://sms.test"}, c); e == nil || s == nil || err != nil {
		t.Error(e, s, err)
	}
	if _, err := Load([]string{"WARDREEVE_MASTER_KEYS=x", "WARDREEVE_MASTER_KEYS_FILE=" + os.DevNull}); err == nil || !strings.Contains(err.Error(), "given twice") {
		t.Error("two values for one setting:", err)
	}
}

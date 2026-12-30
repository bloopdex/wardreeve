// Command wardreeve-saml connects SAML 2.0 with a tenant. To the tenant it looks like OpenID Connect on
// both sides: a company's SAML identity provider becomes an oidc connection, and an application
// that only speaks SAML becomes a client. XML and its signatures stay out of the server, which
// holds the keys and the accounts.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/bloopdex/wardreeve/client"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	"github.com/google/uuid"
)

// config is the file. Every *_file is a path, relative to the directory of the file.
type config struct {
	URL        string              `json:"url"`         // the public https address of this program
	Listen     string              `json:"listen"`      // default 127.0.0.1:8090; put a TLS proxy in front
	SecretFile string              `json:"secret_file"` // from: wardreeve genkey
	KeyFile    string              `json:"key_file"`    // from: wardreeve-saml keygen
	CertFile   string              `json:"cert_file"`
	StoreFile  string              `json:"store_file"` // address of a PostgreSQL database that remembers used assertions; needed for more than one bridge
	Issuer     string              `json:"issuer"`     // the tenant that signs people in for the apps
	Upstreams  map[string]upstream `json:"upstreams"`  // identity providers that people come from
	Apps       map[string]app      `json:"apps"`       // applications that people go to
}

type upstream struct {
	MetadataFile     string            `json:"metadata_file"` // of the identity provider
	ClientID         string            `json:"client_id"`     // that the tenant's connection uses here
	ClientSecretFile string            `json:"client_secret_file"`
	RedirectURIs     []string          `json:"redirect_uris"` // https://id.example.com/t/acme/login/callback/<connection>
	Subject          string            `json:"subject"`       // attribute with a lasting ID, if the NameID is none
	Claims           map[string]string `json:"claims"`        // claim -> attribute, besides the usual names
	MFA              []string          `json:"mfa_contexts"`  // authentication contexts that mean two factors
	AllowSHA1        bool              `json:"allow_sha1"`

	slug, secret string
	sp           *saml.ServiceProvider
}

type app struct {
	MetadataFile     string            `json:"metadata_file"` // of the service provider
	ClientID         string            `json:"client_id"`     // in the tenant
	ClientSecretFile string            `json:"client_secret_file"`
	NameID           string            `json:"name_id"`    // persistent, email or username; default: what the application asks for
	Attributes       map[string]string `json:"attributes"` // attribute -> claim; default email, name, username, groups
	RelayState       string            `json:"relay_state"`
	AllowSHA1        bool              `json:"allow_sha1"`

	slug string
	meta *saml.EntityDescriptor
	oidc *client.Client
}

type bridge struct {
	config
	base  *url.URL
	box   *secret.Box
	sign  ed25519.PrivateKey // for ID tokens
	key   *rsa.PrivateKey    // for SAML
	cert  *x509.Certificate
	log   *slog.Logger
	once  once
	idp   *saml.IdentityProvider
	bySP  map[string]*app // by entity ID
	ups   map[string]*upstream
	plain bool
}

var slugRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,38}$`)

func load(file string, log *slog.Logger) (*bridge, error) {
	b := &bridge{log: log, bySP: map[string]*app{}, ups: map[string]*upstream{}}
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if err := d.Decode(&b.config); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	read := func(p string) ([]byte, error) {
		if p == "" {
			return nil, errors.New("a file is not named")
		}
		if !filepath.IsAbs(p) {
			p = filepath.Join(filepath.Dir(file), p)
		}
		return os.ReadFile(p)
	}
	word := func(p string) (string, error) { raw, err := read(p); return strings.TrimSpace(string(raw)), err }

	b.URL = strings.TrimRight(b.URL, "/")
	b.base, err = url.Parse(b.URL)
	b.plain = err == nil && b.base.Scheme == "http" && b.base.Hostname() == "localhost" // for trying it out
	if err != nil || b.base.Scheme != "https" && !b.plain || b.base.Host == "" || b.base.Path != "" {
		return nil, fmt.Errorf("url: %q is not an https address without a path", b.URL)
	}
	if b.Listen == "" {
		b.Listen = "127.0.0.1:8090"
	}
	text, err := word(b.SecretFile)
	if err != nil {
		return nil, fmt.Errorf("secret_file: %w", err)
	}
	if b.box, err = secret.NewBox(text); err != nil {
		return nil, fmt.Errorf("secret_file: %w", err)
	}
	if b.once = newMemory(); b.StoreFile != "" {
		at, err := word(b.StoreFile)
		if err != nil {
			return nil, fmt.Errorf("store_file: %w", err)
		}
		if b.once, err = newShared(context.Background(), at, b.box); err != nil {
			return nil, fmt.Errorf("store_file: %w", err)
		}
	}
	raw, _ := base64.StdEncoding.DecodeString(text)
	seed, err := hkdf.Key(sha256.New, raw, nil, "saml/id-token/1", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	b.sign = ed25519.NewKeyFromSeed(seed)
	kp, err := read(b.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("key_file: %w", err)
	}
	cp, err := read(b.CertFile)
	if err != nil {
		return nil, fmt.Errorf("cert_file: %w", err)
	}
	pair, err := tls.X509KeyPair(cp, kp)
	if err != nil {
		return nil, fmt.Errorf("key_file and cert_file: %w", err)
	}
	var ok bool
	if b.key, ok = pair.PrivateKey.(*rsa.PrivateKey); !ok || b.key.N.BitLen() < 2048 {
		return nil, errors.New("key_file: an RSA key of at least 2048 bits is needed")
	}
	b.cert = pair.Leaf

	for slug, u := range b.Upstreams {
		if err := b.addUpstream(slug, u, read, word); err != nil {
			return nil, fmt.Errorf("upstreams.%s: %w", slug, err)
		}
	}
	for slug, a := range b.Apps {
		if !slugRE.MatchString(slug) {
			return nil, fmt.Errorf("apps.%s: the name must be lower-case letters, digits and hyphens", slug)
		}
		a.slug = slug
		if err := b.addApp(a, read, word); err != nil {
			return nil, fmt.Errorf("apps.%s: %w", slug, err)
		}
	}
	b.idp = b.identityProvider()
	return b, nil
}

func (b *bridge) at(path string) url.URL { u := *b.base; u.Path = path; return u }

func metadata(raw []byte) (*saml.EntityDescriptor, error) {
	m, err := samlsp.ParseMetadata(raw)
	if err == nil && m.EntityID == "" {
		err = errors.New("there is no entity ID")
	}
	if err == nil && !m.ValidUntil.IsZero() && m.ValidUntil.Before(time.Now()) {
		err = fmt.Errorf("it expired on %s", m.ValidUntil.Format(time.DateOnly))
	}
	if err != nil {
		return nil, fmt.Errorf("metadata_file: %w", err)
	}
	return m, nil
}

func (b *bridge) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })

	mux.HandleFunc("GET /idp/{up}/.well-known/openid-configuration", b.up(b.discovery))
	mux.HandleFunc("GET /idp/{up}/jwks", b.up(b.jwks))
	mux.HandleFunc("GET /idp/{up}/authorize", b.up(b.authorize))
	mux.HandleFunc("POST /idp/{up}/token", b.up(b.token))
	mux.HandleFunc("GET /idp/{up}/metadata", b.up(b.spMetadata))
	mux.HandleFunc("POST /idp/{up}/acs", b.up(b.acs))

	mux.HandleFunc("GET /saml/metadata", b.idp.ServeMetadata)
	mux.HandleFunc("GET /saml/sso", b.sso)
	mux.HandleFunc("POST /saml/sso", b.sso)
	mux.HandleFunc("GET /saml/start/{app}", b.start)
	mux.HandleFunc("GET /saml/callback", b.callback)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		h := w.Header()
		if !b.plain {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		mux.ServeHTTP(w, r)
	})
}

var script = regexp.MustCompile(`(?s)<script>(.*?)</script>`)

// form sends a page around a form that posts itself, and allows exactly the script in it.
func form(w http.ResponseWriter, page []byte) {
	csp := "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src"
	for _, m := range script.FindAllSubmatch(page, -1) {
		h := sha256.Sum256(m[1])
		csp += " 'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	}
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>Signing in</title></head>\n<body>%s</body>\n</html>\n", page)
}

func (b *bridge) problem(w http.ResponseWriter, r *http.Request, status int, text string, why error) {
	b.log.Warn("refused", "path", r.URL.Path, "status", status, "error", why)
	http.Error(w, text, status)
}

// ---------------------------------------------------------------- what the browser keeps

const patience = 30 * time.Minute // for signing in

// keep stores v in this browser, encrypted, under a name that the answer will bring back.
func (b *bridge) keep(w http.ResponseWriter, kind, id string, v any, site http.SameSite) error {
	raw, err := json.Marshal(struct {
		V     any
		Until time.Time
	}{v, time.Now().Add(patience)})
	if err != nil {
		return err
	}
	sealed, err := b.box.Seal(context.Background(), kind, uuid.Nil, id, raw)
	if err != nil {
		return err
	}
	text := base64.RawURLEncoding.EncodeToString(sealed)
	if len(text) > 3800 {
		return errors.New("the request is too long to be kept in a cookie")
	}
	b.cookie(w, kind, id, text, int(patience.Seconds()), site)
	return nil
}

func (b *bridge) cookie(w http.ResponseWriter, kind, id, value string, age int, site http.SameSite) {
	if b.plain {
		site = http.SameSiteLaxMode // None would need Secure; on localhost everything is the same site
	}
	http.SetCookie(w, &http.Cookie{Name: b.name(kind, id), Value: value, Path: "/", MaxAge: age, Secure: !b.plain, HttpOnly: true, SameSite: site})
}

func (b *bridge) name(kind, id string) string {
	name := kind + "_" + id[:16]
	if !b.plain {
		name = "__Host-" + name
	}
	return name
}

// take returns what keep stored, and removes it.
func (b *bridge) take(w http.ResponseWriter, r *http.Request, kind, id string, v any, site http.SameSite) error {
	if len(id) != 43 || strings.Trim(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
		return errors.New("the answer names no request")
	}
	c, err := r.Cookie(b.name(kind, id))
	if err != nil {
		return errors.New("this browser started no such request, or too long ago")
	}
	b.cookie(w, kind, id, "", -1, site)
	sealed, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return err
	}
	raw, err := b.box.Open(r.Context(), kind, uuid.Nil, id, sealed)
	if err != nil {
		return err
	}
	x := struct {
		V     any
		Until time.Time
	}{V: v}
	if err := json.Unmarshal(raw, &x); err != nil {
		return err
	}
	if time.Now().After(x.Until) {
		return errors.New("the request has expired")
	}
	return nil
}

// ---------------------------------------------------------------- program

const help = `Usage: wardreeve-saml COMMAND
  wardreeve-saml serve CONFIG    Run the bridge
  wardreeve-saml check CONFIG    Read the configuration and say what to register where
  wardreeve-saml keygen DIR      Make saml.key and saml.crt, for signing assertions
`

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if len(os.Args) != 3 {
		fmt.Fprint(os.Stderr, help)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(ctx, os.Args[2], log)
	case "check":
		var b *bridge
		if b, err = load(os.Args[2], log); err == nil {
			b.describe()
		}
	case "keygen":
		err = keygen(os.Args[2])
	default:
		fmt.Fprint(os.Stderr, help)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "wardreeve-saml:", err)
		os.Exit(1)
	}
}

func serve(ctx context.Context, file string, log *slog.Logger) error {
	b, err := load(file, log)
	if err != nil {
		return err
	}
	s := &http.Server{Addr: b.Listen, Handler: b.handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
	done := make(chan error, 1)
	go func() { done <- s.ListenAndServe() }()
	if b.StoreFile == "" && len(b.Upstreams) > 0 {
		log.Warn("used assertions are remembered in memory only: after a restart, or with a second bridge, one can be used again while it is valid. Set store_file")
	}
	log.Info("listening", "address", b.Listen, "upstreams", len(b.Upstreams), "apps", len(b.Apps))
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		end, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return s.Shutdown(end)
	}
}

func (b *bridge) describe() {
	for slug := range b.Upstreams {
		fmt.Printf("identity provider %s\n  give it the metadata   %s/idp/%s/metadata\n  issuer of the connection in the tenant   %s/idp/%s\n", slug, b.URL, slug, b.URL, slug)
	}
	for slug := range b.Apps {
		fmt.Printf("application %s\n  give it the metadata   %s/saml/metadata\n  redirect URI of the client in the tenant   %s/saml/callback\n  address for a start page   %s/saml/start/%s\n", slug, b.URL, b.URL, b.URL, slug)
	}
}

func keygen(dir string) error {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	// Other parties pin this certificate; nobody checks a chain. Ten years, so that it does not surprise anybody.
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "SAML signing"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return err
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	for _, f := range []struct {
		name, typ string
		der       []byte
	}{{"saml.key", "PRIVATE KEY", k}, {"saml.crt", "CERTIFICATE", der}} {
		out, err := os.OpenFile(filepath.Join(dir, f.name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // never replaces a key
		if err != nil {
			return err
		}
		err = pem.Encode(out, &pem.Block{Type: f.typ, Bytes: f.der})
		if err := errors.Join(err, out.Close()); err != nil {
			return err
		}
	}
	return nil
}

// Package server puts the parts together: configuration, the listeners, and what every request
// passes on its way to a tenant.
package server

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
)

// Settings lists every environment variable, its default and its meaning. The reference in
// docs/deployment/configuration.md is generated from it. Each one also works with _FILE appended, naming a
// file that holds the value.
var Settings = []struct{ Name, Default, Help string }{
	{"DATABASE_URL", "", "PostgreSQL address for the login role that is a member of wardreeve_runtime. Required."},
	{"OWNER_DATABASE_URL", "", "Address for the role that owns the tables. Only `wardreeve migrate`, `wardreeve setup` and restoring use it."},
	{"MASTER_KEYS", "", "One or more base64 keys of 32 bytes, separated by commas, from `wardreeve genkey`. The first encrypts; the others can still decrypt. Required."},
	{"PUBLIC_URL", "", "Address under which people and applications reach the server, such as https://id.example.com. Required."},
	{"LISTEN", "127.0.0.1:8080", "Address and port to listen on."},
	{"TLS_CERT", "", "Certificate chain file(s) in PEM form, separated by commas. Without them the server speaks HTTP and belongs behind a proxy. Changed files are picked up by themselves."},
	{"TLS_KEY", "", "Key file(s) for the certificates, in the same order."},
	{"MTLS_LISTEN", "", "Second address and port, where clients can present a certificate. Needs TLS_CERT."},
	{"MTLS_URL", "", "Public address of MTLS_LISTEN, or of a proxy that forwards certificates."},
	{"CLIENT_CA", "", "PEM file with the authorities whose client certificates count (tls_client_auth)."},
	{"TRUSTED_PROXIES", "", "Networks of your reverse proxies, such as 10.0.0.0/8. Only their X-Forwarded-For, X-Request-Id and Client-Cert headers are believed."},
	{"METRICS_LISTEN", "", "Address and port for /metrics, /healthz and /readyz, kept away from the public. Off when empty."},
	{"SMTP_URL", "", "Mail server, such as smtps://user:password@mail.example.com:465 or smtp://... with STARTTLS. Without it mail waits. dir:/path writes messages to files, for tests."},
	{"MAIL_FROM", "", "Sender address of mail."},
	{"SMS_URL", "", "HTTPS address of an SMS gateway that takes a JSON POST with to and text. Without it SMS codes are not offered."},
	{"SMS_TOKEN", "", "Bearer token for the SMS gateway."},
	{"BREACHED_PASSWORDS_URL", "", "List of passwords from data breaches to ask about new passwords, such as https://api.pwnedpasswords.com/range/ or a copy of your own. It learns five characters of a SHA-1 hash, never the password. Off when empty; a built-in list always applies."},
	{"OUTBOUND_ALLOW", "", "Private networks that Wardreeve may call, for directories, providers and webhooks inside your own network."},
	{"OUTBOUND_CA", "", "PEM file with certificate authorities of your own, trusted besides those of the system when Wardreeve calls providers, directories, webhooks and mail servers."},
	{"RATE_LIMIT", "300", "Form posts per minute from one address on the sign-in pages, and failed proofs of clients that are recorded. 0 switches it off."},
	{"HASH_PARALLEL", "0", "Passwords hashed at the same time; each takes 32 MiB. 0 uses the number of processors."},
	{"DATABASE_CONNECTIONS", "0", "Size of the connection pool. 0 uses four per processor."},
	{"JOBS", "true", "Whether this instance also runs background work and delivery."},
	{"LOG_LEVEL", "info", "debug, info, warn or error."},
	{"DEV", "false", "Development on this machine only: HTTP, local addresses, and a database superuser are accepted. Refused with a public address."},
}

// Config is the checked configuration.
type Config struct {
	DatabaseURL, OwnerURL      string
	MasterKeys                 []string
	Public                     *url.URL
	Listen, MTLSListen         string
	Metrics                    string
	TLSCert, TLSKey            []string
	MTLSURL                    string
	ClientCAs                  *x509.CertPool
	OutboundCAs                *x509.CertPool // nil: those of the system
	Proxies, Outbound          []netip.Prefix
	SMTP                       string
	MailFrom, SMSURL, SMSToken string
	Breached                   string
	RateLimit, HashParallel    int
	Connections                int
	Jobs, Dev                  bool
	Level                      slog.Level
}

// Load reads the configuration and reports everything that is wrong with it at once.
func Load(env []string) (Config, error) {
	var c Config
	var problems []error
	bad := func(name, f string, a ...any) {
		problems = append(problems, fmt.Errorf("WARDREEVE_"+name+": "+f, a...))
	}
	vars := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		name, ok := strings.CutPrefix(k, "WARDREEVE_")
		if !ok || strings.HasPrefix(name, "TEST_") || strings.HasPrefix(name, "AGENT_") || name == "ISSUER" || name == "API_TOKEN" { // for the agent and the command line
			continue
		}
		known := func(n string) bool {
			return slices.ContainsFunc(Settings, func(s struct{ Name, Default, Help string }) bool { return s.Name == n })
		}
		if base, file := strings.CutSuffix(name, "_FILE"); file && known(base) {
			b, err := os.ReadFile(v)
			if err != nil {
				bad(name, "%v", err)
			} else if _, both := vars[base]; both {
				bad(base, "is given twice, directly and as a file")
			}
			name, v = base, strings.TrimSpace(string(b))
		} else if !known(name) {
			bad(name, "there is no such setting") // a misspelled one must not pass in silence
			continue
		} else if _, both := vars[name]; both {
			bad(name, "is given twice, directly and as a file")
		}
		vars[name] = v
	}
	get := func(name string) string {
		if v := vars[name]; v != "" {
			return v
		}
		i := slices.IndexFunc(Settings, func(s struct{ Name, Default, Help string }) bool { return s.Name == name })
		return Settings[i].Default
	}
	number := func(name string) int {
		n, err := strconv.Atoi(get(name))
		if err != nil || n < 0 {
			bad(name, "is not a number")
		}
		return n
	}
	flag := func(name string) bool {
		b, err := strconv.ParseBool(get(name))
		if err != nil {
			bad(name, "is true or false")
		}
		return b
	}
	list := func(name string) (out []string) {
		for s := range strings.SplitSeq(get(name), ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	nets := func(name string) (out []netip.Prefix) {
		for _, s := range list(name) {
			p, err := netip.ParsePrefix(s)
			if a, e := netip.ParseAddr(s); e == nil {
				p, err = a.Prefix(a.BitLen())
			}
			if err != nil {
				bad(name, "%q is not a network", s)
			}
			out = append(out, p)
		}
		return out
	}

	c.Dev = flag("DEV")
	if c.DatabaseURL = get("DATABASE_URL"); c.DatabaseURL == "" {
		bad("DATABASE_URL", "is required")
	}
	c.OwnerURL = get("OWNER_DATABASE_URL")
	if c.MasterKeys = list("MASTER_KEYS"); len(c.MasterKeys) == 0 {
		bad("MASTER_KEYS", "is required; `wardreeve genkey` makes one")
	}
	address := func(name, v string) *url.URL {
		u, err := url.Parse(v)
		if err != nil || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
			bad(name, "must look like https://id.example.com")
			return &url.URL{}
		}
		if u.Scheme == "http" && !(c.Dev && local(u.Hostname())) {
			bad(name, "must use https; http works only for localhost with WARDREEVE_DEV=true")
		}
		return &url.URL{Scheme: u.Scheme, Host: strings.ToLower(u.Host)}
	}
	if v := get("PUBLIC_URL"); v == "" {
		bad("PUBLIC_URL", "is required")
	} else if c.Public = address("PUBLIC_URL", v); c.Dev && !local(c.Public.Hostname()) {
		bad("DEV", "is only for a server at localhost")
	}
	if v := get("MTLS_URL"); v != "" {
		c.MTLSURL = address("MTLS_URL", v).String()
	}
	c.Listen, c.MTLSListen, c.Metrics = get("LISTEN"), get("MTLS_LISTEN"), get("METRICS_LISTEN")
	for name, v := range map[string]string{"LISTEN": c.Listen, "MTLS_LISTEN": c.MTLSListen, "METRICS_LISTEN": c.Metrics} {
		if _, _, err := net.SplitHostPort(v); v != "" && err != nil {
			bad(name, "must be an address and port, such as 0.0.0.0:8443")
		}
	}
	if c.TLSCert, c.TLSKey = list("TLS_CERT"), list("TLS_KEY"); len(c.TLSCert) != len(c.TLSKey) {
		bad("TLS_KEY", "needs one key for each certificate")
	}
	if c.MTLSListen != "" && (len(c.TLSCert) == 0 || c.MTLSURL == "") {
		bad("MTLS_LISTEN", "needs TLS_CERT, TLS_KEY and MTLS_URL")
	}
	if f := get("CLIENT_CA"); f != "" {
		b, err := os.ReadFile(f)
		if c.ClientCAs = x509.NewCertPool(); err != nil || !c.ClientCAs.AppendCertsFromPEM(b) {
			bad("CLIENT_CA", "%s holds no certificate (%v)", f, err)
		}
	}
	if f := get("OUTBOUND_CA"); f != "" {
		b, err := os.ReadFile(f)
		if c.OutboundCAs, _ = x509.SystemCertPool(); c.OutboundCAs == nil {
			c.OutboundCAs = x509.NewCertPool()
		}
		if err != nil || !c.OutboundCAs.AppendCertsFromPEM(b) {
			bad("OUTBOUND_CA", "%s holds no certificate (%v)", f, err)
		}
	}
	c.Proxies, c.Outbound = nets("TRUSTED_PROXIES"), nets("OUTBOUND_ALLOW")
	if c.Dev {
		c.Outbound = append(c.Outbound, netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"))
	}
	c.Breached = get("BREACHED_PASSWORDS_URL")
	c.SMTP, c.MailFrom, c.SMSURL, c.SMSToken = get("SMTP_URL"), get("MAIL_FROM"), get("SMS_URL"), get("SMS_TOKEN")
	if c.SMTP != "" && c.MailFrom == "" {
		bad("MAIL_FROM", "is required to send mail")
	}
	c.RateLimit, c.HashParallel, c.Connections, c.Jobs = number("RATE_LIMIT"), number("HASH_PARALLEL"), number("DATABASE_CONNECTIONS"), flag("JOBS")
	if c.Level.UnmarshalText([]byte(get("LOG_LEVEL"))) != nil {
		bad("LOG_LEVEL", "is debug, info, warn or error")
	}
	return c, errors.Join(problems...)
}

func local(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

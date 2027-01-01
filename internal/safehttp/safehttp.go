// Package safehttp is the only way Wardreeve calls addresses that someone typed in (OA-08). It checks
// the address after name resolution, follows no redirects, and limits time and size.
package safehttp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Client is safe for concurrent use.
type Client struct {
	HTTP    *http.Client
	private []netip.Prefix
	plain   bool
	roots   *x509.CertPool

	mu   sync.Mutex
	jwks map[string]*jwksEntry
}

const maxBody = 1 << 20

// ErrBlocked means that the address is not one Wardreeve may call.
var ErrBlocked = errors.New("the address is private, local or reserved")

// New allows the public internet and the given extra networks, for example a company's own.
// plainHTTP permits http:// and is meant for tests and development. Without roots, the system's authorities count.
func New(allow []netip.Prefix, plainHTTP bool, roots ...*x509.CertPool) *Client {
	c := &Client{private: allow, plain: plainHTTP, jwks: map[string]*jwksEntry{}}
	if len(roots) > 0 {
		c.roots = roots[0]
	}
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		a, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		if !c.Allowed(a.Addr()) {
			return ErrBlocked
		}
		return nil
	}}
	c.HTTP = &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{DialContext: d.DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.roots}, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 8 * time.Second,
			MaxResponseHeaderBytes: 64 << 10, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

var reserved = func() (out []netip.Prefix) {
	for _, s := range []string{"::/96", "::ffff:0:0:0/96", "fec0::/10", "0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Allowed reports whether Wardreeve may connect to the address.
func (c *Client) Allowed(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range c.private {
		if p.Contains(a) {
			return true
		}
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" {
		return false
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// CheckURL validates an address before it is stored.
func (c *Client) CheckURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && !(c.plain && u.Scheme == "http")) {
		return fmt.Errorf("%q must be an https address without user information or fragment", s)
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil && !c.Allowed(a) {
		return ErrBlocked
	}
	return nil
}

// Roots are the authorities that sign the certificates of others; nil means those of the system.
func (c *Client) Roots() *x509.CertPool { return c.roots }

type traceKey struct{}

// WithTrace remembers the trace (W3C Trace Context) that the caller's request belongs to.
func WithTrace(ctx context.Context, parent string) context.Context {
	if parent == "" {
		return ctx
	}
	return context.WithValue(ctx, traceKey{}, parent)
}

// Do sends a request and returns the status and at most 1 MiB of the body.
func (c *Client) Do(req *http.Request) (int, http.Header, []byte, error) {
	if err := c.CheckURL(req.URL.String()); err != nil {
		return 0, nil, nil, err
	}
	if parent, ok := req.Context().Value(traceKey{}).(string); ok {
		span := make([]byte, 8)
		rand.Read(span)
		req.Header.Set("Traceparent", parent[:36]+hex.EncodeToString(span)+parent[len(parent)-3:])
	}
	res, err := c.HTTP.Do(req)
	if errors.Is(err, ErrBlocked) {
		err = ErrBlocked // not which one: whoever typed the name in does not learn what it is inside
	}
	if err != nil {
		return 0, nil, nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err == nil && len(body) > maxBody {
		err = errors.New("the answer is larger than 1 MiB")
	}
	return res.StatusCode, res.Header, body, err
}

// JSON fetches a document.
func (c *Client) JSON(ctx context.Context, address string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	status, _, body, err := c.Do(req)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("%s answered with status %d", address, status)
	}
	return json.Unmarshal(body, v)
}

type jwksEntry struct {
	mu   sync.Mutex
	keys jose.JSONWebKeySet
	at   time.Time // of the last attempt
	good time.Time // of the last success
}

// Whoever names an address also decides what is kept of it in memory, for everybody: so few sets, and little of each.
const maxKeySets, maxKeys = 2000, 100

// lean keeps what checking a signature needs.
func lean(set jose.JSONWebKeySet) (out jose.JSONWebKeySet) {
	for _, k := range set.Keys {
		if len(out.Keys) < maxKeys && len(k.KeyID) <= 500 && k.IsPublic() {
			out.Keys = append(out.Keys, jose.JSONWebKey{Key: k.Key, KeyID: k.KeyID, Algorithm: k.Algorithm, Use: k.Use})
		}
	}
	return out
}

// Keys returns the key set at an address. It is refreshed after ten minutes, and sooner, but at
// most every 30 seconds, when it lacks kid. A set older than a day is not used.
func (c *Client) Keys(ctx context.Context, address, kid string) (jose.JSONWebKeySet, error) {
	c.mu.Lock()
	e := c.jwks[address]
	if e == nil {
		for other := range c.jwks {
			if len(c.jwks) < maxKeySets {
				break
			}
			delete(c.jwks, other)
		}
		e = &jwksEntry{}
		c.jwks[address] = e
	}
	c.mu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	fresh := time.Since(e.good) < 10*time.Minute && (kid == "" || len(e.keys.Key(kid)) > 0)
	if !fresh && time.Since(e.at) > 30*time.Second {
		e.at = time.Now()
		var set jose.JSONWebKeySet
		err := c.JSON(context.WithoutCancel(ctx), address, &set) // for everybody who comes in the next 30 seconds; it has its own time limit
		if err == nil {
			e.keys, e.good = lean(set), time.Now()
		} else if time.Since(e.good) > 24*time.Hour {
			return set, err
		}
	}
	if time.Since(e.good) > 24*time.Hour {
		return jose.JSONWebKeySet{}, errors.New("no usable key set at " + strings.Split(address, "?")[0])
	}
	return e.keys, nil
}

// Plain reports whether unencrypted connections are permitted.
func (c *Client) Plain() bool { return c.plain }

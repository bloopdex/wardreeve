package safehttp

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestAddresses(t *testing.T) {
	c := New([]netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}, false)
	for a, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true, "10.1.2.3": true, "::ffff:10.1.2.3": true,
		"10.2.0.1": false, "127.0.0.1": false, "::1": false, "169.254.169.254": false, "::ffff:169.254.169.254": false, "192.168.1.1": false, "172.16.0.1": false,
		"0.0.0.0": false, "100.64.1.1": false, "fe80::1": false, "fd00::1": false, "fd00:ec2::254": false, "64:ff9b::a9fe:a9fe": false, "224.0.0.1": false, "255.255.255.255": false, "2002:7f00:1::": false,
	} {
		if got := c.Allowed(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
	for _, u := range []string{"http://example.com/", "https://user@example.com/", "https://127.0.0.1/", "https://[::1]/", "file:///etc/passwd", "https:///x", "gopher://example.com/", "https://example.com/#x"} {
		if c.CheckURL(u) == nil {
			t.Errorf("%s accepted", u)
		}
	}
}

// A public name that resolves to a private address is refused at the moment of connecting, so a
// changed DNS answer does not help.
func TestResolvedAddressIsChecked(t *testing.T) {
	hit := false
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer s.Close()
	u := strings.Replace(s.URL, "127.0.0.1", "localhost", 1)
	req, _ := http.NewRequest("GET", u, nil)
	if _, _, _, err := New(nil, true).Do(req); err != ErrBlocked || hit { // and not a word about what the name stands for
		t.Fatal(err, hit)
	}
}

func TestNoRedirectsAndSizeLimit(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/go":
			http.Redirect(w, r, "/big", http.StatusFound)
		case "/big":
			w.Write(make([]byte, maxBody+1))
		}
	}))
	defer s.Close()
	c := New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, true)
	req, _ := http.NewRequest("GET", s.URL+"/go", nil)
	if status, _, _, err := c.Do(req); status != http.StatusFound || err != nil {
		t.Error(status, err)
	}
	req, _ = http.NewRequest("GET", s.URL+"/big", nil)
	if _, _, _, err := c.Do(req); err == nil {
		t.Error("too much data accepted")
	}
	if _, err := c.Keys(context.Background(), s.URL+"/go", "x"); err == nil {
		t.Error("a redirect was taken for a key set")
	}
}

// Certificates of a private authority count only if the installation says so, and a trace goes along.
func TestPrivateAuthorityAndTrace(t *testing.T) {
	seen := ""
	s := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = r.Header.Get("Traceparent") }))
	defer s.Close()
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	local, pool := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, x509.NewCertPool()
	pool.AddCert(s.Certificate())
	const trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	get := func(c *Client) error {
		req, _ := http.NewRequestWithContext(WithTrace(context.Background(), trace), "GET", s.URL, nil)
		_, _, _, err := c.Do(req)
		return err
	}
	if err := get(New(local, false)); !errors.As(err, new(x509.UnknownAuthorityError)) {
		t.Error("an unknown authority:", err)
	}
	if err := get(New(local, false, pool)); err != nil {
		t.Error(err)
	}
	if len(seen) != len(trace) || seen[:36] != trace[:36] || seen[52:] != "-01" || seen == trace {
		t.Error("trace:", seen)
	}
}

// A partner's keys are kept for a while, looked up again when a new one is named, and survive a
// short outage of the partner, but not a day.
func TestKeySetsAreKept(t *testing.T) {
	kid, status, asked := "one", 200, 0
	key, _, _ := ed25519.GenerateKey(nil)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, KeyID: kid}}})
	}))
	defer s.Close()
	c := New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, true)
	get := func(want string, found bool, times int) {
		t.Helper()
		set, err := c.Keys(context.Background(), s.URL, want)
		if ok := err == nil && len(set.Key(want)) == 1; ok != found || asked != times {
			t.Errorf("found %v, want %v; asked %d times, want %d (%v)", ok, found, asked, times, err)
		}
	}
	get("one", true, 1)
	get("one", true, 1)
	kid = "two"
	get("two", false, 1) // a stranger who invents key names cannot make us ask without end
	e := c.jwks[s.URL]
	e.at = e.at.Add(-31 * time.Second)
	get("two", true, 2)
	status = 503
	e.at, e.good = e.at.Add(-time.Hour), e.good.Add(-time.Hour)
	get("two", true, 3)
	e.at, e.good = e.at.Add(-time.Hour), e.good.Add(-24*time.Hour)
	get("two", false, 4)
	get("two", false, 4)
}

// What others publish does not fill the memory: sets, keys and names have an end, and what nobody needs is not kept.
func TestKeysTakeLittleRoom(t *testing.T) {
	key, _, _ := ed25519.GenerateKey(nil)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, KeyID: strings.Repeat("x", 100000)}, {Key: key, KeyID: "one"}}}
		for i := range 1000 {
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: key, KeyID: fmt.Sprint("more", i)})
		}
		json.NewEncoder(w).Encode(set)
	}))
	defer s.Close()
	c := New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, true)
	if set, err := c.Keys(context.Background(), s.URL, "one"); err != nil || len(set.Keys) != maxKeys || len(set.Key("one")) != 1 {
		t.Error(err, len(set.Keys))
	}
	for i := range 2 * maxKeySets {
		c.jwks[fmt.Sprint(i)] = &jwksEntry{}
	}
	c.Keys(context.Background(), s.URL+"/other", "one")
	if len(c.jwks) > maxKeySets {
		t.Error(len(c.jwks), "sets are kept")
	}
}

// Whoever hangs up while the keys of others are being read does not keep them from everybody else.
func TestKeysOfSomebodyWhoLeft(t *testing.T) {
	ctx, leave := context.WithCancel(context.Background())
	key, _, _ := ed25519.GenerateKey(nil)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leave()
		time.Sleep(50 * time.Millisecond)
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, KeyID: "one"}}})
	}))
	defer s.Close()
	c := New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, true)
	c.Keys(ctx, s.URL, "one")
	if set, err := c.Keys(context.Background(), s.URL, "one"); err != nil || len(set.Key("one")) != 1 {
		t.Error(err, set)
	}
}

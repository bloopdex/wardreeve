package safehttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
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
	if _, _, _, err := New(nil, true).Do(req); !errors.Is(err, ErrBlocked) || hit {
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

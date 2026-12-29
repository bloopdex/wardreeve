package safehttp

import (
	"net/netip"
	"net/url"
	"testing"
)

// No spelling of an address inside the network passes.
func FuzzCheckURL(f *testing.F) {
	for _, s := range []string{"https://example.com/x", "https://127.0.0.1/", "https://[::ffff:10.0.0.1]/", "https://[fe80::1%25eth0]/", "https://169.254.169.254/latest", "https://user@example.com", "http://example.com", "https://0x7f.1/", "https://[64:ff9b::7f00:1]/", "https://a#b"} {
		f.Add(s)
	}
	c := New(nil, false)
	f.Fuzz(func(t *testing.T, s string) {
		if c.CheckURL(s) != nil {
			return
		}
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" || u.User != nil {
			t.Fatalf("%q passes", s)
		}
		if a, err := netip.ParseAddr(u.Hostname()); err == nil && (a.Unmap().IsLoopback() || a.Unmap().IsPrivate() || a.Unmap().IsLinkLocalUnicast() || a.IsUnspecified() || a.Zone() != "") {
			t.Fatalf("%q passes", s)
		}
	})
}

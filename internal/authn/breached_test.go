package authn

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/safehttp"
	"github.com/bloopdex/wardreeve/internal/tenant"
)

func TestBreachedPasswords(t *testing.T) {
	const leaked, padded = "seven leaked words in a public list", "seven words that only pad the answer"
	digest := func(s string) string {
		h := sha1.Sum([]byte(s))
		return strings.ToUpper(hex.EncodeToString(h[:]))
	}
	var mu sync.Mutex // a caller who gives up does not wait for the list
	var asked []*http.Request
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(asked) }
	fault := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r)
		mu.Unlock()
		switch fault {
		case "status":
			w.WriteHeader(503)
		case "slow":
			select {
			case <-r.Context().Done():
			case <-time.After(8 * time.Second):
			}
		default:
			w.Write([]byte("0000000000000000000000000000000000A:3\r\n" + strings.ToLower(digest(leaked)[5:]) + ":12\r\n" + digest(padded)[5:] + ":0\r\n"))
		}
	}))
	defer srv.Close()
	f := setup(t, func(s *tenant.Settings) { s.Login.SignUp = true })
	f.Breached = &Breached{URL: srv.URL + "/range/", Do: safehttp.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, true).Do}
	known := func(err error) bool {
		var bad authz.Invalid
		return errors.As(err, &bad) && strings.Contains(bad.Msg, "data breach")
	}
	if !known(f.CheckBreached(f.ctx, leaked)) {
		t.Error("a leaked password passes")
	}
	if r := asked[0]; r.URL.Path != "/range/"+digest(leaked)[:5] || r.URL.RawQuery != "" || r.Header.Get("Add-Padding") != "true" {
		t.Errorf("asked %s %v", r.URL, r.Header)
	}
	for _, pw := range []string{padded, "Seven leaked words in a public list"} {
		if err := f.CheckBreached(f.ctx, pw); err != nil {
			t.Errorf("%q: %v", pw, err)
		}
	}
	// Every way for a person to choose a password goes past the list.
	if err := f.SignUp(f.ctx, f.t, f.site, "neu", "neu@example.com", "", leaked, ""); !known(err) {
		t.Error("registration:", err)
	}
	if _, err := f.ChangePassword(f.ctx, f.t, "x", leaked); !known(err) {
		t.Error("change:", err)
	}
	// What is logged when the list is away says nothing about the password.
	away := Breached{URL: "http://127.0.0.1:1/range/", Do: f.Breached.Do}
	if _, err := away.has(f.ctx, leaked); err == nil || strings.Contains(err.Error(), digest(leaked)[:5]) {
		t.Error("a part of the hash is in the log:", err)
	}
	// A list that is down keeps nobody from changing a password.
	for _, fault = range []string{"status", "slow"} {
		begun := time.Now()
		if err := f.CheckBreached(context.Background(), leaked); err != nil || time.Since(begun) > 5*time.Second {
			t.Errorf("%s: %v after %v", fault, err, time.Since(begun))
		}
	}
	n := count()
	if err := f.CheckBreached(f.ctx, strings.Repeat("x", maxPassword+1)); err != nil || count() != n {
		t.Error("asked about something that cannot be a password")
	}
}

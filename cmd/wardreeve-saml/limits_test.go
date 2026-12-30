package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/crewjam/saml"
)

// A configuration that cannot be safe or cannot work stops the program, with the reason.
func TestConfiguration(t *testing.T) {
	x := newTenant(t)
	sp := &saml.ServiceProvider{EntityID: "https://wiki.test/", AcsURL: newCorp(t, "wiki.test").SSOURL}
	spMeta, _ := xmlOf(sp.Metadata())
	app := func() m {
		return m{"metadata": spMeta, "client_id": "wiki", "client_secret_file": "client"}
	}
	f := setup(t, m{"issuer": x.URL, "apps": m{"wiki": app()}}, "corp")
	dir := filepath.Dir(f.file)
	write := func(name string, b []byte) string {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	pair := func(name string, key any, pub any) {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		pk, _ := x509.MarshalPKCS8PrivateKey(key)
		write(name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
		write(name+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	t.Setenv("GODEBUG", "rsa1024min=0")
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	pair("small", small, small.Public())
	curve, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pair("curve", curve, curve.Public())
	corp, _ := os.ReadFile(filepath.Join(dir, "corp.xml"))
	write("old.xml", regexp.MustCompile(`validUntil="[^"]*"`).ReplaceAll(corp, []byte(`validUntil="2020-01-01T00:00:00Z"`)))
	write("nameless.xml", regexp.MustCompile(`entityID="[^"]*"`).ReplaceAll(corp, nil))
	write("short", []byte("short"))
	write("empty", nil)

	for _, c := range []struct {
		where, key string
		v          any
		says       string
	}{
		{"", "url", "http://saml.corp.test", "https address"},
		{"", "url", "https://saml.corp.test/x", "https address"},
		{"", "misspelled", true, "misspelled"},
		{"", "secret_file", "short", "secret_file"},
		{"", "secret_file", "", "not named"},
		{"small", "", nil, "2048"},
		{"curve", "", nil, "RSA"},
		{"up", "metadata_file", "old.xml", "expired on 2020-01-01"},
		{"up", "metadata_file", "nameless.xml", "entity ID"},
		{"up", "metadata_file", "sp.xml", "identity provider"},
		{"up", "client_secret_file", "short", "32 characters"},
		{"up", "client_id", "", "client_id"},
		{"up", "redirect_uris", nil, "redirect_uris"},
		{"upname", "", nil, "lower-case"},
		{"app", "metadata_file", "corp.xml", "service provider"},
		{"app", "name_id", "nick", "name_id"},
		{"app", "client_id", "", "client_id"},
		{"app", "client_secret_file", "empty", "client_secret_file"},
		{"appname", "", nil, "lower-case"},
		{"twice", "", nil, "same entity ID"},
	} {
		conf := maps.Clone(f.conf)
		ups, apps := maps.Clone(conf["upstreams"].(m)), maps.Clone(conf["apps"].(m))
		up, one := maps.Clone(ups["corp"].(m)), maps.Clone(apps["wiki"].(m))
		switch c.where {
		case "":
			conf[c.key] = c.v
		case "small", "curve":
			conf["key_file"], conf["cert_file"] = c.where+".key", c.where+".crt"
		case "up":
			up[c.key] = c.v
		case "upname":
			ups["Corp/.."] = up
		case "app":
			one[c.key] = c.v
		case "appname":
			apps["Wiki/.."] = one
		case "twice":
			apps["wiki2"] = one
		}
		ups["corp"], apps["wiki"], conf["upstreams"], conf["apps"] = up, one, ups, apps
		raw, _ := json.Marshal(conf)
		if _, err := load(filepath.Join(dir, write("c.json", raw)), slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s %s %v: %v", c.where, c.key, c.v, err)
		}
	}
	raw, _ := json.Marshal(f.conf)
	if _, err := load(filepath.Join(dir, write("c.json", raw)), slog.Default()); err != nil {
		t.Error("the unchanged configuration:", err)
	}
}

// What is kept is good once, and not for long.
func TestExpiry(t *testing.T) {
	f := setup(t, nil, "corp")
	synctest.Test(t, func(t *testing.T) {
		id := strings.Repeat("a", 43)
		ask := func(kind string, wait time.Duration) error {
			w := httptest.NewRecorder()
			if err := f.keep(w, kindOut, id, waiting{Relay: "x"}, http.SameSiteLaxMode); err != nil {
				t.Fatal(err)
			}
			time.Sleep(wait)
			r := httptest.NewRequest("GET", "/", nil)
			c := w.Result().Cookies()[0]
			c.Name = f.name(kind, id)
			r.AddCookie(c)
			var x waiting
			err := f.take(httptest.NewRecorder(), r, kind, id, &x, http.SameSiteLaxMode)
			if err == nil && x.Relay != "x" {
				t.Error("lost")
			}
			return err
		}
		if err := ask(kindOut, patience-time.Second); err != nil {
			t.Error(err)
		}
		if ask(kindOut, patience+time.Second) == nil {
			t.Error("an old request is still good") // even if the browser keeps the cookie
		}
		if ask("other", 0) == nil {
			t.Error("a cookie works for another purpose")
		}
		if f.keep(httptest.NewRecorder(), kindOut, id, waiting{Relay: strings.Repeat("x", 4000)}, http.SameSiteLaxMode) == nil {
			t.Error("a cookie that browsers drop")
		}

		o, ctx := newMemory(), t.Context()
		put := func() string { c, _ := o.put(ctx, answer{}); return c }
		early, late := put(), put()
		if _, ok := o.get(ctx, early); !ok {
			t.Error("a new code")
		}
		time.Sleep(time.Minute + time.Second)
		if _, ok := o.get(ctx, late); ok {
			t.Error("an old code")
		}
		if o.Consume("a", time.Now().Add(time.Hour)) != nil || o.Consume("a", time.Now().Add(time.Hour)) == nil {
			t.Error("an assertion is good once")
		}
		time.Sleep(59 * time.Minute)
		put()
		if o.Consume("a", time.Now().Add(time.Hour)) == nil {
			t.Error("forgotten too early")
		}
		time.Sleep(2 * time.Hour)
		put()
		if len(o.until) != 1 || len(o.codes) != 1 {
			t.Errorf("kept forever: %v", o.until)
		}
	})
}

func TestClass(t *testing.T) {
	for _, c := range []struct {
		comparison string
		refs       []string
		strong     bool
		want       string
	}{
		{"exact", []string{refedsMFA}, true, refedsMFA}, {"exact", []string{refedsMFA}, false, classPPT}, {"", []string{microsoftMFA, refedsMFA}, true, microsoftMFA},
		{"minimum", []string{classPPT}, true, refedsMFA}, {"minimum", []string{refedsMFA}, false, classPPT}, {"exact", []string{"x"}, true, classPPT},
	} {
		if got := class(&saml.RequestedAuthnContext{Comparison: c.comparison, AuthnContextClassRefs: c.refs}, c.strong); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

// The attribute that says who somebody is has one value, or the assertion is refused.
func TestSubjectAttribute(t *testing.T) {
	f := setup(t, m{"corp": m{"subject": "employee"}}, "corp")
	c := f.corp["corp"]
	c.session.NameIDFormat = string(saml.TransientNameIDFormat)
	for want, vs := range map[string][]string{"e7": {"e7"}, "": {"e7", "e8"}, " ": nil} {
		c.session.CustomAttributes = []saml.Attribute{attribute("employee", vs...)}
		b := f.browser()
		_, q := f.arrive(b, "corp", f.login(c, f.begin(b, "corp", nil).Header.Get("Location")))
		if want = strings.TrimSpace(want); (q.Get("code") != "") != (want != "") {
			t.Errorf("%v: %v", vs, q)
		} else if want != "" {
			if _, cl := f.exchange("corp", "acme", pass, q.Get("code"), verify, back); cl["sub"] != want {
				t.Errorf("%v: %v", vs, cl)
			}
		}
	}
}

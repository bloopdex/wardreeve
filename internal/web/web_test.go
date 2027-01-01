package web

import (
	"compress/gzip"
	"io"
	"io/fs"
	"net/http/httptest"
	"testing"

	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/bloopdex/wardreeve/internal/oauth"
)

// Files that are the same for everybody travel compressed, to whoever takes that.
func TestFiles(t *testing.T) {
	js, _ := fs.ReadFile(static, "console.js")
	ja, _ := i18n.Console("ja")
	font, _ := fs.ReadFile(static, "sans.woff2")
	for _, c := range []struct {
		file, accept string
		want         []byte
		packed       bool
	}{
		{"console.js", "gzip, deflate, br", js, true},
		{"console.js", "br;q=1, gzip;q=0.5", js, true},
		{"console.js", "gzip;q=0", js, false},
		{"console.js", "", js, false},
		{"ja.json", "gzip", ja, true},
		{"sans.woff2", "gzip", font, false}, // is compressed already
	} {
		for range 2 {
			r, w := httptest.NewRequest("GET", "/", nil), httptest.NewRecorder()
			r.SetPathValue("file", c.file)
			r.SetPathValue("build", build)
			r.Header.Set("Accept-Encoding", c.accept)
			if c.file == "ja.json" {
				spoken(w, r, oauth.Site{})
			} else {
				asset(w, r, oauth.Site{})
			}
			sent := w.Body.Len()
			var body io.Reader = w.Body
			if packed := w.Header().Get("Content-Encoding") == "gzip"; packed != c.packed {
				t.Fatalf("%s for %q: compressed is %v", c.file, c.accept, packed)
			} else if packed {
				body, _ = gzip.NewReader(body)
			}
			if got, err := io.ReadAll(body); err != nil || string(got) != string(c.want) {
				t.Errorf("%s for %q arrives as something else: %v", c.file, c.accept, err)
			}
			if c.packed && sent*3 > len(c.want) {
				t.Errorf("%s: %d of %d bytes", c.file, sent, len(c.want))
			}
			if c.file != "sans.woff2" && w.Header().Get("Vary") != "Accept-Encoding" {
				t.Errorf("%s: caches are not told", c.file)
			}
			t.Log(c.file, c.accept, len(c.want), "->", sent)
		}
	}
}

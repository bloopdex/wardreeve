package federation

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
)

// Every entry of the catalog can be saved as it says, and is recognized again.
func TestProviderCatalog(t *testing.T) {
	f := setup(t)
	seen := map[string]bool{}
	for i, o := range Offers {
		if o.Name == "" || o.Description == "" || o.Note == "" || seen[o.Key] || !slices.Contains([]string{Tested, Untested, Generic, Unavailable}, o.Status) {
			t.Errorf("%+v", o)
		}
		seen[o.Key] = true
		if (o.Kind == "") != (o.Status == Unavailable) {
			t.Error(o.Key, "cannot be connected, or can")
		}
		if o.Kind == "" {
			continue
		}
		c := Connection{Slug: fmt.Sprint("c", i), Kind: o.Kind, Name: o.Name, Settings: Settings{Provider: o.Key, Issuer: o.Issuer, Scopes: o.Scopes}}
		if o.LDAP != nil {
			l := *o.LDAP
			l.URL, l.BindDN, l.BaseDN = "ldaps://ldap.example.com", "cn=x", "dc=example,dc=com"
			c.Settings = Settings{Provider: o.Key, LDAP: &l}
		}
		for _, field := range o.Fields {
			switch field.Key {
			case "client_id":
				c.Settings.ClientID = "x"
			case "issuer":
				if field.Required {
					c.Settings.Issuer = field.Placeholder
				}
			case "directory":
				c.Settings.Issuer = strings.Replace(c.Settings.Issuer, "{directory}", field.Placeholder, 1)
			case "server":
				c.Settings.Issuer = strings.Replace(c.Settings.Issuer, "{server}", "login.example.com", 1)
			}
		}
		c = f.save(c, "x")
		if c.Provider() != o.Key || strings.Contains(c.Settings.Issuer, "{") {
			t.Error(o.Key, c.Provider(), c.Settings.Issuer)
		}
		c.Settings.Provider = ""
		if want := map[string]string{"okta": "oidc", "gitlab": "oidc", "auth0": "oidc", "saml": "oidc"}[o.Key]; c.Provider() != o.Key && c.Provider() != want {
			t.Errorf("%s without its name is taken for %s", o.Key, c.Provider())
		}
	}
	err := f.DB.InTenant(f.ctx, f.t, func(tx *db.Tx) error {
		_, err := f.Save(f.ctx, tx, Connection{Slug: "x", Kind: "github", Name: "X", Settings: Settings{Provider: "google", ClientID: "x"}}, nil)
		return err
	})
	if !errors.As(err, new(authz.Invalid)) {
		t.Error("a provider of another kind:", err)
	}
}

func TestTry(t *testing.T) {
	f := setup(t)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	got := ""
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":"%[1]s/a","token_endpoint":"%[1]s/t","jwks_uri":"%[1]s/k"}`, srv.URL)
	})
	mux.HandleFunc("/k", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"keys":[{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","kid":"1"}]}`)
	})
	mux.HandleFunc("/t", func(w http.ResponseWriter, r *http.Request) {
		_, got, _ = r.BasicAuth()
		w.WriteHeader(400)
		fmt.Fprintf(w, `{"error":%q}`, map[string]string{"right": "invalid_grant", "wrong": "invalid_client"}[got])
	})
	c := f.save(Connection{Slug: "corp", Kind: "oidc", Name: "Corp", Settings: Settings{Issuer: srv.URL, ClientID: "x"}}, "right")
	last := func(c Connection, pw *string) string {
		t.Helper()
		ts, err := f.Try(f.ctx, f.t, c, pw, "https://id.test/cb")
		if err != nil {
			t.Fatal(err)
		}
		return ts[len(ts)-1].Result
	}
	wrong, odd := "wrong", "odd"
	if last(c, nil) != "ok" || last(c, &wrong) != "failed" || last(c, &odd) != "unknown" {
		t.Error("the answers of the provider are misread")
	}
	// The saved secret does not go to another address, neither to try it nor when it is saved.
	other := c
	other.Settings.Issuer = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	if _, err := f.Try(f.ctx, f.t, other, nil, ""); err != error(errOtherPlace) {
		t.Error(err)
	}
	if err := f.DB.InTenant(f.ctx, f.t, func(tx *db.Tx) error { _, err := f.Save(f.ctx, tx, other, nil); return err }); err != error(errOtherPlace) {
		t.Error(err)
	}
	other.Settings.Issuer = srv.URL + "/nowhere"
	if ts, err := f.Try(f.ctx, f.t, other, &wrong, ""); err != nil || len(ts) != 1 || ts[0].Result != "failed" {
		t.Error(ts, err)
	}
}

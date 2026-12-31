package federation

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/go-jose/go-jose/v4"
)

// A provider with which Wardreeve proves itself by a key: only the public half leaves, no secret is sent, and what is
// signed is good there and nowhere else.
func TestKeyInsteadOfSecret(t *testing.T) {
	f := setup(t)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	wants, sent := srv.URL, []string{} // the audience that the provider insists on
	var form string
	public := func() (k jose.JSONWebKey) {
		f.do(func(tx *db.Tx) error {
			set, err := f.PublicKeys(f.ctx, tx, "corp")
			if err == nil && (len(set.Keys) != 1 || !set.Keys[0].IsPublic() || set.Keys[0].KeyID == "") {
				t.Fatalf("%+v", set)
			}
			k = set.Keys[0]
			return err
		})
		return k
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":"%[1]s/a","token_endpoint":"%[1]s/token","jwks_uri":"%[1]s/k","token_endpoint_auth_methods_supported":["client_secret_post","private_key_jwt"]}`, srv.URL)
	})
	mux.HandleFunc("/k", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"keys":[]}`) })
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		form = r.PostForm.Encode() + r.Header.Get("Authorization")
		code := "invalid_client"
		if s, err := jose.ParseSignedCompact(r.PostForm.Get("client_assertion"), []jose.SignatureAlgorithm{jose.RS256}); err == nil {
			var c struct {
				Iss, Sub, Aud, Jti string
				Exp, Iat           int64
			}
			if b, err := s.Verify(public()); err == nil && json.Unmarshal(b, &c) == nil && c.Iss == "x" && c.Sub == "x" && c.Jti != "" && c.Exp-c.Iat == 60 {
				if sent = append(sent, c.Aud); c.Aud == wants {
					code = "invalid_grant" // it knows the client, but not the code
				}
			}
		}
		w.WriteHeader(400)
		fmt.Fprintf(w, `{"error":%q}`, code)
	})
	save := func(c Connection, pw *string) (out Connection, err error) {
		err = f.DB.InTenant(f.ctx, f.t, func(tx *db.Tx) error { out, err = f.Save(f.ctx, tx, c, pw); return err })
		return out, err
	}
	last := func(c Connection) string {
		t.Helper()
		ts, err := f.Try(f.ctx, f.t, c, nil, "https://id.test/cb")
		if err != nil {
			t.Fatal(err)
		}
		return ts[len(ts)-1].Result
	}
	draft := Connection{Slug: "corp", Kind: "oidc", Name: "Corp", Settings: Settings{Issuer: srv.URL, ClientID: "x", Auth: "key"}}
	if last(draft) != "unknown" {
		t.Error("a key was tried before there is one")
	}
	c, err := save(draft, nil)
	if err != nil || !c.HasSecret {
		t.Fatal(c, err)
	}
	if last(c) != "ok" || len(sent) != 1 || strings.Contains(form, "client_secret") || strings.Contains(form, "Basic") {
		t.Errorf("%q %s", sent, form)
	}
	if wants, sent = srv.URL+"/token", nil; last(c) != "ok" || len(sent) != 2 || sent[1] != wants { // as providers from before RFC 10070 may want it
		t.Errorf("%q", sent)
	}
	if wants = "nobody"; last(c) != "failed" {
		t.Error("a refusal was not noticed")
	}

	// Another name keeps the key, an empty secret makes a new one, and a secret of somebody's own is refused.
	first := public().KeyID
	c.Name = "Corporation"
	if c, err = save(c, nil); err != nil || public().KeyID != first {
		t.Error("the key changed by itself", err)
	}
	empty, own := "", "secret"
	if c, err = save(c, &empty); err != nil || public().KeyID == first {
		t.Error("there is no new key", err)
	}
	if _, err = save(c, &own); err == nil {
		t.Error("a key and a secret")
	}
	c.Settings.SecretEnds = "2030-01-01"
	if _, err = save(c, nil); err == nil {
		t.Error("a key that expires")
	}
	// Back to a secret: the key is not taken for one.
	c.Settings.SecretEnds, c.Settings.Auth = "", ""
	if _, err = save(c, nil); err == nil {
		t.Error("the key would be sent as the secret")
	}
	if _, err = save(c, &own); err != nil {
		t.Error(err)
	}
	if err := f.DB.InTenant(f.ctx, f.t, func(tx *db.Tx) error { _, err := f.PublicKeys(f.ctx, tx, "corp"); return err }); err != db.ErrNotFound {
		t.Error("keys of a connection with a secret:", err)
	}
	// And to a key again: the secret is gone, not published.
	c.Settings.Auth = "key"
	if _, err = save(c, nil); err != nil {
		t.Error(err)
	}
	public()
	if _, err := save(Connection{Slug: "hub", Kind: "github", Name: "x", Settings: Settings{ClientID: "x", Auth: "key"}}, nil); err == nil {
		t.Error("GitHub does not know keys")
	}
}

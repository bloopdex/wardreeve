package api

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/db"
	"golang.org/x/crypto/bcrypt"
)

// People administer only from the networks that are named. What is not administration goes on everywhere.
func TestAdministrationNetworks(t *testing.T) {
	f := setup(t)
	sp, me := &f.acme, f.acme.ownerSID
	set := func(nets ...string) m { return m{"settings": m{"administration": m{"networks": nets}}} }
	f.no(sp, me, "PATCH", "/api/v1/tenant", set("not a network"), 400, "invalid")
	f.no(sp, me, "PATCH", "/api/v1/tenant", set("::ffff:192.0.2.0/120"), 400, "invalid")
	if a := f.no(sp, me, "PATCH", "/api/v1/tenant", set("198.51.100.0/24"), 400, "invalid"); !strings.Contains(a.str("detail"), "192.0.2.9") {
		t.Error("the refusal does not name the address:", a.raw)
	}
	f.ok(sp, me, "PATCH", "/api/v1/tenant", set("198.51.100.0/24", "192.0.2.9"))
	f.renew(sp)
	f.ok(sp, me, "GET", "/api/v1/users", nil)
	token := "auth Bearer " + f.ok(sp, me, "POST", "/api/v1/me/tokens", m{"name": "job", "scopes": []string{"admin"}, "days": 1}).str("token")

	f.from = "203.0.113.5"
	f.no(sp, me, "GET", "/api/v1/users", nil, 403, "wrong_network")
	f.no(sp, me, "PATCH", "/api/v1/tenant", set(), 403, "wrong_network")
	f.ok(sp, me, "GET", "/api/v1/me", nil)
	f.ok(sp, token, "GET", "/api/v1/users", nil) // a program has networks of its own
	f.from = "2001:db8::1"
	f.no(sp, me, "GET", "/api/v1/users", nil, 403, "wrong_network")
	f.from = "198.51.100.77"
	f.ok(sp, me, "GET", "/api/v1/users", nil)
	f.ok(sp, me, "PATCH", "/api/v1/tenant", set())
	f.renew(sp)
	f.from = "203.0.113.5"
	f.ok(sp, me, "GET", "/api/v1/users", nil)
}

// A stolen API token is worth nothing outside of its networks, and its use there is recorded.
func TestTokenNetworks(t *testing.T) {
	f := setup(t)
	sp, me := &f.acme, f.acme.ownerSID
	in := m{"name": "job", "scopes": []string{"admin", "scim"}, "days": 1, "networks": []string{"192.0.2.0/24", "2001:db8:1::/48"}}
	made := f.ok(sp, me, "POST", "/api/v1/me/tokens", in)
	token := "auth Bearer " + made.str("token")
	in["networks"] = []string{"everywhere"}
	f.no(sp, me, "POST", "/api/v1/me/tokens", in, 400, "invalid")
	if l := f.ok(sp, me, "GET", "/api/v1/me/tokens", nil).items(); len(l) != 1 || len(l[0].(m)["networks"].([]any)) != 2 {
		t.Errorf("%v", l)
	}
	f.ok(sp, token, "GET", "/api/v1/users", nil)
	f.from = "2001:db8:1::7"
	f.ok(sp, token, "GET", "/api/v1/users", nil)
	for _, from := range []string{"203.0.113.5", "2001:db8:2::7", "unknown"} {
		f.from = from
		f.no(sp, token, "GET", "/api/v1/users", nil, 403, "wrong_network")
	}
	if a := f.call(sp, token, "GET", "/scim/v2/Users", nil); a.status != 403 {
		t.Errorf("SCIM: %d %s", a.status, a.raw)
	}
	f.from = ""
	found := f.ok(sp, me, "GET", "/api/v1/audit?type=token.used_elsewhere", nil).items()
	if len(found) != 1 || found[0].(m)["personal"].(m)["ip"] != "203.0.113.5" {
		t.Errorf("one record for the first attempt of an hour, not %v", found)
	}
}

func TestImportUsers(t *testing.T) {
	f := setup(t)
	sp, me := &f.acme, f.acme.ownerSID
	const pw = "imported"
	raw, _ := bcrypt.GenerateFromPassword([]byte(pw), 10)
	hash := string(raw)
	body := m{"users": []m{
		{"username": "ina", "email": "ina@acme.test", "email_verified": true, "password_hash": hash, "external_id": "old-1", "language": "fr"},
		{"username": "ULF"},
		{"username": "ivo", "password_hash": "$2b$04$weak"},
		{"username": "ida", "email": "ina@acme.test", "email_verified": true},
		{"username": "iko", "password_hash": hash, "must_change": true, "attributes": m{"unit": "west"}},
		{"username": "ike", "password_hash": hash, "status": "invited"},
		{"username": "job", "password_hash": hash, "kind": "service"},
		{"username": "own", "id": sp.user.ID},
	}}
	want := []string{"", "taken", "invalid", "taken", "", "invalid", "invalid", "invalid"}
	look := func(a answer, made bool) {
		t.Helper()
		for i, x := range a.items() {
			x := x.(m)
			code, _ := x["code"].(string)
			if code != want[i] || (x["id"] != nil) != (made && code == "") {
				t.Errorf("%d: %v, want %q", i, x, want[i])
			}
		}
		if a.body["created"] != 2.0 || a.body["failed"] != 6.0 || len(a.items()) != len(want) {
			t.Error(a.raw)
		}
	}
	body["dry_run"] = true
	look(f.ok(sp, me, "POST", "/api/v1/users/import", body), false)
	if n := len(f.ok(sp, me, "GET", "/api/v1/users?search=i", nil).items()); n != 0 {
		t.Fatalf("a trial left %d accounts", n)
	}
	delete(body, "dry_run")
	look(f.ok(sp, me, "POST", "/api/v1/users/import", body), true)

	if u := f.ok(sp, me, "GET", "/api/v1/users?search=ina", nil).items()[0].(m); u["language"] != "fr" {
		t.Errorf("the language was not imported: %v", u)
	}

	login := func(who string) (st authn.Step, err error) {
		var tok string
		f.in(sp, func(tx *db.Tx) (err error) {
			tok, err = f.OAuth.Authn.Begin(f.ctx, tx, authn.Flow{Kind: "login"})
			return err
		})
		if err := f.OAuth.Authn.Password(f.ctx, sp.site.Tenant.ID, tok, who, pw); err != nil {
			return st, err
		}
		f.in(sp, func(tx *db.Tx) (err error) { st, err = f.OAuth.Authn.Next(f.ctx, tx, tok); return err })
		return st, nil
	}
	if st, err := login("ina@acme.test"); err != nil || st.Name != "done" {
		t.Error("the old password:", st.Name, err)
	}
	if st, err := login("iko"); err != nil || st.Name != "password" {
		t.Error("a password that must be changed:", st.Name, err)
	}
	f.in(sp, func(tx *db.Tx) error {
		h, err := db.Column[string](f.ctx, tx, `SELECT p.hash FROM passwords p JOIN users u ON u.tenant_id = p.tenant_id AND u.id = p.user_id WHERE p.tenant_id = $1 AND u.username = 'ina'`, tx.Tenant)
		if err != nil || len(h) != 1 || !strings.HasPrefix(h[0], "$argon2id$") {
			t.Error("the hash was not replaced by a better one at the sign-in:", h, err)
		}
		return nil
	})
	again := f.ok(sp, me, "POST", "/api/v1/users/import", body)
	if again.body["created"] != 0.0 {
		t.Error("twice:", again.raw)
	}
	f.no(sp, me, "POST", "/api/v1/users/import", m{"users": []m{}}, 400, "invalid")
	f.no(sp, me, "POST", "/api/v1/users/import", m{"users": make([]m, someUsers+1)}, 400, "")
	f.no(sp, sp.userSID, "POST", "/api/v1/users/import", body, 403, "")
}

// The addresses of the API where a password is set ask the list of breached ones.
func TestBreachedPasswordsAPI(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	const leaked = "seven leaked words in a public list"
	sum := sha1.Sum([]byte(leaked))
	f.OAuth.Authn.Breached = &authn.Breached{URL: "https://list.test/", Do: func(r *http.Request) (int, http.Header, []byte, error) {
		return 200, nil, []byte(strings.ToUpper(hex.EncodeToString(sum[:])[5:]) + ":9"), nil
	}}
	for i, c := range []struct{ cred, path string }{{sp.userSID, "/api/v1/me/password"}, {sp.ownerSID, "/api/v1/users/" + sp.user.ID.String() + "/password"}} {
		if a := f.no(sp, c.cred, "PUT", c.path, m{"password": leaked}, 400, "invalid"); !strings.Contains(a.raw, "data breach") {
			t.Error(a.raw)
		}
		f.ok(sp, c.cred, "PUT", c.path, m{"password": fmt.Sprint(i, " another set of words, known to nobody")})
	}
}

// Codes go to a confirmed address or number, so only who has control over somebody can say that theirs are confirmed.
func TestConfirmedByOthers(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	o, helper := sp.ownerSID, f.login(sp, sp.user, 2)
	f.ok(sp, o, "PUT", "/api/v1/roles/helper", m{"permissions": []string{"tenant:users.write", "tenant:users.read"}})
	f.ok(sp, o, "POST", "/api/v1/assignments", m{"role": "helper", "scope": m{"type": "tenant", "id": sp.site.Tenant.ID}, "subject": m{"type": "user", "id": sp.user.ID}})
	owner := "/api/v1/users/" + sp.owner.ID.String()
	f.ok(sp, o, "PATCH", owner, m{"email": "o2@acme.test", "phone": "+4915112345678"})
	for _, x := range []m{{"email_verified": true}, {"phone_verified": true}, {"phone": "+4915112345679"}} {
		f.no(sp, helper, "PATCH", owner, x, 403, "escalation")
	}
	kim := "/api/v1/users/" + f.ok(sp, o, "POST", "/api/v1/users", m{"username": "kim", "phone": "+4915112345670"}).str("id")
	f.ok(sp, helper, "PATCH", kim, m{"phone_verified": true})
}

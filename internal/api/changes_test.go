package api

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
)

// callIf is call with If-Match.
func (f *fix) callIf(sp *space, cred, method, path, tag string, body any) answer {
	f.Helper()
	f.ifMatch = tag
	defer func() { f.ifMatch = "" }()
	return f.call(sp, cred, method, path, body)
}

// Whoever says what they saw does not overwrite what somebody else did since.
func TestChangeWhatYouSaw(t *testing.T) {
	f := setup(t)
	sp, me := &f.acme, f.acme.ownerSID
	hook := f.ok(sp, me, "POST", "/api/v1/webhooks", m{"url": "http://127.0.0.1:1/x", "events": []string{"*"}, "enabled": true}).str("id")
	f.ok(sp, me, "PUT", "/api/v1/roles/oncall", m{"description": "", "permissions": []string{"group:read"}, "includes": []string{}, "settings": m{}})
	client := f.ok(sp, me, "POST", "/api/v1/applications/docs/clients", m{"client_name": "Web", "redirect_uris": []string{"https://x.test/cb"}}).str("client_id")
	draft := f.ok(sp, me, "POST", "/api/v1/applications/docs/versions", m{"model": parsed(model), "policies": ""}).body["version"]
	for _, c := range []struct {
		method, path string
		body         m
	}{
		{"PATCH", "/api/v1/tenant", m{"settings": m{"timezone": "Africa/Algiers"}}},
		{"PATCH", "/api/v1/users/" + sp.user.ID.String(), m{"name": "Ulf"}},
		{"PATCH", "/api/v1/groups/" + sp.group.ID.String(), m{"description": "All of us"}},
		{"PATCH", "/api/v1/applications/docs", m{"name": "Papers"}},
		{"PATCH", "/api/v1/applications/" + sp.app.ID.String(), m{"name": "Files"}},
		{"PATCH", "/api/v1/applications/docs/clients/" + client, m{"enabled": false}},
		{"PUT", fmt.Sprintf("/api/v1/applications/docs/versions/%v", draft), m{"model": parsed(model), "policies": "", "note": "second"}},
		{"PUT", "/api/v1/roles/oncall", m{"description": "Who has the phone", "permissions": []string{"group:read"}, "includes": []string{}, "settings": m{}}},
		{"PUT", "/api/v1/webhooks/" + hook, m{"url": "http://127.0.0.1:1/y", "events": []string{"*"}, "enabled": true}},
	} {
		seen := f.ok(sp, me, "GET", c.path, nil).head.Get("ETag")
		if len(seen) < 10 || seen != f.ok(sp, me, "GET", c.path, nil).head.Get("ETag") {
			t.Fatalf("%s: ETag %q, and another one the second time", c.path, seen)
		}
		first := f.callIf(sp, me, c.method, c.path, `"other", W/`+seen, c.body)
		if first.status != 200 {
			t.Fatalf("%s with the right ETag: %d %s", c.path, first.status, first.raw)
		}
		if again := f.callIf(sp, me, c.method, c.path, seen, c.body); again.status != 412 || again.str("code") != "changed" {
			t.Errorf("%s with an old ETag: %d %s", c.path, again.status, again.raw)
		}
		now := f.ok(sp, me, "GET", c.path, nil).head.Get("ETag")
		if got := first.head.Get("ETag"); got != "" && got != now {
			t.Errorf("%s: the answer to the change had ETag %s, but it is %s", c.path, got, now)
		}
		if a := f.callIf(sp, me, c.method, c.path, "*", c.body); a.status != 200 {
			t.Errorf("%s with *: %d %s", c.path, a.status, a.raw)
		}
	}
	// Signing in does not get in the way of somebody who edits the account.
	path := "/api/v1/users/" + sp.user.ID.String()
	seen := f.ok(sp, me, "GET", path, nil).head.Get("ETag")
	f.in(sp, func(tx *txn) error {
		_, err := tx.Exec(f.ctx, `UPDATE users SET last_login_at = now() WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	if a := f.callIf(sp, me, "PATCH", path, seen, m{"name": "Ulf U."}); a.status != 200 {
		t.Errorf("after a sign-in: %d %s", a.status, a.raw)
	}
	// Where nothing can be compared, the condition is not passed over in silence.
	if a := f.callIf(sp, me, "PUT", path+"/password", seen, m{"password": "correct horse battery staple"}); a.status != 400 {
		t.Errorf("If-Match at an address without an ETag: %d", a.status)
	}
	// It tells nothing to somebody who may not look.
	if a := f.callIf(sp, sp.userSID, "PATCH", "/api/v1/tenant", "*", m{"name": "x"}); a.status != 403 {
		t.Errorf("without the right: %d", a.status)
	}
	// An object that is gone does not match anything.
	f.ok(sp, me, "DELETE", "/api/v1/webhooks/"+hook, nil)
	if a := f.callIf(sp, me, "PUT", "/api/v1/webhooks/"+hook, "*", m{"url": "http://127.0.0.1:1/y", "events": []string{"*"}}); a.status != 404 {
		t.Errorf("gone: %d", a.status)
	}
}

// Transactions often begin in the same microsecond, so that their times do not tell one from the other.
func TestChangesOfOneMoment(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	token := uuid.MustParse(f.ok(sp, sp.ownerSID, "POST", "/api/v1/me/tokens", m{"name": "x", "scopes": []string{"admin"}, "days": 1}).str("id"))
	f.in(sp, func(tx *db.Tx) error { // all that happens in here has the same time
		ctx := authz.AsSystem(f.ctx)
		var seen directory.User
		for _, name := range []string{"one", "two"} {
			var err error
			if seen, err = directory.GetUser(ctx, tx, sp.user.ID); err != nil {
				return err
			}
			now := seen
			now.Name = name
			if _, err := f.OAuth.Authn.Dir.UpdateUser(ctx, tx, now); err != nil {
				return err
			}
		}
		if _, err := f.OAuth.Authn.Dir.UpdateUser(ctx, tx, seen); err != db.ErrStale {
			t.Errorf("a change that nobody saw was overwritten: %v", err)
		}
		return nil
	})
	f.in(sp, func(tx *db.Tx) error { // somebody else takes the token back in the moment in which its request began
		c := &Call{Context: f.ctx, Tx: tx, Caller: Caller{Token: token}}
		if err := c.hold(); err != nil {
			t.Error("a token that is good:", err)
		}
		return nil
	})
	f.in(sp, func(tx *db.Tx) error {
		var now time.Time
		if err := tx.QueryRow(f.ctx, `SELECT now()`).Scan(&now); err != nil {
			return err
		}
		f.in(sp, func(other *db.Tx) error {
			_, err := other.Exec(f.ctx, `UPDATE api_tokens SET revoked_at = $3 WHERE tenant_id = $1 AND id = $2`, other.Tenant, token, now)
			return err
		})
		if err := (&Call{Context: f.ctx, Tx: tx, Caller: Caller{Token: token}}).hold(); err == nil {
			t.Error("a token that was taken back still changes something")
		}
		return nil
	})
}

// Changes of different fields at the same time are all there afterwards, whichever way they come.
func TestChangesAtTheSameTime(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	token := "auth Bearer " + f.ok(sp, sp.ownerSID, "POST", "/api/v1/me/tokens", m{"name": "x", "scopes": []string{"admin", "scim"}, "days": 1}).str("token")
	id := sp.user.ID.String()
	for round := range 6 {
		var wg sync.WaitGroup
		mark := fmt.Sprint("round ", round)
		for _, c := range []struct {
			path string
			body any
		}{
			{"/api/v1/me", m{"name": mark}},
			{"/api/v1/users/" + id, m{"attributes": m{"a": mark}}},
			{"/api/v1/users/" + strings.ToUpper(id), m{"attributes": m{"b": mark}}},
			{"/api/v1/users/" + id, m{"external_id": mark}},
			{"/scim/v2/Users/" + id, m{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": []m{{"op": "replace", "path": "displayName", "value": mark}}}},
			{"/api/v1/applications/docs", m{"name": mark}},
			{"/api/v1/applications/" + sp.app.ID.String(), m{"settings": m{"min_aal": round%2 + 1}}},
		} {
			wg.Go(func() {
				cred := token
				if c.path == "/api/v1/me" {
					cred = sp.userSID
				}
				if a := f.call(sp, cred, "PATCH", c.path, c.body); a.status >= 300 {
					t.Errorf("%s: %d %s", c.path, a.status, a.raw)
				}
			})
		}
		wg.Wait()
		u := f.ok(sp, token, "GET", "/api/v1/users/"+id, nil).body
		at, _ := u["attributes"].(m)
		if at["a"] != mark || at["b"] != mark || u["external_id"] != mark || u["name"] != mark {
			t.Fatalf("a change of the person was lost: %v", u)
		}
		if a := f.ok(sp, token, "GET", "/api/v1/applications/docs", nil).body; a["name"] != mark || a["settings"].(m)["min_aal"] != float64(round%2+1) {
			t.Fatalf("a change of the application was lost: %v", a)
		}
	}
}

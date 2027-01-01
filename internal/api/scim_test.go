package api

import (
	"net/url"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/google/uuid"
)

func patchOp(list ...any) m { return m{"schemas": []string{scimPatch}, "Operations": list} }

func TestSCIM(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	tok := "auth Bearer " + f.ok(sp, sp.ownerSID, "POST", "/api/v1/me/tokens", m{"name": "entra", "scopes": []string{"scim"}, "days": 30}).str("token")
	f.no(sp, tok, "GET", "/api/v1/users", nil, 403, "")
	f.no(sp, sp.userSID, "GET", "/scim/v2/Users", nil, 403, "")
	f.no(sp, "", "GET", "/scim/v2/Users", nil, 401, "")
	f.no(&f.other, tok, "GET", "/scim/v2/Users", nil, 401, "")

	// The requests of Entra ID.
	find := func(kind, f string) string { return "/scim/v2/" + kind + "?filter=" + url.QueryEscape(f) }
	if a := f.ok(sp, tok, "GET", find("Users", `userName eq "kim@acme.test"`), nil); a.body["totalResults"] != 0.0 || a.head.Get("Content-Type") != "application/scim+json" {
		t.Error(a.raw)
	}
	if a := f.call(sp, tok, "GET", find("Users", "userName eq \"a\x00b\""), nil); a.status != 400 {
		t.Error("NUL in a filter:", a.status, a.raw)
	}
	kim := m{"schemas": []string{scimUser, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"}, "externalId": "ext-1", "userName": "Kim@acme.test", "active": true, "displayName": "Kim K",
		"emails": []any{m{"primary": true, "type": "work", "value": "kim@acme.test"}}, "name": m{"givenName": "Kim", "familyName": "Kelly"}, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": m{"department": "x"}}
	a := f.ok(sp, tok, "POST", "/scim/v2/Users", kim)
	id := a.str("id")
	if a.status != 201 || a.str("displayName") != "Kim K" || a.head.Get("Location") != sp.site.Base+"/scim/v2/Users/"+id {
		t.Error(a.status, a.raw)
	}
	if a := f.call(sp, tok, "POST", "/scim/v2/Users", kim); a.status != 409 || a.str("scimType") != "uniqueness" || a.str("status") != "409" {
		t.Error("the same person twice:", a.raw)
	}
	for _, q := range []string{`userName eq "KIM@acme.test"`, `externalId eq "ext-1"`, `emails[type eq "work"].value eq "kim@acme.test"`} {
		if a := f.ok(sp, tok, "GET", find("Users", q), nil); a.body["totalResults"] != 1.0 {
			t.Errorf("%s: %s", q, a.raw)
		}
	}
	if a := f.call(sp, tok, "GET", find("Users", `userName sw "k"`), nil); a.status != 400 || a.str("scimType") != "invalidFilter" {
		t.Error(a.raw)
	}
	path := "/scim/v2/Users/" + id
	a = f.ok(sp, tok, "PATCH", path, patchOp(m{"op": "Replace", "path": "active", "value": "False"}, m{"op": "Add", "path": `emails[type eq "work"].value`, "value": "k2@acme.test"}))
	if a.body["active"] != false || !strings.Contains(a.raw, "k2@acme.test") {
		t.Error(a.raw)
	}
	// Who is suspended stays so as long as the other system does not say a word about it.
	if a = f.ok(sp, tok, "PUT", path, m{"userName": "Kim@acme.test", "displayName": "Kim K"}); a.body["active"] != false {
		t.Error("active again:", a.raw)
	}
	// Okta sends no path.
	if a = f.ok(sp, tok, "PATCH", path, patchOp(m{"op": "replace", "value": m{"active": true}})); a.body["active"] != true {
		t.Error(a.raw)
	}
	if a = f.ok(sp, tok, "PATCH", path, patchOp(m{"op": "replace", "value": m{"displayName": "K", "name": m{"formatted": "Other"}}})); a.str("displayName") != "K" {
		t.Error(a.raw)
	}
	// Entra ID sends a language as "pt-BR"; one that is not spoken here is no reason to refuse somebody.
	for _, x := range [][2]string{{"ar", "ar"}, {"pt-BR", "pt"}, {"ko", "pt"}} {
		f.ok(sp, tok, "PATCH", path, patchOp(m{"op": "Add", "path": "preferredLanguage", "value": x[0]}))
		if a = f.ok(sp, tok, "GET", path, nil); a.body["preferredLanguage"] != x[1] {
			t.Errorf("preferredLanguage %s: %s", x[0], a.raw)
		}
	}
	// A number that the person has confirmed stays confirmed as long as it is the same. The old address hears of a new one.
	f.ok(sp, tok, "PATCH", path, patchOp(m{"op": "Add", "path": "phoneNumbers", "value": []any{m{"value": "+49 170 1234567"}}}, m{"op": "Add", "path": "emails", "value": []any{m{"value": "k2@acme.test"}}}))
	stored := func() (u directory.User) {
		f.in(sp, func(tx *db.Tx) (err error) {
			u, err = directory.GetUser(f.ctx, tx, uuid.MustParse(id))
			return err
		})
		return u
	}
	if stored().PhoneVerified {
		t.Error("nobody has confirmed the number")
	}
	f.in(sp, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE users SET phone_verified = true WHERE tenant_id = $1 AND id = $2::uuid`, tx.Tenant, id)
		return err
	})
	mails := func() (n int) {
		f.in(sp, func(tx *db.Tx) error {
			return tx.QueryRow(f.ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND kind = 'email'`, tx.Tenant).Scan(&n)
		})
		return n
	}
	before := mails()
	f.ok(sp, tok, "PATCH", path, patchOp(m{"op": "Replace", "path": "phoneNumbers", "value": []any{m{"value": "+491701234567"}}}, m{"op": "Replace", "path": "displayName", "value": "Kimberly"}))
	if !stored().PhoneVerified || mails() != before {
		t.Error("the same number has to be confirmed again, or somebody heard of it")
	}
	f.ok(sp, tok, "PATCH", path, patchOp(m{"op": "Replace", "path": "phoneNumbers", "value": []any{m{"value": "+491709999999"}}}, m{"op": "Replace", "path": "emails", "value": []any{m{"value": "k3@acme.test"}}}))
	if stored().PhoneVerified || mails() != before+1 {
		t.Error("another number counts as confirmed, or the old address heard nothing")
	}
	if a = f.call(sp, tok, "PATCH", path, m{"Operations": []any{}}); a.status != 400 {
		t.Error(a.raw)
	}

	// Groups.
	g := f.ok(sp, tok, "POST", "/scim/v2/Groups", m{"schemas": []string{scimGroup}, "displayName": "Payroll", "externalId": "g1", "members": []any{m{"value": id}}})
	gp := "/scim/v2/Groups/" + g.str("id")
	if len(g.body["members"].([]any)) != 1 {
		t.Error(g.raw)
	}
	f.ok(sp, tok, "PATCH", gp, patchOp(m{"op": "Add", "path": "members", "value": []any{m{"value": sp.user.ID}, m{"value": id}}}))
	f.ok(sp, tok, "PATCH", gp, patchOp(m{"op": "Remove", "path": `members[value eq "` + id + `"]`}))
	if a := f.ok(sp, tok, "GET", gp, nil); len(a.body["members"].([]any)) != 1 || !strings.Contains(a.raw, sp.user.ID.String()) {
		t.Error(a.raw)
	}
	if a := f.ok(sp, tok, "GET", find("Groups", `displayName eq "payroll"`)+"&excludedAttributes=members", nil); a.body["totalResults"] != 1.0 || strings.Contains(a.raw, `"members"`) {
		t.Error(a.raw)
	}
	f.no(sp, tok, "PATCH", gp, patchOp(m{"op": "add", "path": "members", "value": []any{m{"value": f.other.user.ID}}}), 400, "") // of another tenant
	f.no(sp, tok, "PATCH", "/scim/v2/Groups/"+sp.group.ID.String(), patchOp(m{"op": "add", "path": "members", "value": []any{m{"value": id}}}), 403, "")
	f.no(sp, tok, "DELETE", "/scim/v2/Groups/"+sp.group.ID.String(), nil, 403, "")

	for _, p := range []string{"ServiceProviderConfig", "ResourceTypes", "Schemas"} {
		f.ok(sp, tok, "GET", "/scim/v2/"+p, nil)
	}
	f.ok(sp, tok, "DELETE", gp, nil)
	f.ok(sp, tok, "DELETE", path, nil)
	f.no(sp, tok, "GET", path, nil, 404, "")
}

// A SCIM token held by a user administrator must not become a way to take over an administrator.
func TestSCIMAndAdministrators(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	ua := f.person(sp, "uma")
	f.assign(sp, ua, "user_admin", sp.tenant())
	sid := f.login(sp, ua, 2)
	if a := f.call(sp, sid, "POST", "/api/v1/me/tokens", m{"name": "x", "scopes": []string{"scim"}, "days": 1}); a.status == 201 {
		t.Log("a user administrator may use SCIM only with tenant:scim")
		f.no(sp, "auth Bearer "+a.str("token"), "GET", "/scim/v2/Users", nil, 403, "")
	}
	tok := "auth Bearer " + f.ok(sp, sp.ownerSID, "POST", "/api/v1/me/tokens", m{"name": "x", "scopes": []string{"scim"}, "days": 1}).str("token")
	// The holder of the token is reduced to user administration; the token is worth no more.
	other := f.person(sp, "otto")
	f.assign(sp, other, "owner", sp.tenant())
	f.in(sp, func(tx *db.Tx) error {
		return f.OAuth.Authz.Unassign(f.ctx, tx, authz.Assignment{Role: "owner", Scope: sp.tenant(), Subject: authz.Node{Ref: authz.Ref{Type: "user", ID: sp.owner.ID.String()}}})
	})
	f.assign(sp, sp.owner, "user_admin", sp.tenant())
	f.no(sp, tok, "GET", "/scim/v2/Users", nil, 403, "")
	f.in(sp, func(tx *db.Tx) error {
		return f.OAuth.Authz.PutRole(f.ctx, tx, authz.Role{Name: "sync", Permissions: []string{"tenant:scim"}})
	})
	f.assign(sp, sp.owner, "sync", sp.tenant())
	path := "/scim/v2/Users/" + other.ID.String()
	for name, p := range map[string]any{"address": patchOp(m{"op": "replace", "path": "emails", "value": []any{m{"value": "evil@acme.test"}}}), "suspend": patchOp(m{"op": "replace", "path": "active", "value": false})} {
		if a := f.call(sp, tok, "PATCH", path, p); a.status != 403 {
			t.Errorf("%s of an owner: %d %s", name, a.status, a.raw)
		}
	}
	f.no(sp, tok, "DELETE", path, nil, 403, "")
	// Nor may it touch ordinary people it did not create, without the right to change everybody: a new
	// address would take the account over.
	f.in(sp, func(tx *db.Tx) error {
		return f.OAuth.Authz.Unassign(f.ctx, tx, authz.Assignment{Role: "user_admin", Scope: sp.tenant(), Subject: authz.Node{Ref: authz.Ref{Type: "user", ID: sp.owner.ID.String()}}})
	})
	plain := "/scim/v2/Users/" + sp.user.ID.String()
	for name, p := range map[string]any{"address": patchOp(m{"op": "replace", "path": "emails", "value": []any{m{"value": "evil@acme.test"}}}), "suspend": patchOp(m{"op": "replace", "path": "active", "value": false})} {
		if a := f.call(sp, tok, "PATCH", plain, p); a.status != 403 {
			t.Errorf("%s of a person of Wardreeve: %d %s", name, a.status, a.raw)
		}
	}
	f.no(sp, tok, "DELETE", plain, nil, 403, "")
	// Even of someone SCIM manages, once they administer: suspension yes, a new address no.
	id := f.ok(sp, tok, "POST", "/scim/v2/Users", m{"userName": "sam", "emails": []any{m{"value": "sam@acme.test"}}}).str("id")
	f.assign(sp, directory.User{ID: uuid.MustParse(id)}, "owner", sp.tenant())
	f.no(sp, tok, "PATCH", "/scim/v2/Users/"+id, patchOp(m{"op": "replace", "path": "emails", "value": []any{m{"value": "evil@acme.test"}}}), 403, "")
	if a := f.ok(sp, tok, "PATCH", "/scim/v2/Users/"+id, patchOp(m{"op": "replace", "path": "active", "value": false})); a.body["active"] != false {
		t.Error(a.raw)
	}
}

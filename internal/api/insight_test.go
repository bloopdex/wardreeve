package api

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/google/uuid"
)

func names(v any) (out []string) {
	for _, x := range v.([]any) {
		out = append(out, x.(m)["username"].(string))
	}
	return out
}

func TestSimulate(t *testing.T) {
	f := setup(t)
	sp, o, ulf := &f.acme, f.acme.ownerSID, f.acme.user.ID.String()
	member := tuple("group:"+sp.group.ID.String(), "member", "user:"+ulf)
	viewer := tuple("docs.document:1", "viewer", "group:"+sp.group.ID.String()+"#member")
	f.ok(sp, o, "PUT", "/api/v1/groups/"+sp.group.ID.String()+"/members/user/"+ulf, m{"relation": "member"})
	f.ok(sp, o, "POST", "/api/v1/applications/docs/relations", m{"add": []any{viewer}})
	question := q(ulf, "read", "docs.document", "1")
	who := m{"action": "read", "resource": question["resource"]}
	before := f.state(sp)
	result := func(a answer, k string) string { return a.body[k].([]any)[0].(m)["result"].(string) }

	// Leaving the group ends what the group gives.
	a := f.ok(sp, o, "POST", "/api/v1/simulate", m{"requests": []any{question}, "remove": []any{member}, "who": who})
	if result(a, "before") != "allow" || result(a, "after") != "deny" || strings.Join(names(a.body["lost"]), ",") != "ulf" || len(a.body["gained"].([]any)) != 0 || a.body["complete"] != true {
		t.Error("without the membership:", a.raw)
	}
	// So does the end of the relationship itself; and a direct one brings it back.
	direct := tuple("docs.document:1", "viewer", "user:"+ulf)
	if a := f.ok(sp, o, "POST", "/api/v1/simulate", m{"requests": []any{question}, "remove": []any{viewer}, "add": []any{direct}}); result(a, "after") != "allow" {
		t.Error("another way in:", a.raw)
	}
	if a := f.ok(sp, o, "POST", "/api/v1/simulate", m{"requests": []any{question}, "add": []any{tuple("docs.document:1", "owner", "user:"+ulf)}, "who": m{"action": "write", "resource": question["resource"]}}); strings.Join(names(a.body["gained"]), ",") != "ulf" {
		t.Error("a new owner:", a.raw)
	}
	// A way in that ends says when, also if it is only a part of the way.
	until := time.Now().Add(time.Hour).Truncate(time.Second)
	passing := tuple("docs.document:1", "viewer", "user:"+ulf)
	passing["expires_at"] = until.UTC()
	f.ok(sp, o, "POST", "/api/v1/applications/docs/relations", m{"add": []any{passing}})
	a = f.ok(sp, o, "POST", "/api/v1/simulate", m{"requests": []any{question}})
	var ends, stays int
	for _, r := range a.body["before"].([]any)[0].(m)["explanation"].(m)["relations"].([]any) {
		if s, ok := r.(m)["until"].(string); !ok {
			stays++
		} else if x, err := time.Parse(time.RFC3339, s); err == nil && x.Equal(until) {
			ends++
		}
	}
	if ends != 1 || stays != 1 {
		t.Error("until when:", ends, stays, a.raw)
	}
	f.ok(sp, o, "POST", "/api/v1/applications/docs/relations", m{"remove": []any{direct}})
	// A role gives more, a person has other attributes, and the object is another one.
	f.ok(sp, o, "PUT", "/api/v1/roles/reader", m{"description": "", "permissions": []string{"group:read"}, "includes": []string{}, "settings": m{}})
	f.assign(sp, sp.user, "reader", sp.tenant())
	shred := q(ulf, "shred", "docs.document", "1")
	if a := f.ok(sp, o, "POST", "/api/v1/simulate", m{"requests": []any{shred}, "roles": []any{m{"name": "reader", "add": []string{"docs.document:shred"}}}}); result(a, "before") != "deny" || result(a, "after") != "allow" {
		t.Error("a wider role:", a.raw)
	}
	n := f.ok(sp, o, "POST", "/api/v1/applications/docs/versions", m{"model": parsed(strings.Replace(model, "{\"types\"", "{\"principal\":{\"level\":\"long?\"},\"types\"", 1)),
		"policies": `@id("secret") forbid (principal, action, resource) when { resource has class && resource.class == "secret" && !(principal has level && principal.level > 2) };`}).body["version"]
	secret := q(ulf, "read", "docs.document", "1")
	secret["resource"].(m)["attributes"] = m{"class": "secret"}
	if a := f.ok(sp, o, "POST", "/api/v1/simulate", m{"requests": []any{question}, "instead": []any{secret}, "versions": m{"docs": n}}); result(a, "before") != "allow" || result(a, "after") != "deny" {
		t.Error("another object:", a.raw)
	}
	if a := f.ok(sp, o, "POST", "/api/v1/simulate", m{"requests": []any{secret}, "people": []any{m{"id": ulf, "attributes": m{"level": 3}}}, "versions": m{"docs": n}}); result(a, "after") != "allow" {
		t.Error("another person:", a.raw)
	}
	f.no(sp, o, "POST", "/api/v1/simulate", m{"requests": []any{question}, "roles": []any{m{"name": "nobody", "add": []string{"docs.document:shred"}}}}, 400, "invalid")
	f.no(sp, o, "POST", "/api/v1/simulate", m{"requests": []any{question}, "people": []any{m{"id": f.other.user.ID, "attributes": m{}}}}, 400, "invalid")
	f.no(sp, o, "POST", "/api/v1/simulate", m{"requests": []any{question}, "instead": []any{question, question}}, 400, "invalid")
	f.ok(sp, o, "DELETE", fmt.Sprintf("/api/v1/applications/docs/versions/%v", n), nil)
	// Another version decides.
	n = f.ok(sp, o, "POST", "/api/v1/applications/docs/versions", m{"model": parsed(model), "policies": `@id("no") forbid (principal, action, resource);`}).body["version"]
	if a := f.ok(sp, o, "POST", "/api/v1/simulate", m{"requests": []any{question}, "versions": m{"docs": n}}); result(a, "before") != "allow" || result(a, "after") != "deny" {
		t.Error("a draft:", a.raw)
	}
	// Who keeps a way in that depends on the case has lost the certain one.
	f.ok(sp, o, "POST", fmt.Sprintf("/api/v1/applications/docs/versions/%v/submit", n), nil)
	n = f.ok(sp, o, "POST", "/api/v1/applications/docs/versions", m{"model": parsed(model), "policies": `@id("open") permit (principal, action == Action::"read", resource) when { resource has class && resource.class == "open" };`}).body["version"]
	at := fmt.Sprintf("/api/v1/applications/docs/versions/%v/", n)
	f.ok(sp, o, "POST", at+"submit", nil)
	f.ok(sp, o, "POST", at+"activate", nil)
	f.assign(sp, sp.user, "auditor", sp.tenant())
	a = f.ok(sp, o, "POST", "/api/v1/simulate", m{"remove": []any{member}, "who": who})
	if l := a.body["lost"].([]any); len(l) != 1 || l[0].(m)["username"] != "ulf" || l[0].(m)["conditional"] != true {
		t.Error("from certain to conditional:", a.raw)
	}
	a = f.ok(sp, o, "POST", "/api/v1/simulate", m{"remove": []any{member}, "add": []any{direct}, "who": who})
	if len(a.body["lost"].([]any))+len(a.body["gained"].([]any)) != 0 {
		t.Error("one way in for another:", a.raw)
	}
	if after := f.state(sp); after == before {
		t.Error("the draft is not there") // state sees versions, so the comparison below means something
	}
	before = f.state(sp)
	f.ok(sp, o, "POST", "/api/v1/simulate", m{"requests": []any{question}, "remove": []any{member, viewer}, "people": []any{m{"id": ulf, "attributes": m{"level": 9}}}})
	if f.state(sp) != before {
		t.Error("a simulation changed something")
	}
	if a := f.ok(sp, o, "POST", "/api/v1/check", m{"requests": []any{question}}); a.body["decisions"].([]any)[0].(m)["allowed"] != true {
		t.Error("a simulation stayed:", a.raw)
	}

	for name, in := range map[string]m{
		"nothing asked":  {"requests": []any{}},
		"no such tuple":  {"requests": []any{question}, "remove": []any{direct}},
		"bad relation":   {"requests": []any{question}, "add": []any{tuple("docs.document:1", "nope", "user:"+ulf)}},
		"nobody":         {"requests": []any{question}, "add": []any{tuple("docs.document:1", "viewer", "user:"+uuid.NewString())}},
		"who by version": {"who": who, "versions": m{"docs": n}},
	} {
		if a := f.call(sp, o, "POST", "/api/v1/simulate", in); a.status != 400 {
			t.Errorf("%s: %d %s", name, a.status, a.raw)
		}
	}

	// It shows explanations and relationships, so it needs the rights for both, on every part.
	f.no(sp, sp.userSID, "POST", "/api/v1/simulate", m{"requests": []any{question}}, 403, "")
	f.no(sp, f.service(sp, "docs", "authz.check"), "POST", "/api/v1/simulate", m{"requests": []any{question}}, 403, "")
	mia := f.person(sp, "mia")
	f.assign(sp, mia, "app_admin", authz.Ref{Type: "application", ID: sp.app.ID.String()})
	sid := f.login(sp, mia, 2)
	f.ok(sp, sid, "POST", "/api/v1/simulate", m{"requests": []any{question}, "remove": []any{viewer}})
	f.no(sp, sid, "POST", "/api/v1/simulate", m{"requests": []any{question}, "remove": []any{member}}, 403, "forbidden")
	f.no(&f.other, f.other.ownerSID, "POST", "/api/v1/simulate", m{"requests": []any{q(ulf, "read", "docs.document", "1")}, "remove": []any{viewer}}, 400, "invalid")
}

func TestOverviewAndStatus(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	f.in(sp, func(tx *db.Tx) error {
		return audit.Record(f.ctx, tx, audit.Event{Type: "login.failed", Actor: "user:" + sp.user.ID.String(), Outcome: "denied"})
	})
	f.ok(sp, o, "POST", "/api/v1/check", m{"requests": []any{q(sp.user.ID.String(), "write", "docs.document", "1")}})
	f.OAuth.Authz.FlushLog(f.ctx)
	a := f.ok(sp, o, "GET", "/api/v1/overview", nil)
	last := func(k string) m { l := a.body[k].([]any); return l[len(l)-1].(m) }
	if p := a.body["people"].(m); p["active"] != 2.0 || p["groups"] != 1.0 || p["sessions"] != 2.0 || p["strong"] != 0.0 {
		t.Error("people:", a.raw)
	}
	if a := f.ok(sp, o, "GET", "/api/v1/audit?type=login.failed", nil); a.body["names"].(m)[sp.user.ID.String()] != "ulf" {
		t.Error("names in the audit log:", a.raw)
	}
	if len(a.body["sign_ins"].([]any)) != 14 || last("sign_ins")["failed"] != 1.0 || last("decisions")["deny"] != 1.0 || a.body["applications"].(m)["with_policy"] != 1.0 {
		t.Error("numbers:", a.raw)
	}
	for _, days := range []int{1, 30, 90} {
		if a := f.ok(sp, o, "GET", fmt.Sprintf("/api/v1/overview?days=%d", days), nil); len(a.body["sign_ins"].([]any)) != days || len(a.body["decisions"].([]any)) != days || last("sign_ins")["failed"] != 1.0 {
			t.Error("numbers of", days, "days:", a.raw)
		}
	}
	for _, days := range []string{"-1", "91", "x"} {
		f.no(sp, o, "GET", "/api/v1/overview?days="+days, nil, 400, "invalid")
	}
	if !strings.Contains(a.raw, "single_owner") {
		t.Error("one owner is one too few:", a.raw)
	}

	// An application that never asks needs no policies; one that can does.
	if strings.Contains(a.raw, "applications_without_policy") {
		t.Error("nothing asks for decisions:", a.raw)
	}
	f.ok(sp, o, "POST", "/api/v1/applications", m{"slug": "wiki", "name": "Wiki"})
	f.service(sp, "wiki", "authz.check")
	if a := f.ok(sp, o, "GET", "/api/v1/overview", nil); !strings.Contains(a.raw, "applications_without_policy") {
		t.Error("the wiki has no policies:", a.raw)
	}

	// A secret of a provider that is about to end stops everybody who signs in there.
	f.in(sp, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `INSERT INTO connections (tenant_id, slug, kind, name, settings, secret) VALUES ($1, 'corp', 'oidc', 'Corp', jsonb_build_object('secret_expires_on', current_date + 3), '\x00')`, tx.Tenant)
		return err
	})
	if a := f.ok(sp, o, "GET", "/api/v1/overview", nil); !strings.Contains(a.raw, `"secrets_expiring"`) {
		t.Error("nobody is told of a secret that ends:", a.raw)
	}

	// Someone with fewer rights sees fewer parts, not zeros.
	f.ok(sp, o, "PUT", "/api/v1/roles/looker", m{"permissions": []string{"tenant:read"}})
	eva := f.person(sp, "eva")
	f.assign(sp, eva, "looker", sp.tenant())
	sid := f.login(sp, eva, 2)
	if a := f.ok(sp, sid, "GET", "/api/v1/overview", nil); a.body["people"] != nil || a.body["sign_ins"] != nil || a.body["decisions"] != nil || strings.Contains(a.raw, "single_owner") {
		t.Error("too much:", a.raw)
	}

	// Agents report what they hold.
	agent := f.service(sp, "docs", "authz.check", "authz.sync")
	rev := f.ok(sp, agent, "GET", "/api/v1/applications/docs/bundle?instance=one&version=1.2.3", nil).body["data"].(m)["revision"].(string)
	state := func() string {
		as := f.ok(sp, sid, "GET", "/api/v1/status", nil).body["agents"].([]any)
		if len(as) != 1 {
			t.Fatal("agents:", as)
		}
		return as[0].(m)["state"].(string)
	}
	if s := state(); s != "behind" { // it has asked, but not said that it has the answer
		t.Error("after the first question:", s)
	}
	f.ok(sp, agent, "GET", "/api/v1/applications/docs/bundle?instance=one&version=1.2.3&after="+rev, nil)
	if s := state(); s != "current" {
		t.Error("after the second:", s)
	}
	f.in(sp, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE agents SET seen_at = now() - interval '3 minutes' WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	if s := state(); s != "silent" || !strings.Contains(f.ok(sp, o, "GET", "/api/v1/overview", nil).raw, "agents_silent") {
		t.Error("after three minutes:", s)
	}
	f.no(sp, agent, "GET", "/api/v1/applications/docs/bundle?instance="+strings.Repeat("x", 101), nil, 400, "invalid")

	// The server's own state is for the platform's administrators.
	f.Platform = func(context.Context) (Platform, error) { return Platform{Schema: 3}, nil }
	if a := f.ok(sp, o, "GET", "/api/v1/status", nil); a.body["platform"] != nil {
		t.Error("a tenant sees the server:", a.raw)
	}
	system := f.space("system")
	if a := f.ok(&system, system.ownerSID, "GET", "/api/v1/status", nil); a.body["platform"].(m)["schema"] != 3.0 {
		t.Error("the platform does not:", a.raw)
	}
}

func TestSessionsTokensAndAuditExport(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	a := f.ok(sp, o, "GET", "/api/v1/sessions?limit=1", nil)
	if len(a.items()) != 1 || a.str("next") == "" || strings.Contains(a.raw, "hash") {
		t.Error("sessions:", a.raw)
	}
	b := f.ok(sp, o, "GET", "/api/v1/sessions?limit=5&after="+a.str("next"), nil)
	if len(b.items()) != 1 || b.items()[0].(m)["id"] == a.items()[0].(m)["id"] {
		t.Error("second page:", b.raw)
	}
	f.no(sp, o, "GET", "/api/v1/sessions?after=x", nil, 400, "invalid")
	f.no(sp, o, "GET", "/api/v1/sessions?limit=1&limit=2", nil, 400, "invalid")

	inspect := func(token string) answer {
		a := f.ok(sp, o, "POST", "/api/v1/tokens/inspect", m{"token": token})
		if token != "" && strings.Contains(a.raw, token) {
			t.Error("the answer repeats the token")
		}
		return a
	}
	made := f.ok(sp, o, "POST", "/api/v1/me/tokens", m{"name": "ci", "scopes": []string{"authz.check"}, "days": 1})
	if a := inspect(made.str("token")); a.body["active"] != true || a.str("name") != "ci" || a.str("user_id") != sp.owner.ID.String() {
		t.Error("API token:", a.raw)
	}
	f.ok(sp, o, "DELETE", "/api/v1/me/tokens/"+made.str("id"), nil)
	access := strings.TrimPrefix(f.service(sp, "docs", "authz.check"), "auth Bearer ")
	if a := inspect(access); a.body["active"] != true || a.body["claims"].(m)["scope"] != "authz.check" {
		t.Error("access token:", a.raw)
	}
	for _, bad := range []string{made.str("token"), "agt_x", "nonsense", ""} {
		if a := inspect(bad); a.body["active"] != false || a.body["claims"] != nil {
			t.Error("not a token:", a.raw)
		}
	}
	// Another tenant's token is as unknown as an invented one.
	if a := f.ok(&f.other, f.other.ownerSID, "POST", "/api/v1/tokens/inspect", m{"token": access}); a.body["active"] != false || a.body["claims"] != nil {
		t.Error("another tenant's:", a.raw)
	}

	out := f.ok(sp, o, "GET", "/api/v1/audit/export?type=token.", nil).raw
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "token.revoked") || !strings.Contains(lines[1], "token.created") {
		t.Error("export:", out)
	}
	if a := f.ok(sp, o, "GET", "/api/v1/audit?type=audit.exported", nil); len(a.items()) != 1 {
		t.Error("the export left no trace:", a.raw)
	}
}

// What one request did can be found, and taken along, under the ID that the log and the answer give it.
func TestAuditByRequest(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	for _, id := range []string{"abc", "def"} {
		if err := f.OAuth.DB.InTenant(f.ctx, sp.site.Tenant.ID, func(tx *db.Tx) error {
			return audit.Record(audit.WithRequest(f.ctx, id), tx, audit.Event{Type: "test." + id})
		}); err != nil {
			t.Fatal(err)
		}
	}
	if a := f.ok(sp, sp.ownerSID, "GET", "/api/v1/audit?request=def", nil); len(a.items()) != 1 || a.items()[0].(m)["type"] != "test.def" {
		t.Error(a.raw)
	}
	if out := f.ok(sp, sp.ownerSID, "GET", "/api/v1/audit/export?request=def", nil).raw; strings.Count(out, "\n") != 1 || !strings.Contains(out, "test.def") {
		t.Error("the export has other events than the list:", out)
	}
}

// What was done with a token can be followed, however it is called: the actor alone is only its owner.
func TestAuditSaysWithWhat(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	made := f.ok(sp, o, "POST", "/api/v1/me/tokens", m{"name": "robot", "scopes": []string{"admin"}, "days": 1})
	f.ok(sp, "auth Bearer "+made.str("token"), "POST", "/api/v1/groups", m{"name": "By token"})
	f.ok(sp, o, "POST", "/api/v1/groups", m{"name": "By hand"})
	with := "api_token:" + made.str("id")
	a := f.ok(sp, o, "GET", "/api/v1/audit?type=group.created&actor="+with, nil)
	if len(a.items()) != 1 || a.items()[0].(m)["data"].(m)["with"] != with || a.items()[0].(m)["actor"] != "user:"+sp.owner.ID.String() {
		t.Error(a.raw)
	}
	if a := f.ok(sp, o, "GET", "/api/v1/audit?type=group.created", nil); len(a.items()) != 3 || strings.Count(a.raw, `"with"`) != 1 {
		t.Error(a.raw)
	}
	if a := f.ok(sp, o, "POST", "/api/v1/names", m{"refs": []m{{"type": "api_token", "id": made.str("id")}}}); !strings.Contains(a.raw, "robot") {
		t.Error(a.raw)
	}
}

// When something was stolen and nobody knows how much, everybody is signed out with one request (ASVS 7.4.5).
func TestSignOutEverybody(t *testing.T) {
	f := setup(t)
	sp, o := &f.acme, f.acme.ownerSID
	f.no(sp, sp.userSID, "DELETE", "/api/v1/sessions", nil, 403, "")
	token := f.ok(sp, o, "POST", "/api/v1/me/tokens", m{"name": "ci", "scopes": []string{"authz.check"}, "days": 1}).str("token")
	works := func() bool {
		return f.ok(sp, o, "POST", "/api/v1/tokens/inspect", m{"token": token}).body["active"] == true
	}
	f.ok(sp, o, "DELETE", "/api/v1/sessions", nil)
	f.no(sp, sp.userSID, "GET", "/api/v1/me", nil, 401, "")
	if a := f.ok(sp, o, "GET", "/api/v1/sessions", nil); len(a.items()) != 1 {
		t.Error("only the one who did it stays:", a.raw)
	}
	f.ok(&f.other, f.other.ownerSID, "GET", "/api/v1/me", nil)
	if !works() {
		t.Error("API tokens ended without being asked for")
	}
	if a := f.ok(sp, o, "GET", "/api/v1/audit?type=tenant.signed_out", nil); len(a.items()) != 1 || !strings.Contains(a.raw, `"sessions":1`) {
		t.Error("audit:", a.raw)
	}
	f.ok(sp, o, "DELETE", "/api/v1/sessions?api_tokens=true", nil)
	if works() {
		t.Error("an API token survived")
	}
	// The background work tells everybody who has to know.
	n := 0
	if err := f.OAuth.DB.InTenant(f.ctx, sp.site.Tenant.ID, func(tx *db.Tx) (err error) { n, err = session.EndOver(f.ctx, tx); return err }); err != nil || n != 1 {
		t.Error(n, err)
	}
}

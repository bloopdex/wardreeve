package api

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/ops"
	"github.com/google/uuid"
)

// IDs compared as text would read everybody in the tenant for each page of the console.
func TestNamesUseTheKeys(t *testing.T) {
	f := setup(t)
	f.in(&f.acme, func(tx *db.Tx) error {
		for typ, n := range named {
			var ids any = []string{"x"}
			if strings.Contains(n.sql, "::uuid[]") {
				ids = db.UUIDs([]string{uuid.NewString()})
			}
			plan, err := db.Column[string](f.ctx, tx, "EXPLAIN "+n.sql, tx.Tenant, ids)
			if err != nil {
				return err
			}
			if s := strings.Join(plan, "\n"); strings.Contains(s, "(id)::text") {
				t.Errorf("%s:\n%s", typ, s)
			}
		}
		return nil
	})
}

func TestNames(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	objects := "/api/v1/applications/docs/objects"
	f.ok(sp, sp.ownerSID, "PUT", objects, m{"objects": []m{{"type": "document", "id": "1", "name": "Budget 2027"}, {"type": "document", "id": "2", "name": "Travel plan"}, {"type": "document", "id": "3", "name": "budget notes"}}})
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications/docs/relations", m{"add": []m{{"object": m{"type": "docs.document", "id": "unnamed-9"}, "relation": "viewer", "subject": m{"type": "user", "id": sp.user.ID}}}})
	ids := func(q string) (out []string) {
		t.Helper()
		for _, i := range f.ok(sp, sp.ownerSID, "GET", objects+q, nil).items() {
			out = append(out, i.(m)["id"].(string))
		}
		return out
	}
	for q, want := range map[string][]string{"": {"1", "3", "2", "unnamed-9"}, "?q=BUDGET": {"1", "3"}, "?q=unnamed": {"unnamed-9"}, "?type=folder": nil, "?q=%25": nil} {
		if got := ids(q); !slices.Equal(got, want) {
			t.Errorf("%q finds %v", q, got)
		}
	}
	// Pages neither skip nor repeat.
	var all []string
	for after, n := "", 0; n < 5; n++ {
		a := f.ok(sp, sp.ownerSID, "GET", objects+"?limit=1&after="+strings.NewReplacer(" ", "%20", "\x01", "%01").Replace(after), nil)
		for _, i := range a.items() {
			all = append(all, i.(m)["id"].(string))
		}
		if after = a.str("next"); after == "" {
			break
		}
	}
	if !slices.Equal(all, []string{"1", "3", "2", "unnamed-9"}) {
		t.Error("pages:", all)
	}
	for name, o := range map[string]m{"no type": {"type": "", "id": "1", "name": "x"}, "another application's": {"type": "x.y", "id": "1", "name": "x"}, "no ID": {"type": "document", "id": "", "name": "x"}, "long": {"type": "document", "id": "1", "name": strings.Repeat("x", 201)}, "control": {"type": "document", "id": "1", "name": "a\nb"}} {
		if a := f.call(sp, sp.ownerSID, "PUT", objects, m{"objects": []m{o}}); a.status != 400 {
			t.Error(name, a.status, a.raw)
		}
	}

	hook := f.ok(sp, sp.ownerSID, "POST", "/api/v1/webhooks", m{"url": "http://127.0.0.1:1/x", "events": []string{"user."}, "enabled": true}).str("id")
	client := f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications/docs/clients", m{"client_name": "Web", "redirect_uris": []string{"https://x.test/cb"}}).str("client_id")
	f.ok(sp, sp.ownerSID, "PUT", "/api/v1/roles/helper", m{"description": "", "permissions": []string{"group:read"}, "includes": []string{}, "settings": m{"title": "Helping hand"}})
	refs := []m{{"type": "user", "id": sp.user.ID}, {"type": "user", "id": sp.owner.ID}, {"type": "group", "id": sp.group.ID}, {"type": "application", "id": sp.app.ID}, {"type": "client", "id": client}, {"type": "webhook", "id": hook},
		{"type": "role", "id": "helper"}, {"type": "tenant", "id": sp.site.Tenant.ID}, {"type": "docs.document", "id": "1"}, {"type": "docs.document", "id": "unnamed-9"}, {"type": "nope.document", "id": "1"}, {"type": "session", "id": "1"}, {"type": "user", "id": "not a uuid"}, {"type": "user", "id": "urn:uuid:" + sp.user.ID.String()}}
	got := f.ok(sp, sp.ownerSID, "POST", "/api/v1/names", m{"refs": refs}).body["names"].(m)
	want := m{sp.user.ID.String(): "ulf", sp.owner.ID.String(): "olga", sp.group.ID.String(): "Staff", "application:" + sp.app.ID.String(): "Documents", "client:" + client: "Web", "webhook:" + hook: "http://127.0.0.1:1/x",
		"role:helper": "Helping hand", "tenant:" + sp.site.Tenant.ID.String(): "ACME", "docs.document:1": "Budget 2027"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s is called %v", k, got[k])
		}
	}
	if len(got) != len(want) {
		t.Errorf("%v", got)
	}
	// Whoever may see nothing learns only their own name, and the other tenant learns nothing.
	if got := f.ok(sp, sp.userSID, "POST", "/api/v1/names", m{"refs": refs}).body["names"].(m); len(got) != 1 || got[sp.user.ID.String()] != "ulf" {
		t.Errorf("without permissions: %v", got)
	}
	if got := f.ok(&f.other, f.other.ownerSID, "POST", "/api/v1/names", m{"refs": refs}).body["names"].(m); len(got) != 0 {
		t.Errorf("from another tenant: %v", got)
	}
	f.no(sp, sp.userSID, "GET", objects, nil, 403, "")

	// What somebody without rights can choose from: their own objects with what they may do there, and no one else's.
	places := func(q string) string {
		t.Helper()
		b := f.ok(sp, sp.userSID, "GET", "/api/v1/me/places"+q, nil).body
		out := []string{}
		for _, r := range b["roles"].([]any) {
			out = append(out, r.(m)["type"].(string)+" "+r.(m)["name"].(string))
		}
		for _, o := range b["objects"].([]any) {
			o := o.(m)
			out = append(out, fmt.Sprint(o["type"], ":", o["id"], " ", o["name"], " ", o["actions"]))
		}
		return strings.Join(out, ", ")
	}
	before := places("")
	if !strings.HasPrefix(before, "tenant ACME, application ") || !strings.Contains(before, "application Documents") || !strings.Contains(before, "docs.document:unnamed-9  [") || strings.Contains(before, "Budget") {
		t.Error("places:", before)
	}
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications/docs/relations", m{"add": []m{{"object": m{"type": "docs.document", "id": "2"}, "relation": "viewer", "subject": m{"type": "user", "id": sp.user.ID}}}})
	if got := places("?q=TRAVEL"); !strings.HasSuffix(got, "docs.document:2 Travel plan [read]") {
		t.Error("their document:", got)
	}
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications/docs/relations", m{"add": []m{{"object": m{"type": "docs.document", "id": "2"}, "relation": "denied", "subject": m{"type": "user", "id": sp.user.ID}}}})
	if got := places(""); strings.Contains(got, "Travel") {
		t.Error("a blocked document is offered:", got)
	}
	// Where they can go: the organization's own applications with an address, and none that would refuse them.
	apps := func(sid string) string {
		t.Helper()
		out := []string{}
		for _, x := range f.ok(sp, sid, "GET", "/api/v1/me/applications", nil).body["items"].([]any) {
			out = append(out, x.(m)["name"].(string)+" "+x.(m)["uri"].(string))
		}
		return strings.Join(out, ", ")
	}
	for name, x := range map[string]m{"Reader": {"client_uri": "https://docs.test/", "trusted": true}, "Editor": {"client_uri": "https://docs.test/", "initiate_login_uri": "https://docs.test/login", "trusted": true},
		"Stranger": {"client_uri": "https://evil.test/"}, "Job": {"trusted": true}} {
		maps.Copy(x, m{"client_name": name, "redirect_uris": []string{"https://docs.test/cb"}, "grant_types": []string{"authorization_code"}, "scopes": []string{"openid"}})
		f.ok(sp, sp.ownerSID, "POST", "/api/v1/applications/docs/clients", x)
	}
	if got := apps(sp.userSID); got != "Editor https://docs.test/login, Reader https://docs.test/" {
		t.Error("applications:", got)
	}
	f.ok(sp, sp.ownerSID, "PATCH", "/api/v1/applications/docs", m{"settings": m{"require_assignment": true}})
	if got := apps(sp.userSID); got != "" {
		t.Error("an application that refuses them is offered:", got)
	}
	if got := apps(sp.ownerSID); got == "" {
		t.Error("the owner may use it, and does not see it")
	}
	if got := places(""); strings.Contains(got, "application Documents") {
		t.Error("an application that is for a few is named to everybody:", got)
	}

	// Somebody who may use an object sees what it is called where they gave it to somebody.
	give := func(id string) {
		f.ok(sp, sp.userSID, "POST", "/api/v1/me/delegations", m{"delegatee": "olga", "actions": []string{"read"}, "object_type": "docs.document", "object_id": id, "expires_at": time.Now().Add(time.Hour)})
	}
	f.ok(sp, sp.ownerSID, "PUT", objects, m{"objects": []m{{"type": "document", "id": "unnamed-9", "name": "Shared"}}})
	give("unnamed-9")
	give("1")
	names := f.ok(sp, sp.userSID, "GET", "/api/v1/me/delegations", nil).body["names"].(m)
	if names["docs.document:unnamed-9"] != "Shared" || names["docs.document:1"] != nil {
		t.Errorf("names of delegated objects: %v", names)
	}

	// Names go with their object, and with an empty name.
	f.ok(sp, sp.ownerSID, "DELETE", objects+"/document/unnamed-9", nil)
	f.ok(sp, sp.ownerSID, "PUT", objects, m{"objects": []m{{"type": "document", "id": "1", "name": ""}}})
	if got := ids(""); !slices.Equal(got, []string{"3", "2"}) {
		t.Error("left:", got)
	}
	f.ok(sp, sp.ownerSID, "DELETE", "/api/v1/applications/docs", nil)
	f.in(sp, func(tx *db.Tx) error {
		var n int
		err := tx.QueryRow(f.ctx, `SELECT count(*) FROM object_names WHERE tenant_id = $1`, tx.Tenant).Scan(&n)
		if n != 0 {
			t.Error(n, "names of a deleted application")
		}
		return err
	})
}

func TestWebhookHistory(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	type message struct {
		head http.Header
		body []byte
	}
	var got []message
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, message{r.Header, b})
		w.WriteHeader(status)
	}))
	defer srv.Close()
	work := &ops.Worker{OAuth: f.OAuth, Box: f.Box, Net: f.Net}
	send := func() {
		t.Helper()
		if err := work.Deliver(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	made := f.ok(sp, sp.ownerSID, "POST", "/api/v1/webhooks", m{"url": srv.URL, "events": []string{"group.created"}, "enabled": true})
	path, first := "/api/v1/webhooks/"+made.str("id"), made.str("secret")
	history := func(q string) (out []string) {
		t.Helper()
		for _, i := range f.ok(sp, sp.ownerSID, "GET", path+"/deliveries"+q, nil).items() {
			out = append(out, i.(m)["type"].(string))
		}
		return out
	}

	f.ok(sp, sp.ownerSID, "POST", path+"/test", nil)
	if !slices.Equal(history("?state=waiting"), []string{"webhook.test"}) || history("?state=delivered") != nil {
		t.Error("a test counts as delivered before it was sent")
	}
	send()
	if len(got) != 1 || !strings.Contains(string(got[0].body), `"webhook.test"`) || !slices.Equal(history("?state=delivered"), []string{"webhook.test"}) {
		t.Fatalf("%d messages, %v", len(got), history(""))
	}

	// During the overlap both secrets verify, afterwards and without one only the new.
	signed := func(secret string, x message) bool {
		var key string
		json.Unmarshal([]byte(`"`+strings.TrimPrefix(secret, "whsec_")+`"`), (*b64)(&key))
		return slices.Contains(strings.Fields(x.head.Get("webhook-signature")), ops.SignWebhook([]byte(key), x.head.Get("webhook-id"), x.head.Get("webhook-timestamp"), x.body))
	}
	if !signed(first, got[0]) {
		t.Error("not signed with the secret that was shown")
	}
	second := f.ok(sp, sp.ownerSID, "POST", path+"/secret", m{"overlap_minutes": 60}).str("secret")
	f.ok(sp, sp.ownerSID, "POST", path+"/test", nil)
	send()
	if first == second || !signed(first, got[1]) || !signed(second, got[1]) {
		t.Error("one of the two secrets does not verify")
	}
	third := f.ok(sp, sp.ownerSID, "POST", path+"/secret", m{}).str("secret")
	f.ok(sp, sp.ownerSID, "POST", path+"/test", nil)
	send()
	if signed(first, got[2]) || signed(second, got[2]) || !signed(third, got[2]) {
		t.Error("an old secret still counts, or the new one does not")
	}
	f.no(sp, sp.ownerSID, "POST", path+"/secret", m{"overlap_minutes": 1 << 20}, 400, "")
	f.no(sp, sp.userSID, "POST", path+"/secret", m{}, 403, "")

	// What failed can be sent again, with the same ID and content.
	status = 400
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/groups", m{"name": "New"})
	send()
	failed := f.ok(sp, sp.ownerSID, "GET", path+"/deliveries?state=failed", nil).items()
	if len(failed) != 1 || failed[0].(m)["type"] != "group.created" || failed[0].(m)["given_up"] != true || failed[0].(m)["payload"] == nil || !strings.Contains(failed[0].(m)["error"].(string), "400") {
		t.Fatalf("%v", failed)
	}
	if all := f.ok(sp, sp.ownerSID, "GET", "/api/v1/deliveries?limit=1", nil); len(all.items()) != 1 || all.str("next") == "" || len(f.ok(sp, sp.ownerSID, "GET", "/api/v1/deliveries?after="+all.str("next"), nil).items()) != 0 {
		t.Error("pages of what was not delivered:", all.raw)
	}
	status = 200
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/deliveries/"+failed[0].(m)["id"].(string)+"/retry", nil)
	send()
	n := len(got)
	if got[n-1].head.Get("webhook-id") != got[n-2].head.Get("webhook-id") || string(got[n-1].body) != string(got[n-2].body) || history("?state=failed") != nil {
		t.Error("not the same message, or still failed")
	}
	if a := f.ok(sp, sp.ownerSID, "GET", path+"/deliveries?limit=2", nil); len(a.items()) != 2 || len(history("?after="+a.str("next"))) != 2 {
		t.Error("pages:", a.raw)
	}
	f.no(sp, sp.ownerSID, "GET", path+"/deliveries?state=x", nil, 400, "")
	f.no(sp, sp.ownerSID, "POST", "/api/v1/deliveries/"+uuid.NewString()+"/retry", nil, 404, "")

	// A webhook that is switched off gets nothing, and nothing says that it did.
	f.ok(sp, sp.ownerSID, "POST", "/api/v1/groups", m{"name": "Newer"})
	f.ok(sp, sp.ownerSID, "PUT", path, m{"url": srv.URL, "events": []string{"group.created"}, "enabled": false})
	send()
	if len(got) != n || len(history("?state=failed")) != 1 {
		t.Error("a webhook that is off:", len(got)-n, history("?state=failed"))
	}
	f.no(sp, sp.ownerSID, "POST", path+"/test", nil, 400, "")
	f.ok(sp, sp.ownerSID, "DELETE", path, nil)
	f.in(sp, func(tx *db.Tx) error {
		var n int
		err := tx.QueryRow(f.ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND kind = 'webhook'`, tx.Tenant).Scan(&n)
		if n != 0 {
			t.Error(n, "messages of a webhook that is gone")
		}
		return err
	})
}

// b64 reads base64 text into a string.
type b64 string

func (b *b64) UnmarshalJSON(raw []byte) error {
	var v []byte
	err := json.Unmarshal(raw, &v)
	*b = b64(v)
	return err
}

func TestCatalogs(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	if n := len(f.ok(sp, sp.ownerSID, "GET", "/api/v1/events", nil).items()); n < 70 {
		t.Error(n, "types of events")
	}
	own, theirs := 0, 0
	for _, i := range f.ok(sp, sp.ownerSID, "GET", "/api/v1/permissions/catalog", nil).items() {
		if i.(m)["application"] == "docs" {
			theirs++
		} else {
			own++
		}
	}
	if own < 35 || theirs != 3 {
		t.Error(own, theirs)
	}
	f.assign(sp, sp.user, "auditor", sp.tenant())
	count := func(sid string) (n any) {
		for _, r := range f.ok(sp, sid, "GET", "/api/v1/roles", nil).items() {
			if r.(m)["name"] == "auditor" {
				n = r.(m)["assignments"]
			}
		}
		return n
	}
	if n := count(sp.ownerSID); n != 1.0 {
		t.Error("auditors:", n)
	}
	reader := f.person(sp, "rita")
	f.ok(sp, sp.ownerSID, "PUT", "/api/v1/roles/reader", m{"description": "", "permissions": []string{"tenant:read"}, "includes": []string{}, "settings": m{}})
	f.assign(sp, reader, "reader", sp.tenant())
	if n := count(f.login(sp, reader, 2)); n != nil {
		t.Error("somebody who may not see access sees", n)
	}
	cat := f.ok(sp, sp.ownerSID, "GET", "/api/v1/connections/catalog", nil)
	if len(cat.items()) < 14 || cat.str("callback_url") != "https://id.test/t/acme/login/callback/{slug}" {
		t.Error(cat.raw)
	}
	pw := "x"
	a := f.ok(sp, sp.ownerSID, "POST", "/api/v1/connections/check", m{"slug": "corp", "kind": "oidc", "name": "Corp", "settings": m{"issuer": "http://127.0.0.1:1", "client_id": "x"}, "secret": pw, "enabled": true})
	if len(a.items()) != 1 || a.items()[0].(m)["result"] != "failed" {
		t.Error(a.raw)
	}
}

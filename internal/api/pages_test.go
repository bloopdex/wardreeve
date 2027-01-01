package api

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
)

// walk follows next to the end, and returns one field of all the items.
func (f *fix) walk(sp *space, cred, path, field string) (out []string) {
	f.Helper()
	next := ""
	for range 50 {
		a := f.ok(sp, cred, "GET", path+"&after="+url.QueryEscape(next), nil)
		for _, i := range a.items() {
			out = append(out, fmt.Sprint(i.(m)[field]))
		}
		if next = a.str("next"); next == "" {
			return out
		}
	}
	f.Fatalf("%s does not end", path)
	return nil
}

// A list says that there is more, and gives each item once.
func TestListsGoOn(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	members := "/api/v1/groups/" + sp.group.ID.String() + "/members"
	want := []string{"olga"}
	f.ok(sp, sp.ownerSID, "PUT", members+"/user/"+sp.owner.ID.String(), m{"relation": "member"})
	f.ok(sp, sp.ownerSID, "PUT", members+"/user/"+sp.owner.ID.String(), m{"relation": "manager"})
	for _, n := range []string{"émile", "zoe", "ada", "bob", "a-b"} {
		u := f.person(sp, n)
		f.ok(sp, sp.ownerSID, "PUT", members+"/user/"+u.ID.String(), m{"relation": "member"})
		want = append(want, u.Username)
	}
	inner := f.ok(sp, sp.ownerSID, "POST", "/api/v1/groups", m{"name": "Inner"})
	f.ok(sp, sp.ownerSID, "PUT", members+"/group/"+inner.str("id"), m{"relation": "member"})
	want = append(want, "Inner")
	all := f.walk(sp, sp.ownerSID, members+"?limit=500", "name")
	slices.Sort(want)
	if got := slices.Compact(slices.Clone(all)); !slices.Equal(got, want) {
		t.Errorf("members: %q, want %q", got, want)
	}
	for _, n := range []string{"1", "2", "3"} {
		if got := f.walk(sp, sp.ownerSID, members+"?limit="+n, "name"); !slices.Equal(got, all) {
			t.Errorf("members by %s: %q, want %q", n, got, all)
		}
	}
	for _, bad := range []string{"x", "%25", "eA", "_w"} {
		f.no(sp, sp.ownerSID, "GET", members+"?after="+bad, nil, 400, "invalid")
	}

	for i := range 5 {
		f.ok(sp, sp.ownerSID, "POST", "/api/v1/reviews", m{"name": fmt.Sprint("review ", i), "filter": m{}, "due_at": time.Now().Add(time.Hour)})
	}
	if got := strings.Join(f.walk(sp, sp.ownerSID, "/api/v1/reviews?limit=2", "name"), ","); got != "review 4,review 3,review 2,review 1,review 0" {
		t.Error("reviews:", got)
	}
	if got := f.walk(sp, sp.ownerSID, "/api/v1/applications/"+sp.app.ID.String()+"/versions?limit=1", "version"); !slices.Equal(got, []string{"1"}) {
		t.Error("versions:", got)
	}
}

// Who approves for one group sees its request, however many newer ones there are that are not theirs.
func TestRequestsBehindOthers(t *testing.T) {
	f := setup(t)
	sp := &f.acme
	f.ok(sp, sp.ownerSID, "PUT", "/api/v1/roles/oncall", m{"description": "", "permissions": []string{"group:read"}, "includes": []string{}, "settings": m{"requestable": true, "max_minutes": 60, "approvals": 1}})
	mia := f.person(sp, "mia")
	sid := f.login(sp, mia, 1)
	ask := func(typ, id string) string {
		return f.ok(sp, sid, "POST", "/api/v1/me/requests", m{"kind": "role", "role": "oncall", "object": m{"type": typ, "id": id}, "reason": "on call today"}).str("id")
	}
	mine := ask("group", sp.group.ID.String())
	other := ask("tenant", sp.site.Tenant.ID.String())
	f.assign(sp, sp.user, "approver", authz.Ref{Type: "group", ID: sp.group.ID.String()})
	f.in(sp, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `INSERT INTO access_requests SELECT (jsonb_populate_record(r, jsonb_build_object('id', uuidv7()))).* FROM access_requests r, generate_series(1, 250) WHERE r.tenant_id = $1 AND r.id = $2`, tx.Tenant, other)
		return err
	})
	if got := f.walk(sp, f.login(sp, sp.user, 2), "/api/v1/requests?state=pending&limit=5", "id"); !slices.Equal(got, []string{mine}) {
		t.Errorf("the approver sees %q, want %s", got, mine)
	}
	got := f.walk(sp, sp.ownerSID, "/api/v1/requests?state=pending&limit=50", "id")
	if n := len(got); n != 252 {
		t.Errorf("the owner sees %d requests, want 252", n)
	}
	if slices.Sort(got); len(slices.Compact(got)) != 252 {
		t.Error("a request came twice")
	}
	f.assign(sp, sp.user, "auditor", authz.Ref{Type: "tenant", ID: sp.site.Tenant.ID.String()}) // who may see all is still asked about one
	both := f.login(sp, sp.user, 2)
	if got := f.walk(sp, both, "/api/v1/requests?state=pending&mine=true&limit=5", "id"); !slices.Equal(got, []string{mine}) {
		t.Errorf("the approver who sees everything is asked about %q, want %s", got, mine)
	}
	if n := len(f.walk(sp, both, "/api/v1/requests?state=pending&limit=50", "id")); n != 252 {
		t.Errorf("the auditor sees %d requests, want 252", n)
	}
	if n := len(f.walk(sp, sid, "/api/v1/me/requests?limit=100", "id")); n != 252 {
		t.Errorf("mia sees %d of their own requests", n)
	}
}

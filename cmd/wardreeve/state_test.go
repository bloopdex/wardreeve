package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// The setup of an organization comes from a file, goes back into one, and a difference is found.
func TestStateInFiles(t *testing.T) {
	i, olga := started(t)
	token := func(who *person) string {
		var x struct{ Token string }
		who.do("acme", "POST", "/api/v1/me/tokens", m{"name": "pipeline", "days": 1, "scopes": []string{"admin"}}, &x)
		return x.Token
	}
	t.Setenv("WARDREEVE_ISSUER", i.origin+"/t/acme")
	t.Setenv("WARDREEVE_API_TOKEN", token(olga))
	dir := t.TempDir()
	file := filepath.Join(dir, "acme.json")
	write(t, dir, modelFile, docsModel)
	write(t, dir, policyFile, docsPolicies)
	put := func(x m) {
		raw, _ := json.Marshal(x)
		write(t, dir, "acme.json", string(raw))
	}
	state := func(code int, says []string, args ...string) string {
		t.Helper()
		out, errs, got := i.apart("", append([]string{"state"}, args...)...)
		if got != code {
			t.Fatalf("state %v: %d, want %d\n%s%s", args, got, code, out, errs)
		}
		for _, s := range says {
			if !strings.Contains(out+errs, s) {
				t.Errorf("state %v does not say %q:\n%s%s", args, s, out, errs)
			}
		}
		return out + errs
	}

	want := m{
		"settings": m{"timezone": "Europe/Berlin", "session": m{"idle_minutes": 45}},
		"applications": m{"docs": m{"name": "Documents", "policy": ".", "clients": m{
			"Web":    m{"token_endpoint_auth_method": "client_secret_basic", "grant_types": []string{"authorization_code"}, "scopes": []string{"openid", "email"}, "redirect_uris": []string{"https://docs.example/back"}},
			"Worker": m{"token_endpoint_auth_method": "client_secret_basic", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.check"}, "enabled": false}}}},
		"roles":       m{"a-lead": m{"includes": []string{"writer"}, "permissions": []string{"group:read"}}, "writer": m{"description": "Writes\u001b[31m", "permissions": []string{"docs.document:write", "docs.document:read"}}},
		"groups":      m{"Staff": m{"kind": "department", "attributes": m{"floor": 2}}},
		"connections": m{"corp": m{"kind": "github", "settings": m{"client_id": "x"}, "secret": m{"env": "CORP_SECRET"}}},
		"webhooks":    m{"https://hooks.example/a": m{"events": []string{"user."}}},
		"mail_texts":  m{"invite": m{"subject": "Willkommen bei {organization}", "body": "Hallo {username},\n\n{link}"}, "invite/fr": m{"subject": "Bienvenue chez {organization}", "body": "Bonjour {username},\n\n{link}"}},
		"sod_rules":   m{"two hats": m{"roles": []string{"writer", "auditor"}}},
		"assignments": []m{{"role": "writer", "group": "Staff"}, {"role": "auditor", "client": "docs/Worker", "on": "application:docs"}},
	}
	put(want)
	out := state(3, []string{"+ application docs", "~ policy of docs", "+ client docs/Web", "+ role writer", "+ group Staff", "+ connection corp", "+ webhook https://hooks.example/a", "+ separation of duties two hats",
		"+ role writer to group Staff", "+ role auditor to client docs/Worker on application:docs", "~ settings", "session.idle_minutes: ", "\n15 to do."}, "plan", file)
	if strings.Contains(out, "\x1b") {
		t.Error("the file writes to the terminal as it likes")
	}
	if strings.Index(out, "+ role writer\n") > strings.Index(out, "+ role a-lead\n") {
		t.Error("a role comes before the one it includes")
	}
	// Nothing was done yet, and without the secret the connection is refused; what came before it stays.
	if out := i.must("app", "list"); strings.Contains(out, "docs") {
		t.Error("plan changed something")
	}
	state(1, []string{"CORP_SECRET is empty", "run it again"}, "apply", file)
	t.Setenv("CORP_SECRET", "hunter2")
	out = state(0, []string{"~ settings", "8 done."}, "apply", file)
	if strings.Contains(out, "hunter2") {
		t.Error("the secret is shown")
	}
	state(0, []string{"0 to do."}, "plan", file)
	state(0, []string{"0 done."}, "apply", file)

	// Programs that describe themselves give themselves any name, also twice, and the name of a client of ours.
	c, err := pgx.Connect(t.Context(), os.Getenv("WARDREEVE_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	if n, err := c.Exec(t.Context(), `INSERT INTO clients (tenant_id, id, app_id, settings) SELECT tenant_id, 'https://tool.example/' || n, app_id, settings FROM clients, generate_series(1, 2) n WHERE settings->>'client_name' = 'Worker'`); err != nil || n.RowsAffected() != 2 {
		t.Fatal(n, err)
	}
	state(0, []string{"0 to do."}, "plan", file)

	// What it is now goes into a file that says the same.
	copied := filepath.Join(t.TempDir(), "copy.json")
	state(0, nil, "pull", copied)
	raw, _ := os.ReadFile(copied)
	if s := string(raw); strings.Contains(s, "hunter2") || !strings.Contains(s, `"env": "CORP_SECRET"`) || strings.Contains(s, "olga") {
		t.Error(s)
	}
	if out := state(0, []string{"0 to do."}, "plan", copied); strings.Contains(out, "?") {
		t.Error(out)
	}

	// Somebody changes things by hand: that is seen, and put back.
	i.must("api", "PATCH", "tenant", `{"settings": {"session": {"idle_minutes": 600}}}`)
	i.must("api", "POST", "groups", `{"name": "By hand"}`)
	state(3, []string{"session.idle_minutes: 600 -> 45", "? group By hand", "1 to do."}, "plan", file)

	// Files change: fields that go, a rule, a policy, a client.
	want["groups"] = m{"Staff": m{"attributes": m{"floor": nil}}}
	want["sod_rules"] = m{"two hats": m{"roles": []string{"writer", "auditor", "approver"}, "max_held": 2}}
	delete(want["applications"].(m)["docs"].(m)["clients"].(m), "Web")
	delete(want["mail_texts"].(m), "invite/fr")
	want["assignments"] = want["assignments"].([]m)[1:]
	put(want)
	write(t, dir, policyFile, docsPolicies+"// more\n")
	state(3, []string{"attributes.floor: 2 -> null", "policies.cedar is different", "~ separation of duties two hats", "4 to do.", "? client docs/Web", "? role writer to group Staff", "? mail text invite/fr"}, "plan", file)
	state(0, []string{"8 done."}, "apply", file, "--delete") // with the group, the client, the assignment, the group by hand
	state(0, []string{"0 to do."}, "plan", file)
	if out := i.must("api", "GET", "sod-rules"); strings.Count(out, "two hats") != 1 {
		t.Error("the old rule is still there:", out)
	}
	if out := i.must("api", "GET", "mail-texts?language=fr"); strings.Contains(out, "Bonjour {username}") || !strings.Contains(out, "Willkommen") {
		t.Error("the French text did not give way to the one for all languages:", out)
	}
	if out := i.must("client", "list", "docs"); strings.Contains(out, "Web") || !strings.Contains(out, "Worker") {
		t.Error(out)
	}

	// A policy that is wrong stops everything before it begins.
	write(t, dir, policyFile, "permit (nobody);")
	state(1, []string{"policy of docs"}, "apply", file)
}

func TestStateFileIsChecked(t *testing.T) {
	for _, x := range []struct{ file, says string }{
		{`{"rolls": {}}`, "rolls"},
		{`{} {}`, "more than one"},
		{`{"roles": {"a": {"permission": []}}}`, "permission"},
		{`{"settings": {"session": {"idle": 1}}}`, "idle"},
		{`{"applications": {"docs": {"clients": {"Web": {"redirect_uri": "x"}}}}}`, "redirect_uri"},
		{`{"applications": {"docs": {"clients": []}}}`, "clients"},
		{`{"applications": {"docs": {"policy": 1}}}`, "policy"},
		{`{"applications": {"cli": {}}}`, "command line"},
		{`{"connections": {"corp": {"secret": "hunter2"}}}`, "does not belong"},
		{`{"assignments": [{"role": "a"}]}`, "assignments"},
		{`{"assignments": [{"role": "a", "group": "b", "client": "c/d"}]}`, "assignments"},
		{`{"groups": {"Staff": null}}`, "Staff"},
	} {
		if _, err := readState([]byte(x.file)); err == nil || !strings.Contains(err.Error(), x.says) {
			t.Errorf("%s: %v", x.file, err)
		}
	}
	if _, err := readState([]byte(`{"settings": {"login": {"mfa": null}}, "groups": {"Staff": {"description": null}}, "assignments": []}`)); err != nil {
		t.Error("null takes something away:", err)
	}
}

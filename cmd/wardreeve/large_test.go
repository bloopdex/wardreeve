package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestLargeTenant opens what people who manage a large tenant open: 100,000 people, 500,000 sessions, 3 million audit
// events, a million decisions. No page of it may take long, also when it is about somebody of whom there is nothing.
// WARDREEVE_TEST_LOAD=1 switches it on.
func TestLargeTenant(t *testing.T) {
	if os.Getenv("WARDREEVE_TEST_LOAD") == "" {
		t.Skip("WARDREEVE_TEST_LOAD is not set")
	}
	const people = 100_000
	_, olga := started(t)
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "docs", "name": "Documents", "audience": "https://docs.test"}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions", m{"policies": docsPolicies, "model": json.RawMessage(docsModel)}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/submit", nil, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/activate", nil, nil)
	c, err := pgx.Connect(t.Context(), os.Getenv("WARDREEVE_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	for _, q := range []string{
		`INSERT INTO users (tenant_id, id, username, username_key, name, email, email_key, last_login_at, created_at) SELECT t.id, ('00000000-0000-7000-8000-' || lpad(n::text, 12, '0'))::uuid, 'u' || n, 'u' || n, 'Person ' || n, 'u' || n || '@acme.test', 'u' || n || '@acme.test', now() - make_interval(hours => n % 9000), now() - interval '400 days' FROM tenants t, generate_series(0, $1::int - 1) n WHERE t.slug = 'acme'`,
		`INSERT INTO groups (tenant_id, id, name, name_key) SELECT t.id, ('00000000-0000-7000-9000-' || lpad(n::text, 12, '0'))::uuid, 'g' || n, 'g' || n FROM tenants t, generate_series(0, $1::int / 50 - 1) n WHERE t.slug = 'acme'`,
		`INSERT INTO tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_rel) SELECT t.id, 'group', '00000000-0000-7000-9000-' || lpad((n % 2000)::text, 12, '0'), 'member', 'user', '00000000-0000-7000-8000-' || lpad(n::text, 12, '0'), '' FROM tenants t, generate_series(0, $1::int - 1) n WHERE t.slug = 'acme'`,
		`INSERT INTO tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_rel) SELECT t.id, 'tenant', t.id::text, 'role.auditor', 'user', '00000000-0000-7000-8000-' || lpad(n::text, 12, '0'), '' FROM tenants t, generate_series(0, $1::int / 10 - 1) n WHERE t.slug = 'acme'`,
		`INSERT INTO sessions (tenant_id, hash, user_id, amr, aal, idle_seconds, expires_at, last_seen_at) SELECT t.id, sha256(('s' || n)::bytea), ('00000000-0000-7000-8000-' || lpad((n % $1)::text, 12, '0'))::uuid, '{pwd}', 1, 86400, now() + interval '8 hours', now() - make_interval(secs => n % 80000) FROM tenants t, generate_series(0, $1::int * 5 - 1) n WHERE t.slug = 'acme'`,
		// Three million entries one by one into these take ten minutes, and all at once some seconds.
		`DROP INDEX audit_events_tenant_id_target_id_idx, audit_events_tenant_id_actor_id_idx`,
		`INSERT INTO audit_events (tenant_id, id, at, type, actor, target, outcome, data, seal) SELECT t.id, uuidv7(make_interval(secs => -2.5 * (3000000 - n))), now() - make_interval(secs => 2.5 * (3000000 - n)), CASE n % 10 WHEN 0 THEN 'login.failed' WHEN 1 THEN 'user.updated' ELSE 'login.succeeded' END, x, CASE n % 10 WHEN 1 THEN 'user:00000000-0000-7000-8000-' || lpad((n % 70000)::text, 12, '0') ELSE x END, 'ok', '{}', n
			FROM tenants t, generate_series(1, 3000000 + 0 * $1::int) n, LATERAL (SELECT 'user:00000000-0000-7000-8000-' || lpad((n % 50000)::text, 12, '0')) u(x) WHERE t.slug = 'acme'`,
		`CREATE INDEX audit_events_tenant_id_target_id_idx ON audit_events (tenant_id, target, id)`,
		`CREATE INDEX audit_events_tenant_id_actor_id_idx ON audit_events (tenant_id, actor, id) WHERE actor <> target`,
		`INSERT INTO audit_personal (tenant_id, event_id, user_id, salt, data) SELECT tenant_id, id, NULL, '', '{"ip": "192.0.2.1", "request_id": "x"}' FROM audit_events WHERE $1::int > 0 ON CONFLICT DO NOTHING`,
		`INSERT INTO decision_log (tenant_id, at, client_id, principal, action, object, result, reason, revision) SELECT t.id, now() - make_interval(secs => 2 * n), '', '00000000-0000-7000-8000-' || lpad((n % 50000)::text, 12, '0'), 'read', 'docs.document:' || n % 1000, CASE WHEN n % 3 = 0 THEN 'deny' ELSE 'allow' END, '', 1 FROM tenants t, generate_series(1, 1000000 + 0 * $1::int) n WHERE t.slug = 'acme'`,
		`INSERT INTO outbox (tenant_id, kind, target, payload, created_at, done_at, attempts, error) SELECT t.id, 'webhook', 'x' || n % 5, jsonb_build_object('type', 'user.updated', 'data', repeat('x', 400)), x.at, x.at, 1, CASE WHEN n % 1000 = 0 THEN 'no' ELSE '' END
			FROM tenants t, generate_series(1, 300000) n, LATERAL (SELECT now() - n * interval '8 seconds') x(at) WHERE t.slug = 'acme'`,
	} {
		args := []any{people}
		if !strings.Contains(q, "$1") {
			args = nil
		}
		if _, err := c.Exec(t.Context(), q, args...); err != nil {
			t.Fatal(err, "\n", q)
		}
	}
	if _, err := c.Exec(t.Context(), `ANALYZE`); err != nil {
		t.Fatal(err)
	}
	olga.http.Timeout = time.Minute
	const busy, quiet, group = "00000000-0000-7000-8000-000000000001", "00000000-0000-7000-8000-000000099999", "00000000-0000-7000-9000-000000000001"
	for _, path := range []string{
		"overview", "overview?days=90", "status", "sessions", "users", "users?search=person+77777", "users?search=nobody-of-that-name", "users?status=suspended", "groups", "groups?search=g1999",
		"users/" + busy, "users/" + busy + "/access", "users/" + quiet + "/access", "users/" + quiet + "/sessions", "groups/" + group + "/members",
		"audit", "audit?type=login.failed", "audit?type=nothing.", "audit?actor=user:" + busy, "audit?actor=user:" + quiet, "audit?target=user:" + quiet, "audit?request=none", "audit?type=user.updated&target=user:" + busy,
		"applications/docs/decisions", "applications/docs/decisions?result=deny", "applications/docs/decisions?result=indeterminate", "applications/docs/decisions?principal=" + quiet,
		"applications/docs/objects?type=document", "graph?type=group&id=" + group, "graph?up=true&type=user&id=" + busy, "users/" + busy + "/factors", "deliveries", "me/places", "assignments", "requests", "reviews", "analysis", "roles", "me/activity",
	} {
		worst := time.Duration(0)
		code := 0
		for range 2 {
			at := time.Now()
			r, _ := http.NewRequest("GET", olga.origin+"/t/acme/api/v1/"+path, nil)
			r.Header.Set("X-Requested-With", "test")
			a, err := olga.http.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, a.Body)
			a.Body.Close()
			code = a.StatusCode
			worst = max(worst, time.Since(at))
		}
		t.Logf("%6d ms  %s", worst.Milliseconds(), path)
		if code != 200 || worst > 5*time.Second {
			t.Errorf("%s answers %d after %s", path, code, worst)
		}
	}
	// Every other change of the tenant waits for these.
	for _, x := range []struct {
		method, path string
		in           any
	}{
		{"PATCH", "users/" + busy, m{"name": "Somebody Else"}},
		{"PATCH", "users/" + quiet, m{"status": "suspended"}},
		{"DELETE", "users/" + busy, nil},
		{"POST", "users", m{"username": "newcomer"}},
		{"DELETE", "groups/" + group, nil},
		{"POST", "applications/docs/versions", m{"policies": docsPolicies, "model": json.RawMessage(docsModel)}},
		{"POST", "applications/docs/versions/2/submit", nil},
		{"GET", "applications/docs/versions/2/impact", nil},
		{"POST", "applications/docs/versions/2/activate", nil},
		{"PATCH", "tenant", m{"name": "Acme Ltd"}},
		{"DELETE", "applications/docs", nil},
		{"DELETE", "sessions", nil},
	} {
		at := time.Now()
		olga.do("acme", x.method, "/api/v1/"+x.path, x.in, nil)
		took := time.Since(at)
		t.Logf("%6d ms  %s %s", took.Milliseconds(), x.method, x.path)
		if took > 5*time.Second && x.path != "sessions" || took > 40*time.Second { // it ends half a million
			t.Errorf("%s %s takes %s", x.method, x.path, took)
		}
	}
}

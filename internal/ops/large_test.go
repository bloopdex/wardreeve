package ops

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/jackc/pgx/v5"
)

// The hourly work for 50,000 people, each with a token, four sessions and four grants. What has to look at everybody must
// not read a whole table for each of them: it would end at the statement timeout, each hour again, and never be done.
// WARDREEVE_TEST_LOAD=1 switches it on.
func TestLargeHousekeeping(t *testing.T) {
	if os.Getenv("WARDREEVE_TEST_LOAD") == "" {
		t.Skip("WARDREEVE_TEST_LOAD is not set")
	}
	f := setup(t)
	id := f.tenant("acme", "").ID
	var name string
	f.in(id, func(tx *db.Tx) error { return tx.QueryRow(f.ctx, `SELECT current_database()`).Scan(&name) })
	c, err := pgx.Connect(f.ctx, testkit.URL(name))
	f.ok(err)
	defer c.Close(f.ctx)
	where := strings.NewReplacer("{user}", `('00000000-0000-7000-8000-' || lpad((n % 50000)::text, 12, '0'))::uuid`, "{grant}", `('00000000-0000-7000-9000-' || lpad(n::text, 12, '0'))::uuid`, "{session}", `('00000000-0000-7000-a000-' || lpad(n::text, 12, '0'))::uuid`)
	for _, q := range []string{
		`INSERT INTO applications (tenant_id, slug, name, audience) VALUES ($1, 'x', 'X', 'https://x.test')`,
		`INSERT INTO clients (tenant_id, id, app_id, settings, created_at) SELECT $1, CASE WHEN n % 2 = 0 THEN 'https://c' || n ELSE 'c' || n END, (SELECT id FROM applications WHERE tenant_id = $1 AND slug = 'x'), '{}', now() - interval '3 days' FROM generate_series(0, 4999) n`,
		`INSERT INTO users (tenant_id, id, username, username_key, name, last_login_at, created_at) SELECT $1, {user}, 'u' || n, 'u' || n, 'P', now() - make_interval(days => n % 200), now() - interval '300 days' FROM generate_series(0, 49999) n`,
		`INSERT INTO sessions (tenant_id, id, hash, user_id, amr, aal, idle_seconds, expires_at, last_seen_at) SELECT $1, {session}, sha256(('s' || n)::bytea), {user}, '{pwd}', 1, 86400, now() + make_interval(days => 5 - n % 60), now() - make_interval(days => n % 60) FROM generate_series(0, 199999) n`,
		`INSERT INTO grants (tenant_id, id, client_id, user_id, session_id, scopes, offline, auth_time, aal, amr, expires_at) SELECT $1, {grant}, 'c' || (n % 2500) * 2 + 1, {user}, {session}, '{}', n % 2 = 0, now(), 1, '{}', now() + make_interval(days => 60 - n % 100) FROM generate_series(0, 199999) n`,
		`INSERT INTO refresh_tokens (tenant_id, hash, grant_id, created_at, expires_at) SELECT $1, sha256(('r' || n)::bytea), {grant}, now() - make_interval(days => n % 100), now() + make_interval(days => 30 - n % 60) FROM generate_series(0, 199999) n`,
		`INSERT INTO consents (tenant_id, user_id, client_id, scopes) SELECT $1, {user}, 'c' || (n % 2500) * 2 + 1, '{}' FROM generate_series(0, 49999) n`,
		`INSERT INTO api_tokens (tenant_id, hash, user_id, name, scopes, expires_at, created_at) SELECT $1, sha256(n::text::bytea), {user}, 'T' || n, '{}', now() + make_interval(days => n % 365), now() - interval '40 days' FROM generate_series(1, 50000) n`,
		`INSERT INTO marks (tenant_id, name) SELECT $1, 'expiring:' || id FROM api_tokens`,
	} {
		if _, err := c.Exec(f.ctx, where.Replace(q), id); err != nil {
			t.Fatal(err, "\n", q)
		}
	}
	_, err = c.Exec(f.ctx, `ANALYZE`)
	f.ok(err)
	ten := tenant.Tenant{ID: id, Slug: "acme", Name: "Acme"}
	ten.Settings.Lifecycle.InactiveDays = 90
	for name, work := range map[string]func() error{
		"remind":  func() error { return f.d.InTenant(f.ctx, id, func(tx *db.Tx) error { return f.Remind(f.ctx, tx) }) },
		"unused":  func() error { return f.Unused(f.ctx, ten) },
		"cleanup": func() error { return Cleanup(f.ctx, f.d, ten) },
	} {
		at := time.Now()
		err := work()
		took := time.Since(at)
		t.Logf("%6d ms  %s", took.Milliseconds(), name)
		if err != nil || took > 15*time.Second {
			t.Errorf("%s takes %s: %v", name, took, err)
		}
	}
}

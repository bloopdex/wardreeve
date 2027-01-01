package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Every published version is installed as an operator would, used, and replaced by this one. What people
// and applications had before still works, and an old server goes on until it is stopped.
// WARDREEVE_TEST_RELEASES names a directory with the old programs, each named after its version.
func TestUpgrade(t *testing.T) {
	dir := os.Getenv("WARDREEVE_TEST_RELEASES")
	if dir == "" || os.Getenv("WARDREEVE_TEST_DATABASE_URL") == "" {
		if os.Getenv("WARDREEVE_TEST_REQUIRE_RELEASES") != "" {
			t.Fatal("WARDREEVE_TEST_RELEASES is not set")
		}
		t.Skip("WARDREEVE_TEST_RELEASES or WARDREEVE_TEST_DATABASE_URL is not set")
	}
	old, _ := filepath.Glob(filepath.Join(dir, "1.*"))
	if len(old) == 0 {
		t.Fatal("no old versions in ", dir)
	}
	now := build(t, ".")
	for _, exe := range old {
		t.Run(strings.TrimSuffix(filepath.Base(exe), ".exe"), func(t *testing.T) { upgrade(t, exe, now) })
	}
}

func upgrade(t *testing.T, before, after string) {
	// Two logins, as in production: one owns the tables, the server's can only use them.
	admin, err := pgx.Connect(t.Context(), os.Getenv("WARDREEVE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	name := "upgrade_" + uuid.NewString()[:8]
	t.Cleanup(func() {
		for _, q := range []string{"DROP DATABASE IF EXISTS %s WITH (FORCE)", "DROP ROLE IF EXISTS %s_app", "DROP ROLE IF EXISTS %s_owner"} {
			if _, err := admin.Exec(context.Background(), fmt.Sprintf(q, name)); err != nil {
				t.Error(err)
			}
		}
		admin.Close(context.Background())
	})
	for _, q := range []string{"CREATE ROLE %s_owner LOGIN CREATEROLE PASSWORD 'x'", "CREATE ROLE %s_app LOGIN PASSWORD 'x'", "CREATE DATABASE %[1]s OWNER %[1]s_owner",
		// The roles of the tables are shared by the whole server; another test may have made them.
		"DO $$ BEGIN CREATE ROLE aegis_runtime NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$",
		"DO $$ BEGIN CREATE ROLE wardreeve_runtime NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$",
		"GRANT aegis_runtime, wardreeve_runtime TO %s_owner WITH ADMIN OPTION"} {
		if strings.Contains(q, "%") {
			q = fmt.Sprintf(q, name)
		}
		if _, err := admin.Exec(t.Context(), q); err != nil {
			t.Fatal(q, err)
		}
	}
	login := func(role string) string {
		u, _ := url.Parse(os.Getenv("WARDREEVE_TEST_DATABASE_URL"))
		u.User, u.Path = url.UserPassword(name+"_"+role, "x"), "/"+name
		return u.String()
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	files, cert := t.TempDir(), selfSigned(t)
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	write(t, files, "crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})))
	write(t, files, "key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})))
	i := &installation{T: t, host: fmt.Sprintf("localhost:%d", port), ctx: t.Context()}
	i.origin = "https://" + i.host
	settings := map[string]string{"DATABASE_URL": login("app"), "OWNER_DATABASE_URL": login("owner"), "MASTER_KEYS": secret.NewKey(), "PUBLIC_URL": i.origin,
		"LISTEN": fmt.Sprintf("127.0.0.1:%d", port), "TLS_CERT": filepath.Join(files, "crt"), "TLS_KEY": filepath.Join(files, "key")}
	command := func(exe, prefix string, args ...string) *exec.Cmd {
		c := exec.Command(exe, args...)
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "WARDREEVE_") && !strings.HasPrefix(kv, "AEGIS_") {
				c.Env = append(c.Env, kv)
			}
		}
		for k, v := range settings {
			c.Env = append(c.Env, prefix+k+"="+v)
		}
		return c
	}
	do := func(exe, prefix string, args ...string) string {
		t.Helper()
		out, err := command(exe, prefix, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	serve := func(exe, prefix string) (stop func()) {
		t.Helper()
		c, log := command(exe, prefix, "serve"), new(bytes.Buffer)
		c.Stdout, c.Stderr = log, log
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		done := false
		stop = func() {
			if !done {
				done = true
				c.Process.Kill()
				c.Wait()
			}
		}
		t.Cleanup(func() {
			stop()
			if t.Failed() {
				t.Log(log)
			}
		})
		for range 200 {
			if conn, err := tls.Dial("tcp", i.host, &tls.Config{InsecureSkipVerify: true}); err == nil {
				conn.Close()
				return stop
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("the server does not answer")
		return
	}

	// The old version is set up and used.
	oldPrefix, had := "WARDREEVE_", regexp.MustCompile(`was [1-9]`)
	if strings.TrimSuffix(filepath.Base(before), ".exe") == "1.0.0-beta.1" { // it had another name
		oldPrefix, had = "AEGIS_", regexp.MustCompile(`(?s)was 1.*rename these settings|rename these settings.*was 1`)
	}
	invitation := ""
	for _, l := range links.FindAllString(do(before, oldPrefix, "setup", "--owner", "olga", "--tenant", "acme"), -1) {
		if strings.Contains(l, "/t/acme/") && strings.Contains(l, "token=") {
			invitation = l
		}
	}
	stop := serve(before, oldPrefix)
	olga := i.person()
	olga.accept(invitation).sees("Keep your recovery codes")
	olga.open(attr(regexp.MustCompile(`<a class="button[^>]*>`).FindString(olga.page), "href"))
	olga.passkey().lands("/t/acme/console/")
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "docs", "name": "Documents"}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions", m{"model": json.RawMessage(docsModel), "policies": docsPolicies}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/submit", nil, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/activate", nil, nil)
	var ulf struct{ ID string }
	olga.do("acme", "POST", "/api/v1/users", m{"username": "ulf"}, &ulf)
	viewer, err := authz.ParseTuple("docs.document:1#viewer@user:" + ulf.ID)
	if err != nil {
		t.Fatal(err)
	}
	olga.do("acme", "POST", "/api/v1/applications/docs/relations", m{"add": []authz.Tuple{viewer}}, nil)
	olga.do("acme", "POST", "/api/v1/me/tokens", m{"name": "script", "scopes": []string{"admin"}, "days": 7}, nil)
	works := func(when string) {
		t.Helper()
		for action, want := range map[string]bool{"read": true, "write": false} {
			var a struct {
				Decisions []struct{ Allowed bool }
			}
			olga.do("acme", "POST", "/api/v1/check", m{"requests": []m{{"principal": ulf.ID, "action": action, "resource": m{"type": "docs.document", "id": "1"}}}}, &a)
			if len(a.Decisions) != 1 || a.Decisions[0].Allowed != want {
				t.Errorf("%s: %s: %+v", when, action, a)
			}
		}
	}
	works("before")

	inside := *admin.Config()
	inside.Database = name
	look, err := pgx.ConnectConfig(t.Context(), &inside)
	if err != nil {
		t.Fatal(err)
	}
	defer look.Close(context.Background())
	// rows is how much there is of everything.
	rows := func() map[string]int {
		t.Helper()
		out := map[string]int{}
		r, _ := look.Query(t.Context(), `SELECT relname, (xpath('/row/n/text()', query_to_xml('SELECT count(*) AS n FROM public.' || quote_ident(relname), false, true, '')))[1]::text::int
			FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace`)
		var table string
		var n int
		if _, err := pgx.ForEachRow(r, []any{&table, &n}, func() error { out[table] = n; return nil }); err != nil {
			t.Fatal(err)
		}
		return out
	}
	// Three people who only used an application for the last two days, where 12 hours without use end a session.
	// One whose client changes its refresh tokens, which shows the use; one whose client keeps them, which does not; one who used nothing.
	for _, q := range []string{
		`INSERT INTO clients (tenant_id, id, app_id, settings) SELECT tenant_id, x.id, a.id, x.settings::jsonb FROM applications a, (VALUES ('changes', '{}'), ('keeps', '{"keep_refresh": true}')) x(id, settings) WHERE a.slug = 'docs'`,
		`INSERT INTO sessions (tenant_id, hash, user_id, amr, aal, last_seen_at, idle_seconds, expires_at, user_agent)
			SELECT s.tenant_id, x.name::bytea, s.user_id, s.amr, s.aal, now() - interval '2 days', 43200, now() + interval '5 days', x.name FROM (SELECT * FROM sessions LIMIT 1) s, (VALUES ('changes'), ('keeps'), ('nothing')) x(name)`,
		`INSERT INTO grants (tenant_id, client_id, user_id, session_id, scopes, auth_time, aal, amr, expires_at)
			SELECT tenant_id, user_agent, user_id, id, '{openid}', now(), 1, '{pwd}', now() + interval '5 days' FROM sessions WHERE user_agent IN ('changes', 'keeps')`,
		`INSERT INTO refresh_tokens (tenant_id, hash, grant_id, created_at, expires_at)
			SELECT tenant_id, client_id::bytea, id, now() - CASE client_id WHEN 'keeps' THEN interval '2 days' ELSE interval '1 hour' END, now() + interval '5 days' FROM grants WHERE client_id IN ('changes', 'keeps')`} {
		if _, err := look.Exec(t.Context(), q); err != nil {
			t.Fatal(q, err)
		}
	}
	had0 := rows()
	unfair := had0["schema_migrations"] < 4 // the change that ends unused sessions is still to come
	if _, changes, _ := db.Version(t.Context(), login("owner")); had0["schema_migrations"] < changes {
		// The new program says what is missing, and does nothing with tables that are not its own.
		if out, err := command(after, "WARDREEVE_", "serve").CombinedOutput(); err == nil || !bytes.Contains(out, []byte("run `wardreeve migrate`")) {
			t.Errorf("the new server on the old tables: %v %s", err, out)
		}
		// Something else uses the tables: the change gives up soon, instead of making everybody wait behind it.
		tx, err := look.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		mode := "ACCESS SHARE" // as pg_dump does
		if had0["schema_migrations"] >= 4 {
			mode = "ROW EXCLUSIVE" // as every writer does: change 5 only adds tables, which waits for nobody who reads
		}
		if _, err := tx.Exec(t.Context(), "LOCK TABLE tenants, passwords IN "+mode+" MODE"); err != nil {
			t.Fatal(err)
		}
		if out, err := command(after, "WARDREEVE_", "migrate").CombinedOutput(); err == nil || !bytes.Contains(out, []byte("Nothing was changed")) {
			t.Errorf("a change of tables in use: %v %s", err, out)
		}
		// The program is killed in the middle.
		c := command(after, "WARDREEVE_", "migrate")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		for n, waits := 0, false; !waits; n++ {
			if n > 200 {
				t.Fatal("the change does not begin")
			}
			time.Sleep(20 * time.Millisecond)
			if err := admin.QueryRow(t.Context(), "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = $1 AND usename = $2 AND wait_event_type = 'Lock')", name, name+"_owner").Scan(&waits); err != nil {
				t.Fatal(err)
			}
		}
		c.Process.Kill()
		c.Wait()
		if err := tx.Rollback(t.Context()); err != nil {
			t.Fatal(err)
		}
		if have, _, err := db.Version(t.Context(), login("owner")); err != nil || have != had0["schema_migrations"] {
			t.Errorf("after a change that was cut off the tables are version %d: %v", have, err)
		}
		works("after a change that was cut off")
	}

	// The tables are brought up while the old server runs, with the settings under their old names.
	migrated := do(after, oldPrefix, "migrate")
	if !had.MatchString(migrated) {
		t.Error(migrated)
	}
	works("old server, new tables")
	var on string
	if err := look.QueryRow(t.Context(), "SELECT coalesce(string_agg(user_agent, ' ' ORDER BY user_agent), '') FROM sessions WHERE user_agent IN ('changes', 'keeps', 'nothing') AND revoked_at IS NULL").Scan(&on); err != nil || unfair && on != "changes keeps" {
		t.Errorf("still signed in: %q %v", on, err)
	}
	for table, n := range rows() {
		if n < had0[table] {
			t.Errorf("%s had %d rows and has %d", table, had0[table], n)
		}
		delete(had0, table)
	}
	if len(had0) > 0 {
		t.Error("tables are gone: ", had0)
	}
	stop()
	serve(after, "WARDREEVE_")
	works("after") // with the session from before
	var draft struct{ Version int }
	if olga.do("acme", "POST", "/api/v1/applications/docs/versions", m{"model": json.RawMessage(docsModel), "policies": docsPolicies}, &draft); draft.Version != 2 {
		t.Error("the next draft has the number", draft.Version)
	}
	fresh := i.person()
	fresh.key = olga.key
	fresh.open("/t/acme/login").passkey().lands("/t/acme/console/")
	var tokens struct{ Items []struct{ Name string } }
	fresh.do("acme", "GET", "/api/v1/me/tokens", nil, &tokens)
	if len(tokens.Items) != 1 {
		t.Error("tokens:", tokens)
	}
	for _, args := range [][]string{{"doctor"}, {"audit", "verify", "acme"}, {"rekey"}} {
		do(after, "WARDREEVE_", args...)
	}
	same := regexp.MustCompile(`version (\d+), was (\d+)`).FindStringSubmatch(migrated)
	if out, err := command(before, oldPrefix, "doctor").CombinedOutput(); (err == nil) != (same != nil && same[1] == same[2]) {
		t.Errorf("the old version on the new tables, which it must refuse unless they are its own: %v %s", err, out)
	}
}

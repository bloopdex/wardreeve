package db_test

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ctx = context.Background()

func TestMain(m *testing.M) { m.Run(); testkit.DropTemplate() }

// TN-01: tenant_id is part of every primary key, unique constraint and foreign key.
func TestTenantInEveryKey(t *testing.T) {
	c, err := pgx.Connect(ctx, testkit.Database(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	bad, err := db.Column[string](ctx, c, `
		SELECT c.conrelid::regclass || '.' || c.conname FROM pg_constraint c
		WHERE c.connamespace = 'public'::regnamespace AND c.contype IN ('p','u','f')
		  AND c.conrelid::regclass::text NOT IN ('tenants','schema_migrations')
		  AND NOT EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.conrelid AND a.attnum = ANY(c.conkey) AND a.attname = 'tenant_id')
		UNION ALL
		SELECT c.oid::regclass || ' lacks forced row security' FROM pg_class c
		WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace AND c.relname <> 'schema_migrations' AND NOT (c.relrowsecurity AND c.relforcerowsecurity)
		UNION ALL
		SELECT i.indexrelid::regclass::text FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid
		WHERE i.indisunique AND c.relnamespace = 'public'::regnamespace AND c.relname NOT IN ('tenants','schema_migrations','tenant_domains')
		  AND NOT EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attnum = ANY(i.indkey) AND a.attname = 'tenant_id')`)
	if err != nil || len(bad) > 0 {
		t.Fatalf("%v %v", err, bad)
	}
}

// A server whose connections are all in use is busy and not broken: taken out, it would leave its work to the others.
func TestAnswersWhenBusy(t *testing.T) {
	d := testkit.Open(t)
	var all []*pgxpool.Conn
	for range d.Pool.Config().MaxConns {
		c, err := d.Pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, c)
	}
	if err := d.Answers(ctx); err != nil {
		t.Error(err)
	}
	for _, c := range all {
		c.Release()
	}
	soon, cancel := context.WithCancel(ctx)
	cancel()
	if d.Answers(soon) == nil {
		t.Error("an answer without a database")
	}
}

// A database that restarted has closed every connection that was waiting for work. However many there are, nobody notices.
func TestAllConnectionsAreGone(t *testing.T) {
	u, err := url.Parse(testkit.Database(t))
	if err != nil {
		t.Fatal(err)
	}
	const n = 12
	q := u.Query()
	q.Set("pool_max_conns", strconv.Itoa(n))
	u.RawQuery = q.Encode()
	d, err := db.Open(ctx, u.String(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Pool.Close()
	a := testkit.Tenant(t, d, "aa")
	var all []*pgxpool.Conn
	for range n {
		c, err := d.Pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, c)
	}
	for _, c := range all {
		c.Release()
	}
	c, err := pgx.Connect(ctx, testkit.URL("postgres"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	if tag, err := c.Exec(ctx, `SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE datname = $1`, d.Pool.Config().ConnConfig.Database); err != nil || tag.RowsAffected() < n {
		t.Fatal(tag, err)
	}
	if err := d.InTenant(ctx, a, func(*db.Tx) error { return nil }); err != nil {
		t.Error(err)
	}
}

// With more work than connections, what waits too long is refused, and the rest goes on.
func TestTooMuchWork(t *testing.T) {
	d := testkit.Open(t)
	a := testkit.Tenant(t, d, "aa")
	for range d.Pool.Config().MaxConns {
		c, err := d.Pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Release()
	}
	nothing := func(*db.Tx) error { return nil }
	start := time.Now()
	if err := d.InTenant(ctx, a, nothing); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 7*time.Second {
		t.Fatalf("%v after %s", err, time.Since(start))
	}
}

// A tenant that keeps everything busy cannot keep the others out.
func TestOneTenantLeavesRoom(t *testing.T) {
	d := testkit.Open(t)
	busy, quiet := testkit.Tenant(t, d, "aa"), testkit.Tenant(t, d, "bb")
	hold, inside := make(chan struct{}), make(chan struct{}, 100)
	var wg sync.WaitGroup
	refused := make(chan error, 100)
	for range 3 * d.Pool.Config().MaxConns {
		wg.Go(func() {
			if err := d.InTenant(ctx, busy, func(*db.Tx) error { inside <- struct{}{}; <-hold; return nil }); err != nil {
				refused <- err
			}
		})
	}
	<-inside
	time.Sleep(200 * time.Millisecond) // the others take what they can get
	start := time.Now()
	if err := d.InTenant(ctx, quiet, func(*db.Tx) error { return nil }); err != nil || time.Since(start) > time.Second {
		t.Errorf("the quiet tenant: %v after %s", err, time.Since(start))
	}
	if err := <-refused; !errors.Is(err, context.DeadlineExceeded) { // not kept waiting forever either
		t.Error(err)
	}
	close(hold)
	wg.Wait()
}

// TN-03: without a tenant nothing is visible; with one, only its own rows; writes to another tenant fail.
func TestRowSecurity(t *testing.T) {
	d := testkit.Open(t)
	a, b := testkit.Tenant(t, d, "aa"), testkit.Tenant(t, d, "bb")
	add := func(tx *db.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO groups (tenant_id, name, name_key) VALUES ($1,'g','g')`, tx.Tenant)
		return err
	}
	if err := d.InTenant(ctx, a, add); err != nil {
		t.Fatal(err)
	}
	count := func(q db.Querier) int {
		n, err := db.Column[int](ctx, q, `SELECT count(*)::int FROM groups`)
		if err != nil {
			t.Fatal(err)
		}
		return n[0]
	}
	if n := count(d.Pool); n != 0 {
		t.Fatalf("no tenant set: %d rows visible", n)
	}
	d.InTenant(ctx, b, func(tx *db.Tx) error {
		if n := count(tx); n != 0 {
			t.Errorf("tenant b sees %d rows of a", n)
		}
		return nil
	})
	err := d.InTenant(ctx, b, func(tx *db.Tx) error { tx.Tenant = a; return add(tx) })
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("cross-tenant write: %v", err)
	}
	d.InPlatform(ctx, func(tx pgx.Tx) error {
		if n := count(tx); n != 0 {
			t.Errorf("platform mode sees %d group rows", n)
		}
		return nil
	})
}

func TestOpenRefusesPrivilegedRole(t *testing.T) {
	if _, err := db.Open(ctx, testkit.Database(t), false); err == nil || !strings.Contains(err.Error(), "wardreeve_runtime") {
		t.Fatalf("got %v", err)
	}
}

func TestMigrateTwice(t *testing.T) {
	from, to, err := db.Migrate(ctx, testkit.Database(t))
	if err != nil || from != to || to == 0 {
		t.Fatal(from, to, err)
	}
}

// Policy versions are immutable once they leave the draft state; audit rows are append-only.
func TestAppendOnly(t *testing.T) {
	d := testkit.Open(t)
	a := testkit.Tenant(t, d, "aa")
	err := d.InTenant(ctx, a, func(tx *db.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO audit_events (tenant_id, type, actor, target, outcome, data) VALUES ($1,'x','s','t','ok','{}')`, a)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{`UPDATE audit_events SET type = 'y'`, `TRUNCATE audit_events`, `UPDATE audit_events SET seal = 1, pos = 0; UPDATE audit_events SET seal = 2`} {
		if err := d.InTenant(ctx, a, func(tx *db.Tx) error {
			for _, s := range strings.Split(sql, ";") {
				if _, err := tx.Exec(ctx, s); err != nil {
					return err
				}
			}
			return nil
		}); err == nil {
			t.Errorf("%s was allowed", sql)
		}
	}
	// Row-level security leaves out what may not be deleted, here everything; audit.TestShorten has the rest.
	if err := d.InTenant(ctx, a, func(tx *db.Tx) error {
		c, err := tx.Exec(ctx, `DELETE FROM audit_events`)
		if c.RowsAffected() != 0 {
			t.Error("an event was deleted")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

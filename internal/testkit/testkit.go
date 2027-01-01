// Package testkit gives each test a migrated database on a real PostgreSQL server.
package testkit

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var template = sync.OnceValues(func() (string, error) {
	name := "wardreeve_tpl_" + uuid.NewString()[:8]
	if err := admin(func(c *pgx.Conn) error {
		_, err := c.Exec(context.Background(), "CREATE DATABASE "+name)
		return err
	}); err != nil {
		return "", err
	}
	_, _, err := db.Migrate(context.Background(), URL(name))
	return name, err
})

// URL returns the test server's address with another database name.
func URL(database string) string {
	u, _ := url.Parse(os.Getenv("WARDREEVE_TEST_DATABASE_URL"))
	u.Path = "/" + database
	return u.String()
}

func admin(fn func(*pgx.Conn) error) error {
	c, err := pgx.Connect(context.Background(), os.Getenv("WARDREEVE_TEST_DATABASE_URL"))
	if err != nil {
		return err
	}
	defer c.Close(context.Background())
	return fn(c)
}

// Database creates a fresh database from the migrated template and returns its owner URL.
func Database(t testing.TB) string {
	t.Helper()
	if os.Getenv("WARDREEVE_TEST_DATABASE_URL") == "" {
		if os.Getenv("WARDREEVE_TEST_REQUIRE_POSTGRES") != "" {
			t.Fatal("WARDREEVE_TEST_DATABASE_URL is not set")
		}
		t.Skip("WARDREEVE_TEST_DATABASE_URL is not set")
	}
	tpl, err := template()
	if err != nil {
		t.Fatal(err)
	}
	name := "wardreeve_t_" + uuid.NewString()[:13]
	if err := admin(func(c *pgx.Conn) error {
		_, err := c.Exec(context.Background(), fmt.Sprintf("CREATE DATABASE %q TEMPLATE %s", name, tpl))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin(func(c *pgx.Conn) error {
			_, err := c.Exec(context.Background(), fmt.Sprintf("DROP DATABASE IF EXISTS %q WITH (FORCE)", name))
			return err
		})
	})
	return URL(name)
}

// DropTemplate is called from TestMain of packages that used Database.
func DropTemplate() {
	if name, err := template(); err == nil && os.Getenv("WARDREEVE_TEST_DATABASE_URL") != "" {
		admin(func(c *pgx.Conn) error {
			_, err := c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
			return err
		})
	}
}

// Open returns a database opened with the runtime role. It has as many connections on every machine: by itself the pool goes
// by the number of processors, and what waits for what would depend on that.
func Open(t testing.TB) *db.DB {
	t.Helper()
	u, err := url.Parse(Database(t))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("pool_max_conns", "8")
	u.RawQuery = q.Encode()
	d, err := db.Open(context.Background(), u.String(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Pool.Close)
	return d
}

// Tenant inserts a bare tenant.
func Tenant(t testing.TB, d *db.DB, slug string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := d.InPlatform(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `INSERT INTO tenants (slug, name) VALUES ($1,$1) RETURNING id`, slug).Scan(&id)
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// Waiting returns when n sessions of the database wait for a lock, which the caller holds. Without it a test would sleep,
// and prove nothing on a day when the machine is busy.
func Waiting(t testing.TB, d *db.DB, n int) {
	t.Helper()
	err := admin(func(c *pgx.Conn) error {
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			have := 0
			if err := c.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND wait_event_type = 'Lock'`, d.Pool.Config().ConnConfig.Database).Scan(&have); err != nil || have >= n {
				return err
			}
			if time.Now().After(end) {
				return fmt.Errorf("%d wait for a lock, and not %d", have, n)
			}
		}
	})
	if err != nil {
		t.Error(err)
	}
}

// EXP-03 (research only): which guarantees does each database actually give the identity core?
// Needs throwaway servers on 127.0.0.1:55501-55504 (PostgreSQL, MySQL, MariaDB, CockroachDB). SQLite runs in process.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

type DB struct {
	name, kind string
	*sql.DB
}

var ctx = context.Background()

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// q rewrites ? to $n for the PostgreSQL wire protocol.
func (d DB) q(s string) string {
	if d.kind != "pg" {
		return s
	}
	for i := 1; strings.Contains(s, "?"); i++ {
		s = strings.Replace(s, "?", fmt.Sprintf("$%d", i), 1)
	}
	return s
}
func (d DB) must(s string, a ...any) { must(d.ExecContext(ctx, d.q(s), a...)) }

type tx interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// inTx runs f on one connection; iso "" keeps the engine default.
func (d DB) inTx(iso string, f func(tx) error) error {
	c, err := d.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	begin := "BEGIN"
	if d.kind == "sqlite" && iso == "immediate" {
		begin = "BEGIN IMMEDIATE"
	}
	if iso == "serializable" {
		if d.kind == "my" {
			if _, err := c.ExecContext(ctx, "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE"); err != nil {
				return err
			}
		} else if d.kind == "pg" {
			begin = "BEGIN ISOLATION LEVEL SERIALIZABLE"
		}
	}
	if _, err := c.ExecContext(ctx, begin); err != nil {
		return err
	}
	if err := f(c); err != nil {
		_, _ = c.ExecContext(ctx, "ROLLBACK")
		return err
	}
	if _, err := c.ExecContext(ctx, "COMMIT"); err != nil {
		_, _ = c.ExecContext(ctx, "ROLLBACK")
		return err
	}
	return nil
}

func par(n int, f func(int)) {
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for i := range n {
		wg.Go(func() { <-gate; f(i) })
	}
	close(gate)
	wg.Wait()
}

func codeRace(d DB) string {
	const rounds, n = 40, 16
	d.must("CREATE TABLE codes (id INT PRIMARY KEY, used INT NOT NULL)")
	out := ""
	for _, mode := range []string{"read-then-write", "conditional UPDATE"} {
		double, worst := 0, 0
		for r := range rounds {
			id := r
			if mode != "read-then-write" {
				id += rounds
			}
			d.must("INSERT INTO codes VALUES (?, 0)", id)
			var wins atomic.Int32
			par(n, func(int) {
				err := d.inTx("", func(t tx) error {
					if mode == "read-then-write" {
						var used int
						if err := t.QueryRowContext(ctx, d.q("SELECT used FROM codes WHERE id=?"), id).Scan(&used); err != nil {
							return err
						}
						if used != 0 {
							return errors.New("used")
						}
						_, err := t.ExecContext(ctx, d.q("UPDATE codes SET used=1 WHERE id=?"), id)
						return err
					}
					res, err := t.ExecContext(ctx, d.q("UPDATE codes SET used=1 WHERE id=? AND used=0"), id)
					if err != nil {
						return err
					}
					if k, _ := res.RowsAffected(); k != 1 {
						return errors.New("used")
					}
					return nil
				})
				if err == nil {
					wins.Add(1)
				}
			})
			if wins.Load() > 1 {
				double++
			}
			worst = max(worst, int(wins.Load()))
		}
		out += fmt.Sprintf("%s: %d/%d rounds redeemed twice (worst %d); ", mode, double, rounds, worst)
	}
	return out
}

// Two administrators remove themselves at once; each first checks that another administrator remains.
func lastAdmin(d DB) string {
	const rounds = 30
	d.must("CREATE TABLE admins (org INT, id INT, active INT NOT NULL, PRIMARY KEY (org, id))")
	modes := []string{"", "serializable"}
	if d.kind == "sqlite" {
		modes = []string{"", "immediate"}
	}
	out := ""
	for mi, iso := range modes {
		zero, aborted := 0, 0
		for r := range rounds {
			org := mi*1000 + r
			d.must("INSERT INTO admins VALUES (?,0,1),(?,1,1)", org, org)
			var both sync.WaitGroup
			both.Add(2)
			var ab atomic.Int32
			par(2, func(i int) {
				once := sync.OnceFunc(both.Done)
				defer once()
				err := d.inTx(iso, func(t tx) error {
					var n int
					err := t.QueryRowContext(ctx, d.q("SELECT count(*) FROM admins WHERE org=? AND active=1"), org).Scan(&n)
					once()
					if err != nil {
						return err
					}
					if iso != "immediate" { // widen the race: both have read before either writes
						done := make(chan struct{})
						go func() { both.Wait(); close(done) }()
						select {
						case <-done:
						case <-time.After(300 * time.Millisecond):
						}
					}
					if n < 2 {
						return errors.New("last admin")
					}
					_, err = t.ExecContext(ctx, d.q("UPDATE admins SET active=0 WHERE org=? AND id=?"), org, i)
					return err
				})
				if err != nil && err.Error() != "last admin" {
					ab.Add(1)
				}
			})
			var left int
			_ = d.QueryRowContext(ctx, d.q("SELECT count(*) FROM admins WHERE org=? AND active=1"), org).Scan(&left)
			if left == 0 {
				zero++
			}
			aborted += int(ab.Load())
		}
		if iso == "" {
			iso = "default isolation"
		}
		out += fmt.Sprintf("%s: %d/%d orgs left with no admin, %d aborts; ", iso, zero, rounds, aborted)
	}
	return out
}

func collation(d DB) string {
	d.must("CREATE TABLE names (n VARCHAR(50) PRIMARY KEY)")
	d.must("INSERT INTO names VALUES ('admin')")
	out := []string{}
	for _, v := range []string{"Admin", "ádmin", "admin "} {
		if _, err := d.ExecContext(ctx, d.q("INSERT INTO names VALUES (?)"), v); err != nil {
			out = append(out, fmt.Sprintf("%q = \"admin\"", v))
		}
	}
	if len(out) == 0 {
		return "default column compares exactly"
	}
	return "default column treats " + strings.Join(out, ", ")
}

func changeFeed(d DB) string {
	auto := map[string]string{"pg": "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY", "my": "BIGINT AUTO_INCREMENT PRIMARY KEY", "sqlite": "INTEGER PRIMARY KEY AUTOINCREMENT"}[d.kind]
	d.must("CREATE TABLE feed (id " + auto + ", v INT)")
	if d.kind == "sqlite" {
		return "single writer: allocation order is commit order"
	}
	inserted, release := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		_ = d.inTx("", func(t tx) error {
			_, err := t.ExecContext(ctx, "INSERT INTO feed (v) VALUES (1)")
			close(inserted)
			<-release
			return err
		})
	})
	<-inserted
	d.must("INSERT INTO feed (v) VALUES (2)")
	var cursor int64
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	err := d.QueryRowContext(c, "SELECT max(id) FROM feed").Scan(&cursor)
	cancel()
	close(release)
	wg.Wait()
	if err != nil {
		return "reader blocked behind the open writer: " + err.Error()
	}
	var missed int
	_ = d.QueryRowContext(ctx, d.q("SELECT count(*) FROM feed WHERE id <= ? AND v = 1"), cursor).Scan(&missed)
	return fmt.Sprintf("reader tailing by sequence id skipped %d committed row(s)", missed)
}

func ddl(d DB) string {
	_ = d.inTx("", func(t tx) error {
		_, _ = t.ExecContext(ctx, "CREATE TABLE ddlprobe (a INT)")
		return errors.New("roll back")
	})
	if _, err := d.ExecContext(ctx, "SELECT * FROM ddlprobe"); err != nil {
		return "CREATE TABLE rolls back"
	}
	return "CREATE TABLE survives ROLLBACK"
}

func rls(d DB) string {
	if d.kind != "pg" {
		return "not available"
	}
	for _, s := range []string{
		"CREATE TABLE rls (tenant INT, v INT)", "INSERT INTO rls VALUES (1,1),(2,2)",
		"ALTER TABLE rls ENABLE ROW LEVEL SECURITY", "ALTER TABLE rls FORCE ROW LEVEL SECURITY",
		"CREATE POLICY p ON rls USING (tenant = nullif(current_setting('app.tenant', true), '')::int) WITH CHECK (tenant = nullif(current_setting('app.tenant', true), '')::int)",
		"DROP ROLE IF EXISTS aegis_app", "CREATE ROLE aegis_app", "GRANT ALL ON rls TO aegis_app",
	} {
		if _, err := d.ExecContext(ctx, s); err != nil {
			return "failed at: " + s + ": " + err.Error()
		}
	}
	defer d.ExecContext(ctx, "DROP OWNED BY aegis_app; DROP ROLE aegis_app")
	count := func(role bool, tenant string) string {
		c := must(d.Conn(ctx))
		defer c.Close()
		defer c.ExecContext(ctx, "RESET ROLE; RESET app.tenant")
		if role {
			must(c.ExecContext(ctx, "SET ROLE aegis_app"))
		}
		if tenant != "" {
			if _, err := c.ExecContext(ctx, "SET app.tenant = '"+tenant+"'"); err != nil {
				return err.Error()
			}
		}
		var n int
		if err := c.QueryRowContext(ctx, "SELECT count(*) FROM rls").Scan(&n); err != nil {
			return err.Error()
		}
		_, werr := c.ExecContext(ctx, "INSERT INTO rls VALUES (2, 9)")
		if werr == nil {
			_, _ = c.ExecContext(ctx, "DELETE FROM rls WHERE v = 9")
		}
		return fmt.Sprintf("sees %d/2 rows, cross-tenant insert refused=%v", n, werr != nil)
	}
	return "app role, no tenant set: " + count(true, "") + "; app role, tenant 1: " + count(true, "1") + "; superuser: " + count(false, "1")
}

// One authorization write = bump tenant revision + insert tuple + insert audit row, in one transaction.
func contention(d DB) string {
	d.must("CREATE TABLE rev (tenant INT PRIMARY KEY, n BIGINT NOT NULL)")
	d.must("CREATE TABLE tup (tenant INT, n BIGINT, v VARCHAR(80), PRIMARY KEY (tenant, n))")
	d.must("CREATE TABLE aud (tenant INT, n BIGINT, v VARCHAR(80), PRIMARY KEY (tenant, n))")
	for i := range 32 {
		d.must("INSERT INTO rev VALUES (?, 0)", i)
	}
	out := ""
	for _, tenants := range []int{1, 32} {
		var ok, failed atomic.Int64
		stop := time.Now().Add(5 * time.Second)
		par(32, func(w int) {
			for time.Now().Before(stop) {
				iso := ""
				if d.kind == "sqlite" {
					iso = "immediate"
				}
				err := d.inTx(iso, func(t tx) error {
					te := w % tenants
					if _, err := t.ExecContext(ctx, d.q("UPDATE rev SET n=n+1 WHERE tenant=?"), te); err != nil {
						return err
					}
					var n int64
					if err := t.QueryRowContext(ctx, d.q("SELECT n FROM rev WHERE tenant=?"), te).Scan(&n); err != nil {
						return err
					}
					for _, tb := range []string{"tup", "aud"} {
						if _, err := t.ExecContext(ctx, d.q("INSERT INTO "+tb+" VALUES (?,?,?)"), te, n, "doc:1#viewer@user:1"); err != nil {
							return err
						}
					}
					return nil
				})
				if err == nil {
					ok.Add(1)
				} else {
					failed.Add(1)
				}
			}
		})
		out += fmt.Sprintf("%d tenant(s): %d tx/s, %d failed; ", tenants, ok.Load()/5, failed.Load())
	}
	return out
}

func main() {
	tmp := must(os.MkdirTemp("", "exp03"))
	defer os.RemoveAll(tmp)
	open := func(name, kind, drv, admin, dsn string) DB {
		if admin != "" {
			a := must(sql.Open(drv, admin))
			_, _ = a.Exec("DROP DATABASE IF EXISTS exp03")
			must(a.Exec("CREATE DATABASE exp03"))
			a.Close()
		}
		d := DB{name, kind, must(sql.Open(drv, dsn))}
		d.SetMaxOpenConns(40)
		d.SetMaxIdleConns(40)
		return d
	}
	dbs := []DB{
		open("PostgreSQL 18.7", "pg", "pgx", "postgres://aegis@127.0.0.1:55501/postgres", "postgres://aegis@127.0.0.1:55501/exp03"),
		open("MySQL 8.4.13", "my", "mysql", "root@tcp(127.0.0.1:55502)/", "root@tcp(127.0.0.1:55502)/exp03"),
		open("MariaDB 11.8.10", "my", "mysql", "root@tcp(127.0.0.1:55503)/", "root@tcp(127.0.0.1:55503)/exp03"),
		open("CockroachDB 26.4.3 (1 node)", "pg", "pgx", "postgres://root@127.0.0.1:55504/defaultdb", "postgres://root@127.0.0.1:55504/exp03"),
		open("SQLite (modernc, WAL)", "sqlite", "sqlite", "", "file:"+filepath.ToSlash(filepath.Join(tmp, "x.db"))+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)"),
	}
	for _, d := range dbs {
		fmt.Println("==", d.name)
		for _, t := range []struct {
			n string
			f func(DB) string
		}{{"code race", codeRace}, {"last admin", lastAdmin}, {"collation", collation}, {"change feed", changeFeed}, {"DDL", ddl}, {"RLS", rls}, {"revision write", contention}} {
			fmt.Printf("  %-15s %s\n", t.n, t.f(d))
		}
		d.Close()
	}
}

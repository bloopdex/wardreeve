// EXP-02 (research only): is a relational tuple table fast enough for relationship checks, and which query strategy?
// ~1M tuples, 20 tenants. Same throwaway servers as EXP-03.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
func (d DB) q(s string) string {
	if d.kind != "pg" {
		return s
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// tuple: subject (optionally subject#member) has rel on object
type tuple struct {
	tenant               int
	obj, rel, subj, srel string
}

const tenants, users, groups, folders, docs = 20, 2000, 400, 2000, 12000

func build() []tuple {
	r := rand.New(rand.NewSource(20261229))
	var ts []tuple
	for t := range tenants {
		add := func(o, rel, s, sr string) { ts = append(ts, tuple{t, o, rel, s, sr}) }
		for g := 1; g < groups; g++ { // g is a member of a lower-numbered group: DAG, depth ~log n
			add(fmt.Sprint("group:", r.Intn(g)), "member", fmt.Sprint("group:", g), "member")
		}
		for u := range users {
			for _, g := range r.Perm(groups)[:8] {
				add(fmt.Sprint("group:", g), "member", fmt.Sprint("user:", u), "")
			}
		}
		for f := 1; f < folders; f++ {
			add(fmt.Sprint("folder:", f), "parent", fmt.Sprint("folder:", max(0, f-1-r.Intn(300))), "")
		}
		for f := range folders {
			add(fmt.Sprint("folder:", f), "viewer", fmt.Sprint("group:", r.Intn(groups)), "member")
		}
		for d := range docs {
			o := fmt.Sprint("doc:", d)
			add(o, "parent", fmt.Sprint("folder:", r.Intn(folders)), "")
			add(o, "viewer", fmt.Sprint("user:", r.Intn(users)), "")
		}
	}
	// pathological shapes in tenant 100
	p := func(o, rel, s, sr string) { ts = append(ts, tuple{100, o, rel, s, sr}) }
	p("group:c0", "member", "user:deep", "")
	for i := range 64 {
		p(fmt.Sprint("group:c", i+1), "member", fmt.Sprint("group:c", i), "member")
	}
	p("group:c0", "member", "group:c64", "member") // cycle
	p("doc:deep", "viewer", "group:c64", "member")
	for i := range 2000 {
		p(fmt.Sprint("group:w", i), "member", "user:wide", "")
	}
	p("doc:wide", "viewer", "group:w1999", "member")
	for i := range 100000 {
		p("group:big", "member", fmt.Sprint("user:m", i), "")
	}
	p("doc:big", "viewer", "group:big", "member")
	return ts
}

func load(d DB, ts []tuple) {
	coll := map[string]string{"pg": "", "my": " CHARACTER SET ascii COLLATE ascii_bin", "sqlite": ""}[d.kind]
	v := func(n int) string { return fmt.Sprintf("VARCHAR(%d)%s NOT NULL", n, coll) }
	must(d.Exec("CREATE TABLE t (tenant INT NOT NULL, obj " + v(64) + ", rel " + v(24) + ", subj " + v(64) + ", srel " + v(24) + ", PRIMARY KEY (tenant, obj, rel, subj, srel))"))
	must(d.Exec("CREATE INDEX t_rev ON t (tenant, subj, srel, rel, obj)"))
	for c := range slices.Chunk(ts, 1000) {
		var b strings.Builder
		b.WriteString("INSERT INTO t VALUES ")
		for i, x := range c {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "(%d,'%s','%s','%s','%s')", x.tenant, x.obj, x.rel, x.subj, x.srel)
		}
		if d.kind == "sqlite" || d.kind == "my" {
			must(d.Exec(b.String()))
		} else {
			must(d.Exec(b.String() + " ON CONFLICT DO NOTHING"))
		}
	}
	switch {
	case strings.HasPrefix(d.name, "Cockroach"):
		must(d.Exec("ANALYZE t"))
	case d.kind == "pg":
		must(d.Exec("VACUUM ANALYZE t"))
	case d.kind == "my":
		must(d.Exec("ANALYZE TABLE t"))
	default:
		must(d.Exec("ANALYZE"))
	}
}

func list(d DB, s string, a ...any) []string {
	rows := must(d.QueryContext(ctx, d.q(s), a...))
	defer rows.Close()
	var out []string
	for rows.Next() {
		var x string
		if err := rows.Scan(&x); err != nil {
			panic(err)
		}
		out = append(out, x)
	}
	if err := rows.Err(); err != nil {
		panic(err)
	}
	return out
}

// closure runs a breadth-first walk; batch 1 is the naive one-query-per-node version.
func closure(d DB, tenant, batch int, start []string, sqlHead, sqlTail string) map[string]bool {
	seen := map[string]bool{}
	frontier := start
	for _, s := range start {
		seen[s] = true
	}
	for len(frontier) > 0 {
		var next []string
		for c := range slices.Chunk(frontier, batch) {
			a := []any{tenant}
			for _, x := range c {
				a = append(a, x)
			}
			for _, x := range list(d, sqlHead+"(?"+strings.Repeat(",?", len(c)-1)+")"+sqlTail, a...) {
				if !seen[x] {
					seen[x] = true
					next = append(next, x)
				}
			}
		}
		frontier = next
	}
	return seen
}

func bfs(batch int) func(DB, int, string, string) bool {
	return func(d DB, tenant int, user, doc string) bool {
		direct := list(d, "SELECT obj FROM t WHERE tenant=? AND subj=? AND srel='' AND rel='member'", tenant, user)
		gs := closure(d, tenant, batch, direct, "SELECT obj FROM t WHERE tenant=? AND subj IN ", " AND srel='member' AND rel='member'")
		rs := closure(d, tenant, batch, []string{doc}, "SELECT subj FROM t WHERE tenant=? AND obj IN ", " AND rel='parent'")
		keys := make([]string, 0, len(rs))
		for k := range rs {
			keys = append(keys, k)
		}
		for c := range slices.Chunk(keys, batch) {
			a := []any{tenant}
			for _, x := range c {
				a = append(a, x)
			}
			for _, s := range list(d, "SELECT subj FROM t WHERE tenant=? AND obj IN (?"+strings.Repeat(",?", len(c)-1)+") AND rel='viewer'", a...) {
				if s == user || gs[s] {
					return true
				}
			}
		}
		return false
	}
}

func cte(d DB, tenant int, user, doc string) bool {
	anchor := "SELECT ?"
	switch d.kind {
	case "pg":
		anchor = "SELECT CAST(? AS VARCHAR(64))"
	case "my":
		anchor = "SELECT CAST(? AS CHAR(64) CHARACTER SET ascii) COLLATE ascii_bin"
	}
	q := `WITH RECURSIVE g(id) AS (
 SELECT obj FROM t WHERE tenant=? AND subj=? AND srel='' AND rel='member'
 UNION SELECT t.obj FROM g JOIN t ON t.tenant=? AND t.subj=g.id AND t.srel='member' AND t.rel='member'),
r(id) AS (` + anchor + ` UNION SELECT t.subj FROM r JOIN t ON t.tenant=? AND t.obj=r.id AND t.rel='parent')
SELECT CASE WHEN EXISTS (SELECT 1 FROM r JOIN t ON t.tenant=? AND t.obj=r.id AND t.rel='viewer'
 WHERE (t.srel='' AND t.subj=?) OR (t.srel='member' AND t.subj IN (SELECT id FROM g))) THEN 1 ELSE 0 END`
	var n int
	if err := d.QueryRowContext(ctx, d.q(q), tenant, user, tenant, doc, tenant, tenant, user).Scan(&n); err != nil {
		panic(err)
	}
	return n == 1
}

func pct(v []time.Duration, p float64) float64 {
	slices.Sort(v)
	return float64(v[int(float64(len(v)-1)*p)].Microseconds()) / 1000
}

func main() {
	ts := build()
	fmt.Println("tuples:", len(ts))
	tmp := must(os.MkdirTemp("", "exp02"))
	defer os.RemoveAll(tmp)
	open := func(name, kind, drv, admin, dsn string) DB {
		if admin != "" {
			a := must(sql.Open(drv, admin))
			_, _ = a.Exec("DROP DATABASE IF EXISTS exp02")
			must(a.Exec("CREATE DATABASE exp02"))
			a.Close()
		}
		d := DB{name, kind, must(sql.Open(drv, dsn))}
		d.SetMaxIdleConns(4)
		return d
	}
	dbs := []DB{
		open("PostgreSQL 18.7", "pg", "pgx", "postgres://aegis@127.0.0.1:55501/postgres", "postgres://aegis@127.0.0.1:55501/exp02"),
		open("MySQL 8.4.13", "my", "mysql", "root@tcp(127.0.0.1:55502)/", "root@tcp(127.0.0.1:55502)/exp02?interpolateParams=true"),
		open("MariaDB 11.8.10", "my", "mysql", "root@tcp(127.0.0.1:55503)/", "root@tcp(127.0.0.1:55503)/exp02?interpolateParams=true"),
		open("CockroachDB 26.4.3 (1 node)", "pg", "pgx", "postgres://root@127.0.0.1:55504/defaultdb", "postgres://root@127.0.0.1:55504/exp02"),
		open("SQLite (modernc)", "sqlite", "sqlite", "", "file:"+filepath.ToSlash(filepath.Join(tmp, "x.db"))+"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-1000000)"),
	}
	strategies := []struct {
		n string
		f func(DB, int, string, string) bool
	}{{"one query per node", bfs(1)}, {"batched BFS", bfs(500)}, {"recursive CTE", cte}}
	const n = 1000
	for _, d := range dbs {
		t0 := time.Now()
		load(d, ts)
		fmt.Printf("== %s (loaded in %v)\n", d.name, time.Since(t0).Round(time.Second))
		answers := map[string]bool{}
		for _, s := range strategies {
			r := rand.New(rand.NewSource(7))
			var v []time.Duration
			yes, differ := 0, 0
			for i := -100; i < n; i++ { // 100 warm-up
				te, u, o := r.Intn(tenants), fmt.Sprint("user:", r.Intn(users)), fmt.Sprint("doc:", r.Intn(docs))
				t := ticks()
				got := s.f(d, te, u, o)
				el := since(t)
				k := fmt.Sprint(te, u, o)
				if prev, ok := answers[k]; ok && prev != got {
					differ++
				}
				answers[k] = got
				if i >= 0 {
					v = append(v, el)
					if got {
						yes++
					}
				}
			}
			fmt.Printf("  %-19s ms p50 %7.2f p95 %7.2f p99 %7.2f | allow %d/%d, disagreements %d", s.n, pct(v, .5), pct(v, .95), pct(v, .99), yes, n, differ)
			for _, sh := range [][2]string{{"user:deep", "doc:deep"}, {"user:wide", "doc:wide"}, {"user:m77777", "doc:big"}} {
				var w []time.Duration
				ok := true
				for range 20 {
					t := ticks()
					ok = s.f(d, 100, sh[0], sh[1]) && ok
					w = append(w, since(t))
				}
				fmt.Printf(" | %s %.1f ok=%v", sh[1][4:], pct(w, .5), ok)
			}
			fmt.Println()
		}
		d.Close()
	}
}

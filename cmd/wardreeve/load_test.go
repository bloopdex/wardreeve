package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/client"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TestLoad measures two servers over a database with 100,000 people and a million relationships.
// WARDREEVE_TEST_LOAD=1 switches it on; docs/performance.md says how the published figures were made.
//
// A fixed number of requests per second is sent whether or not earlier ones are answered, and time
// counts from the moment at which a request was due. A server that falls behind cannot hide it.
func TestLoad(t *testing.T) {
	if os.Getenv("WARDREEVE_TEST_LOAD") == "" {
		t.Skip("WARDREEVE_TEST_LOAD is not set")
	}
	const people, groups, documents = 100_000, 2_000, 200_000
	i, olga := started(t)
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "docs", "name": "Documents", "audience": "https://docs.test"}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions", m{"policies": docsPolicies, "model": json.RawMessage(`{"context":{"closed":"bool?"},"types":{
		"folder":{"relations":{"parent":{"subjects":["folder"]},"viewer":{"subjects":["user","group#member"],"inherit":["viewer"]}},"actions":{"read":["viewer"]}},
		"document":{"relations":{"parent":{"subjects":["folder"]},"owner":{"subjects":["user"],"implies":["viewer"]},"viewer":{"subjects":["user"],"inherit":["viewer"]}},"actions":{"read":["viewer"],"write":["owner"]}}}}`)}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/submit", nil, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/activate", nil, nil)
	var cl struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	olga.do("acme", "POST", "/api/v1/applications/docs/clients", m{"client_name": "Load", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.check", "authz.write"}}, &cl)

	// The data, straight into the tables: 5 owners and viewers per document, folders in chains of
	// four, a group on every tenth folder, fifty people in every group.
	c, err := pgx.Connect(t.Context(), os.Getenv("WARDREEVE_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	user := func(n string) string { return "('00000000-0000-7000-8000-' || lpad((" + n + ")::text, 12, '0'))" }
	group := func(n string) string { return "('00000000-0000-7000-9000-' || lpad((" + n + ")::text, 12, '0'))" }
	for _, q := range []string{
		`INSERT INTO users (tenant_id, id, username, username_key) SELECT t.id, ` + user("n") + `::uuid, 'u' || n, 'u' || n FROM tenants t, generate_series(0, $1::int - 1) n WHERE t.slug = 'acme' AND $2::int + $3::int > 0`,
		`INSERT INTO groups (tenant_id, id, name, name_key) SELECT t.id, ` + group("n") + `::uuid, 'g' || n, 'g' || n FROM tenants t, generate_series(0, $2::int - 1) n WHERE t.slug = 'acme' AND $1::int + $3::int > 0`,
		`INSERT INTO tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_rel)
			SELECT t.id, x.* FROM tenants t, (
				SELECT 'group', ` + group("n % $2") + `, 'member', 'user', ` + user("(n * 7919) % $1") + `, '' FROM generate_series(0, $2 * 50 - 1) n
				UNION SELECT 'docs.document', n::text, CASE k WHEN 0 THEN 'owner' ELSE 'viewer' END, 'user', ` + user("(n::bigint * 31 + k * 977) % $1") + `, '' FROM generate_series(0, $3 - 1) n, generate_series(0, 2) k
				UNION SELECT 'docs.document', n::text, 'parent', 'docs.folder', (n % 20000)::text, '' FROM generate_series(0, $3 - 1) n
				UNION SELECT 'docs.folder', n::text, 'parent', 'docs.folder', (n - 1)::text, '' FROM generate_series(0, 19999) n WHERE n % 4 > 0
				UNION SELECT 'docs.folder', n::text, 'viewer', 'group', ` + group("n % $2") + `, 'member' FROM generate_series(0, 19999) n WHERE n % 4 = 0
			) x WHERE t.slug = 'acme'`,
	} {
		if _, err := c.Exec(t.Context(), q, people, groups, documents); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Exec(t.Context(), `ANALYZE`); err != nil {
		t.Fatal(err)
	}
	var tuples, size, fsync string
	if err := c.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM tuples)::text, pg_size_pretty(pg_database_size(current_database())), current_setting('fsync')`).Scan(&tuples, &size, &fsync); err != nil {
		t.Fatal(err)
	}

	// Two servers of their own, as in production.
	exe := build(t, ".")
	var addresses []string
	var servers []*exec.Cmd
	for range 2 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		at := ln.Addr().String()
		ln.Close()
		s := exec.Command(exe, "serve")
		s.Env = append(os.Environ(), "WARDREEVE_LISTEN="+at, "WARDREEVE_DATABASE_CONNECTIONS=32", "WARDREEVE_HASH_PARALLEL=0", "WARDREEVE_RATE_LIMIT=0", "GOMAXPROCS=4")
		s.Stderr = t.Output()
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { s.Process.Kill(); s.Wait() }()
		addresses, servers = append(addresses, at), append(servers, s)
	}
	var turn atomic.Int64
	pool := &http.Transport{MaxIdleConnsPerHost: 512, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", addresses[turn.Add(1)%2])
	}}
	web := &http.Client{Transport: pool, Timeout: 20 * time.Second}
	issuer := "http://" + i.host + "/t/acme"
	for _, at := range addresses {
		for n := 0; ; n++ {
			if a, err := http.Get("http://" + at + "/readyz"); err == nil {
				a.Body.Close()
				break
			} else if n > 200 {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	memory := func() string {
		var out []string
		for _, s := range servers {
			out = append(out, fmt.Sprintf("%d MiB", peak(s.Process.Pid)>>20))
		}
		return strings.Join(out, ", ")
	}
	idle := memory()

	app, err := client.New(issuer, client.Options{ClientID: cl.ID, ClientSecret: cl.Secret, HTTP: web, Attempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	who := func(n int) string { return fmt.Sprintf("00000000-0000-7000-8000-%012d", n) }
	question := func() client.Question {
		doc := rand.IntN(documents)
		p := rand.IntN(people) // mostly refused, after a look at every way
		if rand.IntN(2) == 0 {
			p = (doc*31 + rand.IntN(3)*977) % people // one of its people
		}
		return client.Question{Principal: who(p), Action: "read", Resource: client.Resource{Type: "docs.document", ID: strconv.Itoa(doc)}}
	}
	post := func(ctx context.Context, path string, f url.Values) error {
		r, _ := http.NewRequestWithContext(ctx, "POST", issuer+path, strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth(url.QueryEscape(cl.ID), url.QueryEscape(cl.Secret))
		a, err := web.Do(r)
		if err != nil {
			return err
		}
		defer a.Body.Close()
		var out struct {
			Active      bool   `json:"active"`
			AccessToken string `json:"access_token"`
		}
		if json.NewDecoder(a.Body).Decode(&out); a.StatusCode != 200 || !out.Active && out.AccessToken == "" {
			return errors.New(a.Status)
		}
		return nil
	}
	tok, err := app.Grant(t.Context(), url.Values{"grant_type": {"client_credentials"}})
	if err != nil {
		t.Fatal(err)
	}
	var permits atomic.Int64
	check := func(ctx context.Context) error {
		d, err := app.Check(ctx, question())
		if d.Allowed {
			permits.Add(1)
		}
		return err
	}
	checks := 1000 // a second. Less, where a small machine does everything
	if v, err := strconv.Atoi(os.Getenv("WARDREEVE_TEST_LOAD_CHECKS")); err == nil {
		checks = v
	}
	ops := []struct {
		name string
		rate int
		run  func(context.Context) error
	}{
		{"check", checks, check},
		{"check, ten in one request", checks / 10, func(ctx context.Context) error {
			qs := make([]client.Question, 10)
			for n := range qs {
				qs[n] = question()
			}
			_, err := app.CheckAll(ctx, "", qs...)
			return err
		}},
		{"objects that somebody may read", 50, func(ctx context.Context) error {
			_, err := app.ListObjects(ctx, client.Question{Principal: who(rand.IntN(people)), Action: "read", Resource: client.Resource{Type: "docs.document"}})
			return err
		}},
		{"change of one relationship", 100, func(ctx context.Context) error {
			_, err := app.Write(ctx, "docs", []client.Tuple{{Object: client.Ref{Type: "docs.document", ID: strconv.Itoa(rand.IntN(documents))}, Relation: "viewer", Subject: client.Subject{Type: "user", ID: who(rand.IntN(people))}}}, nil)
			return err
		}},
		{"token for a program", 200, func(ctx context.Context) error {
			return post(ctx, "/oauth/token", url.Values{"grant_type": {"client_credentials"}})
		}},
		{"introspection", 500, func(ctx context.Context) error {
			return post(ctx, "/oauth/introspect", url.Values{"token": {tok.AccessToken}})
		}},
	}
	seconds := 20
	if v, err := strconv.Atoi(os.Getenv("WARDREEVE_TEST_LOAD_SECONDS")); err == nil {
		seconds = v
	}
	t.Logf("%s/%s, %d processors, %s; two servers with GOMAXPROCS=4; PostgreSQL on the same machine, fsync %s; %s relationships, %s", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.Version(), fsync, tuples, size)
	t.Logf("| Operation | Requests/s | p50 | p95 | p99 | Errors |")
	t.Logf("|---|---|---|---|---|---|")
	for _, op := range ops {
		for range 50 { // connections and caches
			op.run(t.Context())
		}
		took, bad := constant(t.Context(), op.rate, time.Duration(seconds)*time.Second, op.run)
		t.Logf("| %s | %d | %s | %s | %s | %d |", op.name, op.rate, at(took, 50), at(took, 95), at(took, 99), bad)
		if bad > 0 {
			t.Errorf("%s: %d errors", op.name, bad)
		}
	}
	if permits.Load() == 0 {
		t.Error("no check was ever permitted")
	}
	full := func(name string, workers int, run func(context.Context) error) float64 {
		ctx, stop := context.WithTimeout(t.Context(), time.Duration(seconds)*time.Second)
		defer stop()
		var wg sync.WaitGroup
		var n, bad atomic.Int64
		start := time.Now()
		for range workers {
			wg.Go(func() {
				for ctx.Err() == nil {
					if run(ctx) == nil {
						n.Add(1)
					} else if ctx.Err() == nil {
						bad.Add(1)
					}
				}
			})
		}
		wg.Wait()
		most := float64(n.Load()) / time.Since(start).Seconds()
		t.Logf("| %s, %d at a time | %.0f | | | | %d |", name, workers, most, bad.Load())
		return most
	}
	most := full("as many checks as possible", 64, check)
	debug.SetMaxThreads(100_000) // the one who asks, on Windows, needs a thread for each connection it opens
	// Twice as much as that: what cannot be done is refused, and the rest still answered before its caller gives up.
	took, refused := constant(t.Context(), int(2*most), time.Duration(seconds)*time.Second, check)
	answered := float64(len(took)-refused) / float64(seconds)
	t.Logf("| twice as many checks as possible | %.0f | %s | %s | %s | %d, %.0f answered a second |", 2*most, at(took, 50), at(took, 95), at(took, 99), refused, answered)
	if answered < most/2 {
		t.Errorf("under too much load only %.0f of %.0f checks a second are answered", answered, most)
	}

	// Sign-in with a password: page, form, session. Fifty people with the same password.
	const password = "seven quiet harbours"
	hash, err := authn.NewHasher(1).Hash(t.Context(), uuid.Nil, password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(t.Context(), `INSERT INTO passwords (tenant_id, user_id, hash) SELECT tenant_id, id, $1 FROM users WHERE username LIKE 'u__'`, hash); err != nil {
		t.Fatal(err)
	}
	var next atomic.Int64
	full("sign-in with a password", 32, func(ctx context.Context) error {
		p := i.person()
		p.http.Transport = pool
		p.open("/t/acme/login").submit(`name="password"`, "login", fmt.Sprintf("u%d", 10+next.Add(1)%90), "password", password)
		if p.at.Path != "/t/acme/account/" {
			return errors.New(p.at.Path)
		}
		return nil
	})

	// One session among half a million.
	if _, err := c.Exec(t.Context(), `INSERT INTO sessions (tenant_id, hash, user_id, amr, aal, idle_seconds, expires_at)
		SELECT tenant_id, sha256((id::text || n)::bytea), id, '{pwd}', 1, 3600, now() + interval '1 day' FROM users, generate_series(1, 5) n WHERE username LIKE 'u%'`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(t.Context(), `ANALYZE sessions`); err != nil { // as autovacuum does while they arrive
		t.Fatal(err)
	}
	p := i.person()
	p.http.Transport = pool
	p.open("/t/acme/login").submit(`name="password"`, "login", "u10", "password", password)

	where, _ := url.Parse(issuer + "/api/v1/me")
	jar := p.http.Jar.Cookies(where)
	took, bad := constant(t.Context(), 500, time.Duration(seconds)*time.Second, func(ctx context.Context) error {
		r, _ := http.NewRequestWithContext(ctx, "GET", where.String(), nil)
		r.Header.Set("X-Requested-With", "fetch")
		for _, ck := range jar {
			r.AddCookie(ck)
		}
		a, err := web.Do(r)
		if err != nil {
			return err
		}
		if a.Body.Close(); a.StatusCode != 200 {
			return errors.New(a.Status)
		}
		return nil
	})
	t.Logf("| own account, by session, among 500,000 sessions | 500 | %s | %s | %s | %d |", at(took, 50), at(took, 95), at(took, 99), bad)
	if bad > 0 {
		t.Errorf("sessions: %d errors", bad)
	}

	// What the console asks for, by somebody who may see everything.
	for _, path := range []string{"overview", "status", "users?search=u123", "sessions", "audit", "analysis"} {
		var took []time.Duration
		for range 20 {
			start := time.Now()
			olga.do("acme", "GET", "/api/v1/"+path, nil, nil)
			took = append(took, time.Since(start))
		}
		slices.Sort(took)
		t.Logf("| console: %s, one after the other | | %s | %s | | |", path, at(took, 50), at(took, 95))
	}
	// Passwords alone, without a queue of others.
	took, bad = constant(t.Context(), 5, time.Duration(seconds)*time.Second, func(context.Context) error {
		p := i.person()
		p.http.Transport = pool
		p.open("/t/acme/login").submit(`name="password"`, "login", fmt.Sprintf("u%d", 10+next.Add(1)%90), "password", password)
		if p.at.Path != "/t/acme/account/" {
			return errors.New(p.at.Path)
		}
		return nil
	})
	t.Logf("| sign-in with a password: page, form, session | 5 | %s | %s | %s | %d |", at(took, 50), at(took, 95), at(took, 99), bad)

	t.Logf("peak memory of the servers: %s before the load, %s after it", idle, memory())

	// How long a backup takes, and how long until the service is back from it.
	if have, _ := exec.Command("pg_restore", "--version").Output(); strings.Contains(string(have), " 18.") {
		file := filepath.Join(t.TempDir(), "backup.dump")
		start := time.Now()
		i.must("backup", file)
		t.Logf("backup: %v", time.Since(start).Round(100*time.Millisecond))
		name := "wardreeve_restored_" + fmt.Sprint(time.Now().Unix())
		if _, err := c.Exec(t.Context(), "CREATE DATABASE "+name); err != nil {
			t.Fatal(err)
		}
		defer c.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
		t.Setenv("WARDREEVE_DATABASE_URL", testkit.URL(name))
		start = time.Now()
		i.must("restore", file)
		s, _ := os.Stat(file)
		t.Logf("restore of %d MiB until a server may start: %v", s.Size()>>20, time.Since(start).Round(100*time.Millisecond))
	}
}

func constant(ctx context.Context, rate int, span time.Duration, run func(context.Context) error) (took []time.Duration, bad int) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := time.Now()
	for n := range int(span.Seconds() * float64(rate)) {
		due := start.Add(time.Duration(n) * time.Second / time.Duration(rate))
		time.Sleep(time.Until(due))
		wg.Go(func() {
			err := run(ctx)
			d := time.Since(due)
			mu.Lock()
			defer mu.Unlock()
			if took = append(took, d); err != nil {
				bad++
			}
		})
	}
	wg.Wait()
	slices.Sort(took)
	return took, bad
}

func at(sorted []time.Duration, percent int) string {
	return fmt.Sprintf("%.1f ms", float64(sorted[(len(sorted)-1)*percent/100].Microseconds())/1000)
}

// peak is the most memory that a process has used, or 0 where nobody can say.
func peak(pid int) (n int64) {
	if runtime.GOOS == "windows" {
		out, _ := exec.Command("powershell", "-NoProfile", "-Command", fmt.Sprintf("(Get-Process -Id %d).PeakWorkingSet64", pid)).Output()
		n, _ = strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
		return n
	}
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	_, rest, _ := strings.Cut(string(b), "VmHWM:")
	kb, _, _ := strings.Cut(strings.TrimSpace(rest), " ")
	n, _ = strconv.ParseInt(kb, 10, 64)
	return n << 10
}

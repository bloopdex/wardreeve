package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/client"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/testkit"

	"github.com/jackc/pgx/v5"
)

// gate is the address that a database keeps when another machine takes over, and the network in between.
type gate struct {
	net.Listener
	mu     sync.Mutex
	target string
	slow   time.Duration // each way, for each piece
	silent chan struct{} // closed: the connections made until then hang, as when a machine loses power
}

func newGate(t *testing.T, target string) *gate {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := &gate{Listener: l, target: target, silent: make(chan struct{})}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go g.pass(c)
		}
	}()
	return g
}

func (g *gate) pass(c net.Conn) {
	g.mu.Lock()
	target, silent := g.target, g.silent
	g.mu.Unlock()
	if target == "" {
		return // left open without an answer
	}
	s, err := net.Dial("tcp", target)
	if err != nil {
		c.Close()
		return
	}
	pump := func(to, from net.Conn) {
		b := make([]byte, 64<<10)
		for {
			n, err := from.Read(b)
			select {
			case <-silent:
				return // neither data nor the end arrives
			default:
			}
			g.mu.Lock()
			wait := g.slow
			g.mu.Unlock()
			time.Sleep(wait)
			if _, wrong := to.Write(b[:n]); err != nil || wrong != nil {
				to.Close()
				from.Close()
				return
			}
		}
	}
	go pump(s, c)
	pump(c, s)
}

// hang silences all connections, and new ones until point gives another machine.
func (g *gate) hang() {
	g.mu.Lock()
	defer g.mu.Unlock()
	close(g.silent)
	g.target, g.silent = "", make(chan struct{})
}

func (g *gate) point(target string)   { g.mu.Lock(); g.target = target; g.mu.Unlock() }
func (g *gate) delay(d time.Duration) { g.mu.Lock(); g.slow = d; g.mu.Unlock() }

// pair is a PostgreSQL server with a synchronous standby, on this machine.
type pair struct {
	*testing.T
	dirs, addresses [2]string
}

func (p *pair) tool(name string, args ...string) {
	p.Helper()
	c := exec.Command(name, args...)
	log, err := os.Create(filepath.Join(p.TempDir(), "log")) // not a pipe: the server would keep it open
	if err != nil {
		p.Fatal(err)
	}
	c.Stdout, c.Stderr = log, log
	err = c.Run()
	log.Close()
	if err != nil {
		text, _ := os.ReadFile(log.Name())
		p.Fatalf("%s: %v\n%s", name, err, text)
	}
}

func newPair(t *testing.T) *pair {
	p := &pair{T: t}
	root := t.TempDir()
	var ports [2]string
	for n := range 2 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p.addresses[n] = l.Addr().String()
		_, ports[n], _ = net.SplitHostPort(p.addresses[n])
		p.dirs[n] = filepath.Join(root, fmt.Sprint("pg", n))
		l.Close()
	}
	start := func(n int) {
		t.Helper()
		p.tool("pg_ctl", "start", "-w", "-D", p.dirs[n], "-l", filepath.Join(root, fmt.Sprint("log", n)), "-o", "-p "+ports[n]+" -c listen_addresses=127.0.0.1 -c unix_socket_directories=")
		t.Cleanup(func() { exec.Command("pg_ctl", "stop", "-m", "immediate", "-D", p.dirs[n]).Run() })
	}
	p.tool("initdb", "-D", p.dirs[0], "-U", "postgres", "-A", "trust", "-E", "UTF8", "--locale=C")
	start(0)
	p.tool("pg_basebackup", "-D", p.dirs[1], "-d", "host=127.0.0.1 port="+ports[0]+" user=postgres application_name=standby", "-R", "-X", "stream", "-c", "fast")
	start(1)
	c, err := pgx.Connect(t.Context(), p.url(p.addresses[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	for _, sql := range []string{"ALTER SYSTEM SET synchronous_standby_names = 'standby'", "SELECT pg_reload_conf()"} { // from now on, what is confirmed is on both
		if _, err := c.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	for range 100 {
		var state string
		if c.QueryRow(t.Context(), "SELECT sync_state FROM pg_stat_replication").Scan(&state); state == "sync" {
			return p
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the standby does not follow")
	return nil
}

func (p *pair) url(address string) string {
	return "postgres://postgres@" + address + "/postgres?sslmode=disable"
}

// either gives both addresses to the server, which looks for the primary.
func (p *pair) either() string {
	return p.url(strings.Join(p.addresses[:], ","))
}

func (p *pair) urls() [2]string { return [2]string{p.url(p.addresses[0]), p.url(p.addresses[1])} }

// promote ends the primary and makes the standby the next one. Standby settings came with the copy, so it must not wait for one.
func (p *pair) promote() {
	p.Helper()
	p.tool("pg_ctl", "stop", "-m", "immediate", "-D", p.dirs[0])
	p.tool("pg_ctl", "promote", "-w", "-D", p.dirs[1])
	c, err := pgx.Connect(p.Context(), p.url(p.addresses[1]))
	if err != nil {
		p.Fatal(err)
	}
	defer c.Close(context.Background())
	for _, sql := range []string{"ALTER SYSTEM RESET synchronous_standby_names", "SELECT pg_reload_conf()"} {
		if _, err := c.Exec(p.Context(), sql); err != nil {
			p.Fatal(err)
		}
	}
}

// asking makes an application and ulf, who may read a document of it and not write it. ask asks both.
func asking(t *testing.T, i *installation, olga *person) (ask func() (yes, no client.Decision, err error), id string) {
	t.Helper()
	var made struct{ Token string }
	olga.do("acme", "POST", "/api/v1/me/tokens", m{"name": "script", "days": 1, "scopes": []string{"admin"}}, &made)
	t.Setenv("WARDREEVE_ISSUER", i.origin+"/t/acme")
	t.Setenv("WARDREEVE_API_TOKEN", made.Token)
	i.must("init", "docs", t.TempDir())
	var ulf struct{ ID string }
	if json.Unmarshal([]byte(i.must("user", "create", "ulf")), &ulf); ulf.ID == "" {
		t.Fatal("no ulf")
	}
	i.must("relations", "add", "docs", "docs.document:1#viewer@user:ulf")
	c, err := client.New(i.origin+"/t/acme", client.Options{APIToken: made.Token, Attempts: 1, HTTP: &http.Client{Timeout: 6 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	ask = func() (yes, no client.Decision, err error) {
		q := client.Question{Principal: ulf.ID, Action: "read", Resource: client.Resource{Type: "docs.document", ID: "1"}}
		other := q
		other.Action = "write"
		ds, err := c.CheckAll(t.Context(), "", q, other)
		if err != nil {
			return yes, no, err
		}
		return ds[0], ds[1], nil
	}
	return ask, ulf.ID
}

// A slow or interrupted connection to the database delays answers or prevents them, and never changes them.
func TestSlowDatabase(t *testing.T) {
	database, err := url.Parse(testkit.Database(t))
	if err != nil {
		t.Fatal(err)
	}
	real := database.Host
	g := newGate(t, real)
	database.Host = g.Addr().String()
	t.Setenv("WARDREEVE_DATABASE_CONNECTIONS", "8") // on every machine
	i, olga := installOn(t, database.String()).started()
	ask, _ := asking(t, i, olga)
	g.delay(50 * time.Millisecond) // a hundred milliseconds for each question and answer
	var wg sync.WaitGroup
	for range 16 { // twice as many as there are connections; what waits too long would be refused
		wg.Go(func() {
			if yes, no, err := ask(); err != nil || !yes.Allowed || no.Allowed {
				t.Errorf("slow: %+v %+v %v", yes, no, err)
			}
		})
	}
	wg.Wait()
	g.delay(0)

	g.hang()
	for range 12 {
		wg.Go(func() {
			if yes, no, err := ask(); err == nil {
				t.Errorf("an answer without a database: %+v %+v", yes, no)
			}
		})
	}
	wg.Wait()
	if r, err := http.Get(i.origin + "/readyz"); err != nil || r.StatusCode != 503 {
		t.Errorf("ready without a database: %v %v", r, err)
	}
	g.point(real)
	since := time.Now()
	for {
		yes, no, err := ask()
		if err == nil {
			if !yes.Allowed || no.Allowed {
				t.Errorf("afterwards: %+v %+v", yes, no)
			}
			break
		}
		if time.Since(since) > 15*time.Second {
			t.Fatal("no answer although the database is back: ", err)
		}
	}
	t.Logf("answered %v after the database was back", time.Since(since).Round(time.Millisecond))
}

// When the database's machine goes away and a standby takes over, the server recovers by itself, says no
// more than that it cannot answer in between, and nothing that it confirmed is lost. The times are in
// docs/reliability.md.
func TestFailover(t *testing.T) {
	if os.Getenv("WARDREEVE_TEST_FAILOVER") == "" {
		t.Skip("WARDREEVE_TEST_FAILOVER is not set")
	}
	t.Run("the process dies, one address", func(t *testing.T) {
		p := newPair(t)
		g := newGate(t, p.addresses[0])
		failover(t, p.urls(), p.url(g.Addr().String()), nil, func() { p.promote(); g.point(p.addresses[1]) })
	})
	t.Run("the process dies, two addresses", func(t *testing.T) {
		p := newPair(t)
		failover(t, p.urls(), p.either(), nil, p.promote)
	})
	t.Run("the connection falls silent", func(t *testing.T) {
		p := newPair(t)
		g := newGate(t, p.addresses[0])
		failover(t, p.urls(), p.url(g.Addr().String()), g.hang, func() { p.promote(); g.point(p.addresses[1]) })
	})
	t.Run("the address leads to the standby", standby)
	t.Run("the machine is gone", func(t *testing.T) { // the network drops what is sent to it, which only Linux lets a test do
		if exec.Command("sudo", "-n", "iptables", "-L", "INPUT").Run() != nil {
			t.Skip("iptables cannot be used here")
		}
		p := newPair(t)
		_, port, _ := net.SplitHostPort(p.addresses[0])
		rule := func(how, side string) {
			if out, err := exec.Command("sudo", "-n", "iptables", how, "INPUT", "-p", "tcp", side, port, "-j", "DROP").CombinedOutput(); err != nil {
				t.Errorf("%v %s", err, out)
			}
		}
		failover(t, p.urls(), p.either(), func() {
			for _, side := range []string{"--dport", "--sport"} {
				rule("-I", side)
				t.Cleanup(func() { rule("-D", side) })
			}
		}, p.promote)
	})
}

// A standby can be behind, so it is never asked: a proxy that leads there by mistake means no answers, not old ones.
func standby(t *testing.T) {
	p := newPair(t)
	if _, _, err := db.Migrate(t.Context(), p.url(p.addresses[0])); err != nil {
		t.Fatal(err)
	}
	g := newGate(t, p.addresses[0])
	i, olga := installOn(t, p.url(g.Addr().String())).started()
	ask, ulf := asking(t, i, olga)
	if yes, no, err := ask(); err != nil || !yes.Allowed || no.Allowed {
		t.Fatalf("%+v %+v %v", yes, no, err)
	}
	run := func(n int, sql string, args ...any) {
		t.Helper()
		c, err := pgx.Connect(t.Context(), p.url(p.addresses[n]))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(context.Background())
		if _, err := c.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	run(1, "SELECT pg_wal_replay_pause()")
	run(0, "DELETE FROM tuples WHERE subject_id = $1", ulf)
	g.hang()
	g.point(p.addresses[1])
	for range 12 {
		if yes, _, err := ask(); err == nil {
			t.Fatalf("answered from a standby: %+v", yes)
		}
	}
	if r, err := http.Get(i.origin + "/readyz"); err != nil || r.StatusCode != 503 {
		t.Errorf("ready with a standby: %v %v", r, err)
	}
	g.hang()
	g.point(p.addresses[0])
	for since := time.Now(); ; time.Sleep(100 * time.Millisecond) {
		if yes, _, err := ask(); err == nil {
			if yes.Allowed {
				t.Errorf("afterwards: %+v", yes)
			}
			break
		} else if time.Since(since) > 15*time.Second {
			t.Fatal(err)
		}
	}
	// Of several addresses the primary is found without being told to look for it.
	d, err := db.Open(t.Context(), p.url(p.addresses[1]+","+p.addresses[0]), true)
	if err != nil {
		t.Fatal(err)
	}
	d.Pool.Close()
}

// Hosters make a database read-only when its disk is full. What can still be known is answered; nothing is done by halves.
func TestReadOnlyDatabase(t *testing.T) {
	database := testkit.Database(t)
	i, olga := installOn(t, database).started()
	ask, _ := asking(t, i, olga)
	set := func(sql string) {
		t.Helper()
		c, err := pgx.Connect(t.Context(), database)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(context.Background())
		var name string
		if err := c.QueryRow(t.Context(), "SELECT current_database()").Scan(&name); err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{"SET default_transaction_read_only = off", "UPDATE api_tokens SET last_used_at = NULL", "ALTER DATABASE " + pgx.Identifier{name}.Sanitize() + " " + sql,
			"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()"} {
			if _, err := c.Exec(t.Context(), q); err != nil {
				t.Fatal(err)
			}
		}
	}
	set("SET default_transaction_read_only = on")
	if yes, no, err := ask(); err != nil || !yes.Allowed || no.Allowed {
		t.Errorf("read-only: %+v %+v %v", yes, no, err)
	}
	if out, code := i.wardreeve("user", "create", "uma"); code == 0 || !strings.Contains(out, "could not be carried out") {
		t.Errorf("a change without a place for it: %d %s", code, out)
	}
	set("RESET default_transaction_read_only")
	i.must("user", "create", "uma")
	if yes, no, err := ask(); err != nil || !yes.Allowed || no.Allowed {
		t.Errorf("afterwards: %+v %+v %v", yes, no, err)
	}
}

// failover takes the primary away, first by silence if that is given; move ends it and returns when the standby has taken over.
func failover(t *testing.T, urls [2]string, address string, silence, move func()) {
	if _, _, err := db.Migrate(t.Context(), urls[0]); err != nil {
		t.Fatal(err)
	}
	i, olga := installOn(t, address).started()
	var made struct{ Token string }
	olga.do("acme", "POST", "/api/v1/me/tokens", m{"name": "script", "days": 1, "scopes": []string{"admin"}}, &made)
	t.Setenv("WARDREEVE_ISSUER", i.origin+"/t/acme")
	t.Setenv("WARDREEVE_API_TOKEN", made.Token)
	i.must("init", "docs", t.TempDir())
	var ulf struct{ ID string }
	c, err := client.New(i.origin+"/t/acme", client.Options{APIToken: made.Token, Attempts: 1, HTTP: &http.Client{Timeout: 10 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(t.Context(), "POST", "/api/v1/users", m{"username": "ulf"}, &ulf); err != nil {
		t.Fatal(err)
	}
	viewer := func(doc string) client.Tuple {
		return client.Tuple{Object: client.Ref{Type: "docs.document", ID: doc}, Relation: "viewer", Subject: client.Subject{Type: "user", ID: ulf.ID}}
	}
	if _, err := c.Write(t.Context(), "docs", []client.Tuple{viewer("1")}, nil); err != nil {
		t.Fatal(err)
	}

	// People keep working. Every answer is noted.
	type event struct {
		start, end time.Time
		err        error
	}
	var mu sync.Mutex
	var checks, changes []event
	var confirmed []string
	ctx, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for ctx.Err() == nil {
				e := event{start: time.Now()}
				var yes, no client.Decision
				q := client.Question{Principal: ulf.ID, Action: "read", Resource: client.Resource{Type: "docs.document", ID: "1"}}
				if yes, e.err = c.Check(ctx, q); e.err == nil && !yes.Allowed {
					t.Errorf("a wrong refusal without an error: %+v", yes)
				}
				if q.Action = "write"; e.err == nil {
					if no, e.err = c.Check(ctx, q); no.Allowed {
						t.Errorf("a wrong permit: %+v", no)
					}
				}
				e.end = time.Now()
				mu.Lock()
				checks = append(checks, e)
				mu.Unlock()
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
	for n := range 2 {
		wg.Go(func() {
			for k := 0; ctx.Err() == nil; k++ {
				doc := fmt.Sprintf("w%d-%d", n, k)
				e := event{start: time.Now()}
				_, e.err = c.Write(ctx, "docs", []client.Tuple{viewer(doc)}, nil)
				e.end = time.Now()
				mu.Lock()
				if changes = append(changes, e); e.err == nil {
					confirmed = append(confirmed, doc)
				}
				mu.Unlock()
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
	// One of them creates people, and repeats each until it is there: a change that was interrupted must have
	// happened once or not at all.
	people := 0
	wg.Go(func() {
		for ctx.Err() == nil {
			_, err := c.Do(ctx, "POST", "/api/v1/users", m{"username": fmt.Sprint("p", people)}, nil)
			var refused *client.Error
			if err == nil || errors.As(err, &refused) && refused.Status == http.StatusConflict {
				people++
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	time.Sleep(3 * time.Second)

	gone := time.Now()
	if silence != nil {
		silence()
		time.Sleep(3 * time.Second) // until somebody has noticed
		if r, err := http.Get(i.origin + "/readyz"); err != nil || r.StatusCode != 503 {
			t.Errorf("ready without a database: %v %v", r, err)
		}
	}
	move()
	back := time.Now()

	time.Sleep(30 * time.Second)
	stop()
	wg.Wait()
	t.Logf("the standby answered after %v", back.Sub(gone).Round(time.Millisecond))
	for name, es := range map[string][]event{"checks": checks, "changes": changes} {
		slices.SortFunc(es, func(a, b event) int { return a.end.Compare(b.end) })
		var good, bad int
		var first, last time.Duration
		for _, e := range es {
			switch {
			case errors.Is(e.err, context.Canceled):
			case e.err != nil:
				if bad++; e.end.Before(gone) {
					t.Errorf("%s failed before: %v", name, e.err)
				}
				if last = e.end.Sub(back); last > 5*time.Second {
					t.Logf("%s: at %v, after %v: %v", name, last.Round(time.Millisecond), e.end.Sub(e.start).Round(time.Millisecond), e.err)
				}
			case e.end.After(back):
				if good++; first == 0 {
					first = e.end.Sub(back)
				}
			}
		}
		t.Logf("%s: first success %v and last failure %v after the standby answered; %d failed, %d answered afterwards", name, first.Round(time.Millisecond), last.Round(time.Millisecond), bad, good)
		if good < 100 || first > 5*time.Second || last > 15*time.Second {
			t.Errorf("%s did not recover in time", name)
		}
	}

	// Nothing that was confirmed is lost, and the log is whole.
	have := map[string]bool{}
	d, err := pgx.Connect(t.Context(), urls[1])
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close(context.Background())
	rows, _ := d.Query(t.Context(), "SELECT object_id FROM tuples WHERE relation = 'viewer'")
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		have[id] = true
	}
	for _, doc := range confirmed {
		if !have[doc] {
			t.Errorf("the change %s was confirmed and is lost", doc)
		}
	}
	t.Logf("%d changes were confirmed, none lost", len(confirmed))
	var there, recorded int
	if err := d.QueryRow(t.Context(), `SELECT count(*), (SELECT count(*) FROM audit_events e JOIN users u ON e.target = 'user:' || u.id WHERE e.type = 'user.created' AND u.username ~ '^p[0-9]+$')
		FROM users WHERE username ~ '^p[0-9]+$'`).Scan(&there, &recorded); err != nil {
		t.Fatal(err)
	}
	if there < people || there > people+1 || recorded != there { // the last one may have been cut off by the end of the test
		t.Errorf("%d people were created, %d are there and %d recorded", people, there, recorded)
	}
	if out := i.must("audit", "verify", "acme"); !strings.Contains(out, `"ok": true`) {
		t.Error(out)
	}
	if r, err := http.Get(i.origin + "/readyz"); err != nil || r.StatusCode != 200 {
		t.Errorf("not ready again: %v %v", r, err)
	}
	// Background work goes on: mail leaves.
	before, _ := os.ReadDir(i.mail)
	if _, err := c.Do(t.Context(), "PATCH", "/api/v1/users/"+ulf.ID, m{"email": "ulf@example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(t.Context(), "POST", "/api/v1/users/"+ulf.ID+"/invite", nil, nil); err != nil {
		t.Fatal(err)
	}
	for n := 0; ; n++ {
		if now, _ := os.ReadDir(i.mail); len(now) > len(before) {
			break
		}
		if n > 100 {
			t.Fatal("no mail leaves any more")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/jackc/pgx/v5"
)

// freePort is one that nobody uses at the moment.
func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

// Patroni watches two PostgreSQL servers and promotes the standby when the primary's machine dies, with
// nobody's help. The settings are those of docs/deployment/high-availability.md, and Patroni's own defaults.
func TestPatroni(t *testing.T) {
	if os.Getenv("WARDREEVE_TEST_PATRONI") == "" {
		t.Skip("WARDREEVE_TEST_PATRONI is not set")
	}
	postgres, err := exec.LookPath("postgres")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	start := func(name string, args ...string) *exec.Cmd {
		t.Helper()
		log, err := os.OpenFile(filepath.Join(root, filepath.Base(name)+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer log.Close()
		c := exec.Command(name, args...)
		c.Stdout, c.Stderr = log, log
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := filepath.Glob(filepath.Join(root, "*.log"))
			for _, l := range logs {
				b, _ := os.ReadFile(l)
				t.Logf("%s\n%s", l, b[max(0, len(b)-20_000):])
			}
		}
	})
	peers, clients := freePort(t), freePort(t)
	etcd := start("etcd", "--data-dir", filepath.Join(root, "etcd"), "--listen-client-urls", "http://127.0.0.1:"+clients, "--advertise-client-urls", "http://127.0.0.1:"+clients,
		"--listen-peer-urls", "http://127.0.0.1:"+peers, "--initial-advertise-peer-urls", "http://127.0.0.1:"+peers, "--initial-cluster", "default=http://127.0.0.1:"+peers)
	t.Cleanup(func() { etcd.Process.Kill(); etcd.Wait() })

	type node struct {
		dir, settings, port, rest string
		patroni                   *exec.Cmd
	}
	var nodes [2]*node
	var urls [2]string
	// kill is what a machine that loses its power does to both programs.
	kill := func(n *node) {
		n.patroni.Process.Kill()
		n.patroni.Wait()
		if pid, err := os.ReadFile(filepath.Join(n.dir, "postmaster.pid")); err == nil {
			exec.Command("kill", "-9", strings.Fields(string(pid))[0]).Run()
		}
	}
	for i, name := range []string{"one", "two"} {
		n := &node{dir: filepath.Join(root, name), settings: filepath.Join(root, name+".yml"), port: freePort(t), rest: freePort(t)}
		write(t, root, name+".yml", strings.NewReplacer("NAME", name, "REST", n.rest, "ETCD", clients, "PORT", n.port, "DIR", n.dir, "BIN", filepath.Dir(postgres), "ROOT", root).Replace(`
scope: wardreeve
name: NAME
restapi: {listen: "127.0.0.1:REST", connect_address: "127.0.0.1:REST"}
etcd3: {hosts: "127.0.0.1:ETCD"}
bootstrap:
  dcs:
    synchronous_mode: true
    postgresql: {use_pg_rewind: true, parameters: {wal_log_hints: "on"}}
  initdb: [encoding: UTF8, locale: C, auth: trust]
postgresql:
  listen: "127.0.0.1:PORT"
  connect_address: "127.0.0.1:PORT"
  data_dir: "DIR"
  bin_dir: "BIN"
  pgpass: "ROOT/NAME.pgpass"
  parameters: {unix_socket_directories: ""}
  pg_hba: ["host all all 127.0.0.1/32 trust", "host replication all 127.0.0.1/32 trust"]
  authentication: {superuser: {username: postgres}, replication: {username: postgres}, rewind: {username: postgres}}
`))
		nodes[i], urls[i] = n, "postgres://postgres@127.0.0.1:"+n.port+"/postgres?sslmode=disable"
		n.patroni = start("patroni", n.settings)
		t.Cleanup(func() { kill(n) })
	}
	// is asks Patroni, as a load balancer would.
	is := func(n *node, role string) bool {
		r, err := http.Get("http://127.0.0.1:" + n.rest + "/" + role)
		if err != nil {
			return false
		}
		r.Body.Close()
		return r.StatusCode == 200
	}
	wait := func(what string, limit time.Duration, done func() bool) {
		t.Helper()
		for since := time.Now(); !done(); time.Sleep(50 * time.Millisecond) {
			if time.Since(since) > limit {
				t.Fatal("still not: ", what)
			}
		}
	}
	wait("a primary with a synchronous standby", 3*time.Minute, func() bool {
		return is(nodes[0], "primary") && is(nodes[1], "sync") || is(nodes[1], "primary") && is(nodes[0], "sync")
	})
	if is(nodes[1], "primary") {
		nodes[0], nodes[1], urls[0], urls[1] = nodes[1], nodes[0], urls[1], urls[0]
	}

	either := fmt.Sprintf("postgres://postgres@127.0.0.1:%s,127.0.0.1:%s/postgres?sslmode=disable&target_session_attrs=read-write", nodes[0].port, nodes[1].port)
	failover(t, urls, either, nil, func() {
		kill(nodes[0])
		wait("a new primary", 2*time.Minute, func() bool { return is(nodes[1], "primary") })
	})

	// The machine comes back: it follows the new primary, and what it had of its own is undone.
	back := time.Now()
	nodes[0].patroni = start("patroni", nodes[0].settings)
	wait("the old primary as the standby", 3*time.Minute, func() bool { return is(nodes[0], "sync") && is(nodes[1], "primary") })
	t.Logf("the old primary was a synchronous standby %v after it came back", time.Since(back).Round(time.Second))
}

// Somebody destroys data. The archive brings the database back to the moment before, with what was done
// since the last copy. The commands are those of docs/administration/operations.md.
func TestPointInTime(t *testing.T) {
	if os.Getenv("WARDREEVE_TEST_FAILOVER") == "" {
		t.Skip("WARDREEVE_TEST_FAILOVER is not set")
	}
	root := t.TempDir()
	p := &pair{T: t}
	archive, base := filepath.Join(root, "archive"), filepath.Join(root, "base")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	keep, fetch := `test ! -f "`+archive+`/%f" && cp "%p" "`+archive+`/%f"`, `cp "`+archive+`/%f" "%p"`
	if runtime.GOOS == "windows" {
		keep, fetch = `copy "%p" "`+archive+`\%f"`, `copy "`+archive+`\%f" "%p"`
	}
	start := func(dir string) string {
		t.Helper()
		port := freePort(t)
		p.tool("pg_ctl", "start", "-w", "-t", "120", "-D", dir, "-l", dir+".log", "-o", "-p "+port+" -c listen_addresses=127.0.0.1 -c unix_socket_directories=")
		t.Cleanup(func() { exec.Command("pg_ctl", "stop", "-m", "immediate", "-D", dir).Run() })
		return p.url("127.0.0.1:" + port)
	}
	settings := func(dir string, lines ...string) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(dir, "postgresql.conf"), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		fmt.Fprintln(f, strings.ReplaceAll(strings.Join(lines, "\n"), `\`, `\\`))
	}
	first := filepath.Join(root, "first")
	p.tool("initdb", "-D", first, "-U", "postgres", "-A", "trust", "-E", "UTF8", "--locale=C")
	settings(first, "archive_mode = on", "archive_command = '"+keep+"'", "archive_timeout = 60")
	address := start(first)

	if _, _, err := db.Migrate(t.Context(), address); err != nil {
		t.Fatal(err)
	}
	i, olga := installOn(t, address).started()
	user := func(name string) (id string) {
		var u struct{ ID string }
		olga.do("acme", "POST", "/api/v1/users", m{"username": name}, &u)
		return u.ID
	}
	user("early")
	p.tool("pg_basebackup", "-d", address, "-D", base, "-c", "fast")
	i.must("backup", "--record", "1")
	user("kept") // after the copy
	c, err := pgx.Connect(t.Context(), address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	var moment string
	if err := c.QueryRow(t.Context(), "SELECT now()::text").Scan(&moment); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	user("late")
	if _, err := c.Exec(t.Context(), "TRUNCATE users CASCADE"); err != nil { // the accident
		t.Fatal(err)
	}
	var file, done string
	c.QueryRow(t.Context(), "SELECT pg_walfile_name(pg_switch_wal())").Scan(&file)
	for n := 0; done < file; n++ {
		if n > 300 {
			t.Fatal("not archived: ", file, done)
		}
		time.Sleep(100 * time.Millisecond)
		c.QueryRow(t.Context(), "SELECT coalesce(last_archived_wal, '') FROM pg_stat_archiver").Scan(&done)
	}
	p.tool("pg_ctl", "stop", "-m", "immediate", "-D", first)

	since := time.Now()
	settings(base, "restore_command = '"+fetch+"'", "recovery_target_time = '"+moment+"'", "recovery_target_action = promote", "archive_mode = off")
	write(t, base, "recovery.signal", "")
	restored := start(base)
	r, err := pgx.Connect(t.Context(), restored)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(context.Background())
	for still := true; still; time.Sleep(50 * time.Millisecond) {
		if err := r.QueryRow(t.Context(), "SELECT pg_is_in_recovery()").Scan(&still); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("WARDREEVE_DATABASE_URL", restored)
	out := i.must("restored")
	t.Logf("back after %v:\n%s", time.Since(since).Round(time.Millisecond), out)
	var names []string
	var sessions int
	if err := r.QueryRow(t.Context(), "SELECT array_agg(username ORDER BY username), (SELECT count(*) FROM sessions) FROM users WHERE username IN ('early', 'kept', 'late')").Scan(&names, &sessions); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(names); got != "[early kept]" || sessions != 0 {
		t.Errorf("there are %s and %d sessions", got, sessions)
	}
	var verdict struct{ OK bool }
	checked := i.must("audit", "verify", "acme") // with lines of the log between: the server of before still looks for its database
	if err := json.NewDecoder(strings.NewReader(checked[max(0, strings.Index(checked, "{\n")):])).Decode(&verdict); err != nil || !verdict.OK {
		t.Errorf("the audit log is not whole: %v\n%s", err, checked)
	}
	if out := i.must("doctor"); strings.Contains(out, "FAIL") {
		t.Error(out)
	}
}

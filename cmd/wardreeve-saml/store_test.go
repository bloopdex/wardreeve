package main

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/crewjam/saml"
	"github.com/jackc/pgx/v5"
)

// An assertion and a code work once for all bridges together, whichever restarts in between.
func TestSeveralBridges(t *testing.T) {
	at := testkit.Database(t)
	file := filepath.Join(t.TempDir(), "store")
	os.WriteFile(file, []byte(at+"\n"), 0o600)
	f := setup(t, m{"store_file": file}, "corp")
	first, log := f.bridge, slog.New(slog.NewJSONHandler(&f.log, nil))
	second, err := load(f.file, log)
	if err != nil {
		t.Fatal(err)
	}
	pools := []*shared{first.once.(*shared), second.once.(*shared)}
	defer func() {
		for _, p := range pools {
			p.pool.Close()
		}
	}()

	f.use(first)
	b := f.browser()
	a := f.begin(b, "corp", nil)
	v, cookies := f.login(f.corp["corp"], a.Header.Get("Location")), a.Cookies()
	home, _ := url.Parse(f.srv.URL)
	send := func(to *bridge) url.Values {
		f.use(to)
		for _, c := range cookies { // somebody who kept everything that the browser had
			c.MaxAge = 1800
		}
		b.Jar.SetCookies(home, cookies)
		_, q := f.arrive(b, "corp", v)
		return q
	}
	q := send(first)
	if q.Get("code") == "" {
		t.Fatal(q, f.log.String())
	}
	third, err := load(f.file, log) // the first one after a restart
	if err != nil {
		t.Fatal(err)
	}
	pools = append(pools, third.once.(*shared))
	for name, x := range map[string]*bridge{"the same bridge": first, "another bridge": second, "a bridge after a restart": third} {
		if q := send(x); q.Get("code") != "" || q.Get("error") != "server_error" {
			t.Errorf("%s takes an assertion again: %v", name, q)
		}
	}
	if !strings.Contains(f.log.String(), "already been") && !strings.Contains(f.log.String(), "replay") {
		t.Error("the log does not say why: ", f.log.String())
	}

	f.use(second)
	if st, cl := f.exchange("corp", "acme", pass, q.Get("code"), verify, back); st != 200 || cl["sub"] != "u1" {
		t.Errorf("a code from another bridge: %d %v", st, cl)
	}
	f.use(first)
	if st, _ := f.exchange("corp", "acme", pass, q.Get("code"), verify, back); st != http.StatusBadRequest {
		t.Error("a code works at two bridges")
	}

	// Many at the same moment: one wins.
	var won atomic.Int32
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			if err := pools[i%3].Consume("id-1", time.Now().Add(time.Minute)); err == nil {
				won.Add(1)
			} else if !errors.Is(err, saml.ErrAssertionReplayed) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Errorf("%d of 40 took the same assertion", won.Load())
	}
	if pools[0].Consume("old", time.Now().Add(-time.Second)) != nil || pools[1].Consume("old", time.Now().Add(time.Minute)) != nil {
		t.Error("an ID is free again when its time is over")
	}

	// What is stored helps nobody who reads the database.
	code, err := pools[0].put(t.Context(), answer{Claims: m{"email": "ann@corp.test"}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := pgx.Connect(t.Context(), at)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(t.Context())
	var plain int
	c.QueryRow(t.Context(), `SELECT count(*) FROM saml_once WHERE position('ann@corp'::bytea in value) > 0 OR id = $1::bytea`, []byte(code)).Scan(&plain)
	if plain != 0 {
		t.Error("the store holds a code or somebody's address")
	}
	c.Exec(t.Context(), `UPDATE saml_once SET until = now() - interval '1 second'`)
	if _, ok := pools[1].get(t.Context(), code); ok {
		t.Error("an old code")
	}

	// Without the store nothing is accepted.
	pools[0].pool.Close()
	if pools[0].Consume("id-2", time.Now().Add(time.Minute)) == nil {
		t.Error("an assertion passes unchecked")
	}
	b = f.browser()
	v = f.login(f.corp["corp"], f.begin(b, "corp", nil).Header.Get("Location"))
	if _, q := f.arrive(b, "corp", v); q.Get("code") != "" || q.Get("error") == "" {
		t.Errorf("without the store: %v", q)
	}
}

func TestStoreAddress(t *testing.T) {
	if _, err := newShared(t.Context(), "postgres://u:s3cret@127.0.0.1:1/x?connect_timeout=1&pool_max_conns=x", nil); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Error(err)
	}
	if _, err := newShared(t.Context(), "postgres://u:s3cret@127.0.0.1:1/x?connect_timeout=1", nil); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Error(err)
	}
}

package client_test

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/client"
)

// An application asks many questions at once. Each must not cost a new connection: that takes time, and in the end every port.
func TestConnectionsAreKept(t *testing.T) {
	var opened atomic.Int64
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"allowed":true}`))
	}))
	s.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			opened.Add(1)
		}
	}
	s.Start()
	defer s.Close()
	c, err := client.New(s.URL, client.Options{APIToken: "agt_x"})
	if err != nil {
		t.Fatal(err)
	}
	const at = 32
	var wg sync.WaitGroup
	for range at {
		wg.Go(func() {
			for range 50 {
				if _, err := c.Do(t.Context(), "GET", "/api/v1/me", nil, nil); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if n := opened.Load(); n > 2*at {
		t.Errorf("%d connections for %d at once", n, at)
	}
}

// An answer that is too long is an error with a reason, not half an answer.
func TestTooLongAnAnswer(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`"`))
		for range 65 {
			w.Write(bytes.Repeat([]byte("a"), 1<<20))
		}
		w.Write([]byte(`"`))
	}))
	defer s.Close()
	c, err := client.New(s.URL, client.Options{APIToken: "agt_x", Attempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	var out string
	if _, err := c.Do(t.Context(), "GET", "/api/v1/me", nil, &out); err == nil || !strings.Contains(err.Error(), "larger than 64 MiB") {
		t.Error(err)
	}
}

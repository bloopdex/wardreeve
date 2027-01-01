package client

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Keys are kept while the server is away, but not longer than an hour, and a request that somebody gave up spoils it for nobody.
func TestKeysOfTheServer(t *testing.T) {
	away, asked := false, 0
	k := keySet{fetch: func(ctx context.Context) (*jose.JSONWebKeySet, error) {
		asked++
		if away {
			return nil, errors.New("away")
		}
		return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "one", Key: []byte("k")}}}, ctx.Err()
	}}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	find := func(ctx context.Context, id string, found, fails bool, times int) {
		t.Helper()
		if key, err := k.find(ctx, id); (key != nil) != found || (err != nil) != fails || asked != times {
			t.Errorf("%s: %v %v, asked %d times", id, key != nil, err, asked)
		}
	}
	k.find(gone, "one") // the caller is gone, the keys are there for the next one
	find(t.Context(), "one", true, false, 1)
	find(t.Context(), "invented", false, false, 1)
	away = true
	k.at, k.last = k.at.Add(-50*time.Minute), k.last.Add(-50*time.Minute)
	find(t.Context(), "one", true, false, 2)
	find(t.Context(), "one", true, false, 2)
	k.at, k.last = k.at.Add(-11*time.Minute), k.last.Add(-time.Minute)
	find(t.Context(), "one", false, true, 3)
	find(t.Context(), "one", false, true, 3) // between two tries too
}

type silent struct{ asked atomic.Int32 }

func (s *silent) RoundTrip(r *http.Request) (*http.Response, error) {
	s.asked.Add(1)
	<-r.Context().Done()
	return nil, r.Context().Err()
}

// A server that says nothing keeps nobody waiting longer than one question takes, and nobody who needs no answer.
func TestSilentServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &silent{}
		c, err := New("https://id.test/t/a", Options{ClientID: "c", ClientSecret: "s", Attempts: 1, HTTP: &http.Client{Transport: server}})
		if err != nil {
			t.Fatal(err)
		}
		c.keys.set, c.keys.at = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "one", Key: []byte("k")}}}, time.Now()
		began := time.Now()
		took := func(what string, want time.Duration, fails bool, err error) {
			if d := time.Since(began); d != want || (err != nil) != fails {
				t.Errorf("%s: %v after %v", what, err, d)
			}
		}
		var all sync.WaitGroup
		for range 5 {
			all.Go(func() {
				_, err := c.Do(t.Context(), http.MethodGet, "/api/v1/me", nil, nil)
				took("token", 10*time.Second, true, err)
			})
			all.Go(func() {
				_, err := c.keys.find(t.Context(), "invented")
				took("unknown key", 10*time.Second, true, err)
			})
		}
		synctest.Wait()
		_, err = c.keys.find(t.Context(), "one")
		took("known key", 0, false, err)
		soon, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err = c.Do(soon, http.MethodGet, "/api/v1/me", nil, nil)
		took("token for somebody in a hurry", time.Second, true, err)
		all.Wait()
		if n := server.asked.Load(); n != 2 {
			t.Errorf("asked %d times", n)
		}
	})
}

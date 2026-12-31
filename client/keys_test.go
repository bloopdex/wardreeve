package client

import (
	"context"
	"errors"
	"testing"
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
	find(gone, "one", true, false, 1) // the caller is gone, the keys are there for the next one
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

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/crewjam/saml"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// answer is what a code stands for.
type answer struct {
	Asked  asked
	Claims map[string]any
}

// once holds what works a single time: codes until they are used, and the IDs of assertions that were.
// It never says that something is new when it cannot tell.
type once interface {
	saml.AssertionReplayCache
	put(ctx context.Context, x answer) (code string, err error)
	get(ctx context.Context, code string) (answer, bool)
}

const codeLife = time.Minute

// memory is for one bridge, and forgets when it stops.
type memory struct {
	mu    sync.Mutex
	codes map[string]answer
	until map[string]time.Time // of codes and of assertion IDs
	swept time.Time
}

func newMemory() *memory {
	return &memory{codes: map[string]answer{}, until: map[string]time.Time{}}
}

func (o *memory) sweep() {
	if time.Since(o.swept) < time.Minute {
		return
	}
	o.swept = time.Now()
	for k, t := range o.until {
		if o.swept.After(t) {
			delete(o.until, k)
			delete(o.codes, k)
		}
	}
}

func (o *memory) put(_ context.Context, x answer) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sweep()
	code := secret.Token()
	o.codes[code], o.until[code] = x, time.Now().Add(codeLife)
	return code, nil
}

func (o *memory) get(_ context.Context, code string) (answer, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	x, ok := o.codes[code]
	ok = ok && time.Now().Before(o.until[code])
	delete(o.codes, code)
	return x, ok
}

// Consume implements saml.AssertionReplayCache.
func (o *memory) Consume(id string, until time.Time) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sweep()
	if t, ok := o.until["saml "+id]; ok && time.Now().Before(t) {
		return saml.ErrAssertionReplayed
	}
	o.until["saml "+id] = until
	return nil
}

// shared keeps the same in PostgreSQL, for any number of bridges, and through restarts. Of a code it stores the hash, and
// what it stands for only encrypted. All times are those of the database.
type shared struct {
	pool *pgxpool.Pool
	box  *secret.Box

	mu    sync.Mutex
	swept time.Time
}

const kindCode = "saml-code"

func newShared(ctx context.Context, url string, box *secret.Box) (*shared, error) {
	c, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, errors.New("it is not an address of PostgreSQL") // the error itself can hold the password
	}
	c.MaxConns = 4
	c.ConnConfig.ConnectTimeout = 5 * time.Second
	p, err := pgxpool.NewWithConfig(ctx, c)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if _, err := p.Exec(ctx, `SELECT 1 FROM saml_once LIMIT 1`); err != nil { // so that a role without the right to create is enough later
		if _, err := p.Exec(ctx, `CREATE TABLE IF NOT EXISTS saml_once (id bytea PRIMARY KEY, until timestamptz NOT NULL, value bytea)`); err != nil {
			p.Close()
			return nil, fmt.Errorf("the table saml_once cannot be made: %w", err)
		}
	}
	return &shared{pool: p, box: box}, nil
}

const storeWait = 5 * time.Second

func (o *shared) sweep(ctx context.Context) {
	o.mu.Lock()
	due := time.Since(o.swept) > time.Minute
	if due {
		o.swept = time.Now()
	}
	o.mu.Unlock()
	if due {
		if _, err := o.pool.Exec(ctx, `DELETE FROM saml_once WHERE until < now() - interval '1 minute'`); err != nil {
			slog.Warn("old entries were not removed", "error", err)
		}
	}
}

func (o *shared) put(ctx context.Context, x answer) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, storeWait)
	defer cancel()
	o.sweep(ctx)
	raw, err := json.Marshal(x)
	if err != nil {
		return "", err
	}
	code := secret.Token()
	sealed, err := o.box.Seal(ctx, kindCode, uuid.Nil, code, raw)
	if err != nil {
		return "", err
	}
	_, err = o.pool.Exec(ctx, `INSERT INTO saml_once (id, until, value) VALUES ($1, now() + make_interval(secs => $2), $3)`, secret.Hash(code), codeLife.Seconds(), sealed)
	return code, err
}

func (o *shared) get(ctx context.Context, code string) (x answer, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, storeWait)
	defer cancel()
	var sealed []byte
	if err := o.pool.QueryRow(ctx, `DELETE FROM saml_once WHERE id = $1 AND until > now() AND value IS NOT NULL RETURNING value`, secret.Hash(code)).Scan(&sealed); err != nil {
		return x, false
	}
	raw, err := o.box.Open(ctx, kindCode, uuid.Nil, code, sealed)
	return x, err == nil && json.Unmarshal(raw, &x) == nil
}

// Consume implements saml.AssertionReplayCache. Without the database no assertion is accepted.
func (o *shared) Consume(id string, until time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), storeWait)
	defer cancel()
	c, err := o.pool.Exec(ctx, `INSERT INTO saml_once (id, until) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET until = excluded.until WHERE saml_once.until < now()`, secret.Hash("saml "+id), until)
	if err != nil {
		return fmt.Errorf("whether the assertion was used before cannot be told: %w", err)
	}
	if c.RowsAffected() == 0 {
		return saml.ErrAssertionReplayed
	}
	return nil
}

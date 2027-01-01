package testkit

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// cutter closes the connection just before the n-th query, as a database that dies there would.
type cutter struct{ left atomic.Int64 }

func (c *cutter) cut(ctx context.Context, conn *pgx.Conn) context.Context {
	if c.left.Add(-1) == 0 {
		conn.PgConn().Conn().Close()
	}
	return ctx
}
func (c *cutter) TraceQueryStart(ctx context.Context, conn *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return c.cut(ctx, conn)
}
func (c *cutter) TraceBatchStart(ctx context.Context, conn *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return c.cut(ctx, conn)
}
func (*cutter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData)     {}
func (*cutter) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}
func (*cutter) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData)     {}

// Cut runs try once for every query that it makes, each time with the connection closed just before that query (BEGIN and
// COMMIT count too), and then check, with a sound database. try says whether it failed.
func Cut(t *testing.T, d *db.DB, try func() error, check func(n int, err error)) {
	t.Helper()
	c, cfg, sound := &cutter{}, d.Pool.Config(), d.Pool
	cfg.ConnConfig.Tracer = c
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	failed := 0
	for n := 1; ; n++ {
		// A new connection makes queries of its own. Without one that waits, one query of try would never be the n-th.
		c.left.Store(0)
		if err := pool.Ping(context.Background()); err != nil {
			t.Fatal(err)
		}
		c.left.Store(int64(n))
		d.Pool = pool
		err := try()
		d.Pool = sound
		if err != nil {
			failed++
		}
		if check(n, err); c.left.Load() > 0 { // it needed fewer queries
			break
		}
	}
	if failed < 2 {
		t.Errorf("only %d tries failed: the connection was not cut where it matters", failed)
	}
}

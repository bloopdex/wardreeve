// Package db owns the PostgreSQL connection, migrations and the tenant boundary.
//
// All data access goes through InTenant, which sets the tenant for row-level security and hands
// out a Tx that carries the tenant ID. There is no way to query tenant tables without one;
// InPlatform exists for tenant administration only.
package db

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

const minServerVersion = 180000

// ErrNotFound is returned by One when no row matches.
var ErrNotFound = errors.New("not found")

// ErrStale says that a transaction worked with something that has changed since it read it. It is run again.
var ErrStale = errors.New("changed in the meantime")

type DB struct {
	Pool *pgxpool.Pool

	share int      // connections that one tenant may hold at a time: all but one in eight, so that the others always find one
	held  sync.Map // tenant to chan struct{} of that size
}

// Tx is a transaction bound to one tenant.
type Tx struct {
	pgx.Tx
	Tenant   uuid.UUID
	Revision int64 // set by BumpRevision
	changes  int
}

// Open connects as the runtime role and refuses roles that could bypass tenant isolation.
// setRole switches a privileged login to the runtime role; it exists for development and tests.
func Open(ctx context.Context, url string, setRole bool) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, errors.New("database URL is not valid") // the parser's message may contain the password
	}
	if cfg.ConnConfig.RuntimeParams["application_name"] == "" {
		cfg.ConnConfig.RuntimeParams["application_name"] = "wardreeve"
	}
	cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "30000"
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "30000"
	if cfg.ConnConfig.ConnectTimeout == 0 {
		cfg.ConnConfig.ConnectTimeout = connect
	}
	cfg.ConnConfig.DialFunc = dial
	// A standby can be behind, and would permit what was taken away. Whatever the address says, only a primary will do.
	asked := cfg.ConnConfig.ValidateConnect
	cfg.ConnConfig.ValidateConnect = func(ctx context.Context, c *pgconn.PgConn) error {
		if asked != nil {
			if err := asked(ctx, c); err != nil {
				return err
			}
		}
		return pgconn.ValidateConnectTargetSessionAttrsPrimary(ctx, c)
	}
	cfg.ShouldPing = func(context.Context, pgxpool.ShouldPingParams) bool { return false } // transaction finds out, and does not wait as long
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		for name, t := range map[string]struct {
			oid   uint32
			codec pgtype.Codec
		}{
			"json":  {pgtype.JSONOID, &pgtype.JSONCodec{Marshal: json.Marshal, Unmarshal: exactJSON}},
			"jsonb": {pgtype.JSONBOID, &pgtype.JSONBCodec{Marshal: json.Marshal, Unmarshal: exactJSON}},
		} {
			c.TypeMap().RegisterType(&pgtype.Type{Name: name, OID: t.oid, Codec: t.codec})
		}
		if !setRole {
			return nil
		}
		_, err := c.Exec(ctx, "SET ROLE wardreeve_runtime")
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	d := &DB{Pool: pool, share: max(1, int(cfg.MaxConns)-max(1, int(cfg.MaxConns)/8))}
	if err := d.check(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return d, nil
}

// Answers reports whether the database does. When all connections are in use that says nothing about the database, so
// then it asks over one of its own: a server that is busy must not be taken out, which would make the others busier.
func (d *DB) Answers(ctx context.Context) error {
	soon, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if d.Pool.Ping(soon) == nil {
		return nil
	}
	c, err := pgx.ConnectConfig(ctx, d.Pool.Config().ConnConfig)
	if err != nil {
		return err
	}
	return c.Close(ctx)
}

// exactJSON keeps numbers as they are stored: a float64 would change whole numbers beyond 2^53,
// and with them the decisions of policies that compare them.
func exactJSON(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	return d.Decode(v)
}

func (d *DB) check(ctx context.Context) error {
	var version, applied int
	var privileged bool
	err := d.Pool.QueryRow(ctx, `SELECT current_setting('server_version_num')::int,
		(SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
		OR EXISTS (SELECT 1 FROM pg_class WHERE relname = 'users' AND relnamespace = 'public'::regnamespace AND pg_has_role(current_user, relowner, 'USAGE'))`).
		Scan(&version, &privileged)
	if err != nil {
		return fmt.Errorf("database not reachable: %w", err)
	}
	if version < minServerVersion {
		return fmt.Errorf("PostgreSQL 18 or newer is required, found version number %d", version)
	}
	if privileged {
		return errors.New("the server's database role is a superuser, bypasses row-level security or owns the tables; " +
			"use a login role that is only a member of wardreeve_runtime")
	}
	if err := d.Pool.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&applied); err != nil {
		return fmt.Errorf("the database is not initialized; run `wardreeve migrate`: %w", err)
	}
	if want := latest(); applied != want {
		return fmt.Errorf("database schema is version %d, this program needs %d; run `wardreeve migrate`", applied, want)
	}
	return nil
}

func files() []string {
	names, _ := fs.Glob(migrations, "migrations/*.sql")
	return names // Glob sorts
}
func latest() int { return len(files()) }

// EnsureRole creates a role without login. An owner without the right to create roles is fine if it exists.
func EnsureRole(ctx context.Context, q interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, name string) error {
	_, err := q.Exec(ctx, `DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '`+name+`') THEN CREATE ROLE `+name+` NOLOGIN; END IF;
		EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$`)
	return err
}

// Migrate applies missing migrations as the owner role, all in one transaction, one process at a time.
func Migrate(ctx context.Context, ownerURL string) (from, to int, err error) {
	c, err := pgx.Connect(ctx, ownerURL)
	if err != nil {
		return 0, 0, fmt.Errorf("connect as owner: %w", err)
	}
	defer c.Close(ctx)
	var version int
	if err := c.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&version); err != nil {
		return 0, 0, err
	}
	if version < minServerVersion {
		return 0, 0, fmt.Errorf("PostgreSQL 18 or newer is required, found version number %d", version)
	}
	err = pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(748120931)`); err != nil {
			return err
		}
		// Whoever waits for a table makes everybody after it wait, so a running pg_dump would stop the servers for as long as it takes.
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '5s'`); err != nil {
			return err
		}
		// Roles are shared by all databases of the server.
		if err := EnsureRole(ctx, tx, "wardreeve_runtime"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version int PRIMARY KEY, at timestamptz NOT NULL DEFAULT now());
			GRANT SELECT ON schema_migrations TO wardreeve_runtime; GRANT USAGE ON SCHEMA public TO wardreeve_runtime`); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&from); err != nil {
			return err
		}
		names := files()
		if from > len(names) {
			return fmt.Errorf("database schema is version %d, newer than this program (%d)", from, len(names))
		}
		for i, name := range names[from:] {
			sql, _ := migrations.ReadFile(name)
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, from+i+1); err != nil {
				return err
			}
		}
		to = len(names)
		return nil
	})
	if e := new(pgconn.PgError); errors.As(err, &e) && e.Code == "55P03" {
		err = fmt.Errorf("something uses the tables, such as a running backup or an open transaction. Nothing was changed; try again when it has ended: %w", err)
	}
	return from, to, err
}

// Version returns the version of the tables, 0 without any, and the one that this program needs.
func Version(ctx context.Context, url string) (have, want int, err error) {
	c, err := pgx.Connect(ctx, url)
	if err != nil {
		return 0, 0, fmt.Errorf("connect: %w", err)
	}
	defer c.Close(ctx)
	err = c.QueryRow(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&have)
	if e := new(pgconn.PgError); errors.As(err, &e) && e.Code == "42P01" { // no such table
		err = nil
	}
	return have, latest(), err
}

// InTenant runs fn in a read-committed transaction for one tenant.
func (d *DB) InTenant(ctx context.Context, tenant uuid.UUID, fn func(*Tx) error) error {
	return d.run(ctx, tenant, "begin", fn)
}

// Snapshot runs fn read-only on a single snapshot.
func (d *DB) Snapshot(ctx context.Context, tenant uuid.UUID, fn func(*Tx) error) error {
	return d.run(ctx, tenant, "begin isolation level repeatable read read only", fn)
}

// Consistent runs fn on a single snapshot too, but lets it write.
func (d *DB) Consistent(ctx context.Context, tenant uuid.UUID, fn func(*Tx) error) error {
	return d.run(ctx, tenant, "begin isolation level repeatable read", fn)
}

func (d *DB) run(ctx context.Context, tenant uuid.UUID, begin string, fn func(*Tx) error) error {
	if tenant == uuid.Nil {
		return errors.New("db: no tenant")
	}
	places, ok := d.held.Load(tenant)
	if !ok {
		places, _ = d.held.LoadOrStore(tenant, make(chan struct{}, d.share))
	}
	mine := places.(chan struct{})
	soon, cancel := context.WithTimeout(ctx, turn)
	defer cancel()
	select {
	case mine <- struct{}{}:
		defer func() { <-mine }()
	case <-soon.Done():
		return fmt.Errorf("the tenant uses all the connections it may have: %w", soon.Err())
	}
	for attempt := 0; ; attempt++ {
		err := d.transaction(ctx, begin+"; set local app.tenant = '"+tenant.String()+"'", func(tx pgx.Tx) error { return fn(&Tx{Tx: tx, Tenant: tenant}) })
		if attempt < 3 && retryable(err) {
			time.Sleep(time.Duration(10<<attempt) * time.Millisecond)
			continue
		}
		return err
	}
}

// InPlatform gives access to the tenants table and nothing else.
func (d *DB) InPlatform(ctx context.Context, fn func(pgx.Tx) error) error {
	return d.transaction(ctx, "begin; set local app.platform = 'on'", fn)
}

// transaction runs fn after begin, which goes in one message. Until fn runs nothing has happened, so if a connection does
// not even start a transaction, because the database has moved to another machine, the next one is tried. A database that
// restarted has closed all that were waiting in the pool. That shows at once, so they are passed over however many they are;
// only those that fall silent cost time, and end it after four.
func (d *DB) transaction(ctx context.Context, begin string, fn func(pgx.Tx) error) error {
	silent := 0
	for closed := int32(0); ; closed++ {
		soon, cancel := context.WithTimeout(ctx, turn)
		c, err := d.Pool.Acquire(soon)
		cancel()
		if err != nil {
			return fmt.Errorf("no connection to the database was free: %w", err)
		}
		start := time.Now()
		soon, cancel = context.WithTimeout(ctx, patience)
		tx, err := c.BeginTx(soon, pgx.TxOptions{BeginQuery: begin})
		cancel()
		if err != nil {
			if !c.Conn().IsClosed() {
				c.Release()
				return err
			}
			c.Hijack() // Release would keep its place in the pool until the end is confirmed, for up to 15 seconds
			if time.Since(start) > patience/2 {
				silent++
			}
			if silent < 4 && closed < d.Pool.Config().MaxConns+3 && ctx.Err() == nil {
				continue
			}
			return err
		}
		defer c.Release()
		defer tx.Rollback(ctx) // does nothing after Commit
		if err := fn(tx); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
}

// BumpRevision must be the first write of every authorization change. It locks the tenant's
// revision row, so such changes run one after another and see each other's results.
func (t *Tx) BumpRevision(ctx context.Context) error {
	if t.Revision != 0 {
		return nil
	}
	return t.QueryRow(ctx, `UPDATE tenants SET revision = revision + 1 WHERE id = $1 RETURNING revision`, t.Tenant).Scan(&t.Revision)
}

// Full means that a tenant has as much of something as the platform's operator allows it.
type Full struct {
	What string
	Max  int
}

func (f Full) Error() string {
	return fmt.Sprintf("this tenant may have %d %s, and has them; the platform's administrators can raise the limit", f.Max, f.What)
}

// limited names what can be counted, and where it is.
var limited = map[string]struct{ limit, table string }{"users": {"users", "users"}, "applications": {"applications", "applications"}, "relationships": {"relationships", "tuples"},
	"names of objects": {"relationships", "object_names"}}

// Room fails if the tenant has more of something than it may. It is called after adding.
func (t *Tx) Room(ctx context.Context, what string) error {
	var most *int
	var over bool
	err := t.QueryRow(ctx, `SELECT m, m IS NOT NULL AND (SELECT count(*) FROM (SELECT 1 FROM `+limited[what].table+` WHERE tenant_id = $1 LIMIT m::bigint + 1)) > m
		FROM (SELECT (limits->>$2)::int AS m FROM tenants WHERE id = $1)`, t.Tenant, limited[what].limit).Scan(&most, &over)
	if err != nil || !over {
		return err
	}
	return Full{what, *most}
}

// Savepoint runs fn so that its error undoes only what fn did.
func (t *Tx) Savepoint(ctx context.Context, fn func(*Tx) error) error {
	inner := *t
	err := pgx.BeginFunc(ctx, t.Tx, func(tx pgx.Tx) error {
		inner.Tx = tx
		return fn(&inner)
	})
	if err == nil {
		t.Revision, t.changes = inner.Revision, inner.changes
	}
	return err
}

// Note writes something that is nice to know and never worth a failure: a database that only reads still answers.
func (t *Tx) Note(ctx context.Context, sql string, args ...any) {
	if err := t.Savepoint(ctx, func(tx *Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
		slog.WarnContext(ctx, "not noted", "error", err)
	}
}

// Change records one entry of the change feed under the transaction's revision.
func (t *Tx) Change(ctx context.Context, kind string, data any) error {
	if t.Revision == 0 {
		return errors.New("db: Change before BumpRevision")
	}
	t.changes++
	_, err := t.Exec(ctx, `INSERT INTO changes (tenant_id, revision, n, kind, data) VALUES ($1,$2,$3,$4,$5)`, t.Tenant, t.Revision, t.changes, kind, data)
	return err
}

// Live is the condition under which an account works, for users AS u: nobody suspended it, and it has not
// come to its end. Every query that lets somebody in uses it.
const Live = `u.status = 'active' AND coalesce(u.valid_until > now(), true)`

// Status is the status of an account as SQL. One whose end has passed is suspended, even before the job
// that writes it down.
const Status = `CASE WHEN status = 'active' AND valid_until <= now() THEN 'suspended' ELSE status END`

// Querier is a pool, connection or transaction.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// One reads exactly one row into T by column name.
func One[T any](ctx context.Context, q Querier, sql string, args ...any) (T, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		var zero T
		return zero, err
	}
	v, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[T])
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return v, err
}

// All reads every row into T by column name.
func All[T any](ctx context.Context, q Querier, sql string, args ...any) ([]T, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[T])
}

// Column reads a single column.
func Column[T any](ctx context.Context, q Querier, sql string, args ...any) ([]T, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[T])
}

// Violates reports a violated unique or foreign key, matching part of the constraint name.
func Violates(err error, constraint string) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && strings.HasPrefix(pg.Code, "23") && strings.Contains(pg.ConstraintName, constraint)
}

// BadText reports text that the database cannot store: a NUL character or invalid UTF-8.
func BadText(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (pg.Code == "22021" || pg.Code == "22P05")
}

func retryable(err error) bool {
	var pg *pgconn.PgError
	return errors.Is(err, ErrStale) || errors.As(err, &pg) && (pg.Code == "40001" || pg.Code == "40P01")
}

// Severity is the level at which to log that a request failed. A caller who went away is no failure of ours.
func Severity(ctx context.Context) slog.Level {
	if errors.Is(ctx.Err(), context.Canceled) {
		return slog.LevelInfo
	}
	return slog.LevelError
}

// UUIDs are the IDs among texts, to compare with a column of that type: as text, no index helps.
func UUIDs(texts []string) []uuid.UUID {
	out := []uuid.UUID{}
	for _, t := range texts {
		if id, err := uuid.Parse(t); err == nil && id.String() == t {
			out = append(out, id)
		}
	}
	return out
}

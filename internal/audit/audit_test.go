package audit_test

import (
	"cmp"
	"context"
	"errors"
	"testing"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestMain(m *testing.M) { m.Run(); testkit.DropTemplate() }

func TestChain(t *testing.T) {
	url := testkit.Database(t)
	ctx := audit.WithOrigin(context.Background(), "user:1", "203.0.113.7", "test")
	d, err := db.Open(ctx, url, true)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Pool.Close()
	tenant := testkit.Tenant(t, d, "aa")
	in := func(fn func(*db.Tx) error) {
		t.Helper()
		if err := d.InTenant(ctx, tenant, fn); err != nil {
			t.Fatal(err)
		}
	}
	verify := func(cp *audit.Checkpoint) (r audit.Report) {
		in(func(tx *db.Tx) (err error) { r, err = audit.Verify(ctx, tx, cp); return })
		return
	}
	person := uuid.New()
	record := func(n int) {
		in(func(tx *db.Tx) error {
			for i := range n {
				if err := audit.Record(ctx, tx, audit.Event{Type: "user.updated", Target: "user:2", User: person,
					Data: map[string]any{"i": i, "z": 1.5, "a": "é<"}, Personal: map[string]any{"email": "a@example.com"}}); err != nil {
					return err
				}
			}
			return nil
		})
	}
	seal := func() { in(func(tx *db.Tx) error { _, err := audit.Seal(ctx, tx); return err }) }
	record(3)
	seal()
	var cp audit.Checkpoint
	in(func(tx *db.Tx) (err error) { cp, err = audit.Head(ctx, tx); return })
	record(2)
	if r := verify(&cp); !r.OK || r.Events != 3 || r.Unsealed != 2 {
		t.Fatalf("%+v", r)
	}
	seal()
	if r := verify(&cp); !r.OK || r.Events != 5 || r.Seals != 2 || r.Erased != 0 {
		t.Fatalf("%+v", r)
	}
	// A chain that somebody computed anew agrees with itself, but not with the checkpoint kept outside.
	if r := verify(&audit.Checkpoint{N: cp.N, Hash: make([]byte, 32)}); r.OK {
		t.Error("a rewritten chain was not detected")
	}
	// ID-05: erasure removes the personal part and the chain still verifies.
	in(func(tx *db.Tx) error { return audit.Erase(ctx, tx, person) })
	if r := verify(&cp); !r.OK || r.Erased != 5 {
		t.Fatalf("%+v", r)
	}
	// An event and its cause commit or vanish together (AU-01).
	boom := errors.New("boom")
	if err := d.InTenant(ctx, tenant, func(tx *db.Tx) error {
		audit.Record(ctx, tx, audit.Event{Type: "x"})
		return boom
	}); err != boom {
		t.Fatal(err)
	}
	if r := verify(nil); r.Unsealed != 0 {
		t.Fatal("event survived a rollback")
	}

	// AU-02: even the owner of the database cannot edit, delete, reorder or truncate unnoticed.
	owner, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	for name, sql := range map[string]string{
		"edit":     `UPDATE audit_events SET actor = 'user:9' WHERE seal = 1 AND pos = 0`,
		"delete":   `DELETE FROM audit_events WHERE seal = 1 AND pos = 1`,
		"reorder":  `UPDATE audit_events SET pos = 9 - pos WHERE seal = 1`,
		"truncate": `DELETE FROM audit_events; DELETE FROM audit_seals`,
		"personal": `INSERT INTO audit_personal (tenant_id, event_id, user_id, salt, data) SELECT tenant_id, id, gen_random_uuid(), '\x00', '{"email": "b@example.com"}' FROM audit_events WHERE seal = 1 AND pos = 0`,
		"reseal":   `UPDATE audit_seals SET hash = '\x00' WHERE n = 1`,
	} {
		tx, _ := owner.Begin(ctx)
		if _, err := tx.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER USER; ALTER TABLE audit_seals DISABLE TRIGGER USER; `+sql); err != nil {
			t.Fatal(name, err)
		}
		r, err := audit.Verify(ctx, &db.Tx{Tx: tx, Tenant: tenant}, &cp)
		if err != nil || r.OK {
			t.Errorf("%s was not detected: %+v %v", name, r, err)
		}
		tx.Rollback(ctx)
	}
	if r := verify(&cp); !r.OK {
		t.Fatalf("after rollback: %+v", r)
	}
}

// Old events leave the log only by the tenant's own rule, never within a year, and the rest still verifies.
func TestShorten(t *testing.T) {
	url := testkit.Database(t)
	ctx := context.Background()
	d, err := db.Open(ctx, url, true)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Pool.Close()
	tenant := testkit.Tenant(t, d, "aa")
	owner, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	in := func(fn func(*db.Tx) error) error { return d.InTenant(ctx, tenant, fn) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec(`ALTER TABLE audit_events DISABLE TRIGGER USER; ALTER TABLE audit_seals DISABLE TRIGGER USER`)
	heads := map[int]audit.Checkpoint{}
	for _, days := range []int{800, 500, 400, 366, 300, 1} { // six seals of two events each
		must(in(func(tx *db.Tx) error {
			for range 2 {
				if err := audit.Record(ctx, tx, audit.Event{Type: "x", Target: "user:2", Personal: map[string]any{"email": "a@example.com"}}); err != nil {
					return err
				}
			}
			return nil
		}))
		exec(`UPDATE audit_events SET at = now() - make_interval(days => $1) WHERE seal IS NULL AND type = 'x'`, days)
		must(in(func(tx *db.Tx) error {
			if _, err := audit.Seal(ctx, tx); err != nil {
				return err
			}
			heads[days], err = audit.Head(ctx, tx)
			return err
		}))
		exec(`UPDATE audit_seals SET at = now() - make_interval(days => $1) WHERE hash = $2`, days, heads[days].Hash)
	}
	verify := func(cp *audit.Checkpoint) (r audit.Report) {
		t.Helper()
		must(in(func(tx *db.Tx) (err error) { r, err = audit.Verify(ctx, tx, cp); return }))
		return
	}
	shorten := func(days int) (n int, err error) {
		for more := true; more && err == nil; n++ {
			err = in(func(tx *db.Tx) (err error) { more, err = audit.Shorten(ctx, tx, days); return })
		}
		return n - 1, err
	}
	remove := func(days int) int64 {
		var n int64
		undo := errors.New("undo")
		if err := in(func(tx *db.Tx) error {
			c, err := tx.Exec(ctx, `DELETE FROM audit_events WHERE at < now() - make_interval(days => $1)`, days)
			n = c.RowsAffected()
			return cmp.Or(err, undo)
		}); err != undo {
			t.Fatal(err)
		}
		return n
	}
	// The database refuses all of it until the tenant has said so, and then what is younger than a year.
	if n := remove(0); n != 0 {
		t.Fatalf("the server could delete %d events of a tenant that keeps them", n)
	}
	if _, err := shorten(400); err == nil {
		t.Fatal("it was shortened without the setting")
	}
	if r := verify(nil); !r.OK || r.Events != 12 || !r.Begins.IsZero() {
		t.Fatalf("%+v", r)
	}
	exec(`UPDATE tenants SET settings = '{"audit": {"keep_days": 30}}' WHERE id = $1`, tenant) // not by the API
	if n := remove(0); n != 8 {
		t.Fatalf("the server could delete %d events, want the 8 that are older than a year", n)
	}
	if _, err := shorten(30); err == nil {
		t.Fatal("events of the last year were deleted")
	}
	exec(`UPDATE tenants SET settings = '{"audit": {"keep_days": 450}}' WHERE id = $1`, tenant)
	if n, err := shorten(450); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if n, err := shorten(450); err != nil || n != 0 { // nothing left to do, and no further event
		t.Fatal(n, err)
	}
	for days, ok := range map[int]bool{800: false, 500: true, 400: true, 1: true} { // 500: the very place of the cut
		cp := heads[days]
		if r := verify(&cp); r.OK != ok || r.Begins.IsZero() || ok && (r.Events != 8 || r.Seals != 4 || r.Unsealed != 1) {
			t.Errorf("checkpoint of %d days ago: %+v", days, r)
		}
	}
	wrong := heads[500]
	wrong.Hash = heads[400].Hash
	if r := verify(&wrong); r.OK {
		t.Error("another chain before the cut was not noticed")
	}
	// Once more, after the event about the first cut was sealed.
	must(in(func(tx *db.Tx) error { _, err := audit.Seal(ctx, tx); return err }))
	exec(`UPDATE tenants SET settings = '{"audit": {"keep_days": 365}}' WHERE id = $1`, tenant)
	if n, err := shorten(365); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if r := verify(nil); !r.OK || r.Events != 5 || r.Erased != 0 {
		t.Fatalf("%+v", r)
	}
	var left int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM audit_personal`).Scan(&left); err != nil || left != 4 {
		t.Fatal("personal parts left: ", left, err)
	}
	// Somebody else cuts: not by the rule. First in the middle, where the chain before the hole is still good.
	hole, err := owner.Begin(ctx)
	must(err)
	_, err = hole.Exec(ctx, `DELETE FROM audit_events WHERE seal = 6; DELETE FROM audit_seals WHERE n = 6`)
	must(err)
	if r, err := audit.Verify(ctx, &db.Tx{Tx: hole, Tenant: tenant}, nil); err != nil || r.OK || r.Problem != "seal 6 is missing" {
		t.Errorf("a hole was not noticed: %+v %v", r, err)
	}
	must(hole.Rollback(ctx))
	exec(`DELETE FROM audit_events WHERE seal = 5; DELETE FROM audit_seals WHERE n = 5`)
	if r := verify(nil); r.OK {
		t.Error("a cut by hand was not noticed")
	}
}

package audit_test

import (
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

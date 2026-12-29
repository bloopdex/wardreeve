package keys_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/testkit"
)

var ctx = context.Background()

func TestMain(m *testing.M) { m.Run(); testkit.DropTemplate() }

func TestLifecycle(t *testing.T) {
	d := testkit.Open(t)
	a, b := testkit.Tenant(t, d, "aa"), testkit.Tenant(t, d, "bb")
	box, _ := secret.NewBox(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))
	s := &keys.Service{Box: box}
	do := func(tenant [16]byte, fn func(*db.Tx) error) {
		t.Helper()
		if err := d.InTenant(ctx, tenant, fn); err != nil {
			t.Fatal(err)
		}
	}
	do(a, func(tx *db.Tx) error { return s.Init(ctx, tx) })
	do(b, func(tx *db.Tx) error { return s.Init(ctx, tx) })
	claims := map[string]string{"sub": "x"}
	sign := func(alg string) (tok string) {
		do(a, func(tx *db.Tx) (err error) { tok, err = s.Sign(ctx, tx, alg, "at+jwt", claims); return })
		return
	}
	verify := func(tenant [16]byte, tok, typ string) (err error) {
		do(tenant, func(tx *db.Tx) error { err = s.Verify(ctx, tx, tok, typ, &map[string]string{}); return nil })
		return
	}
	for _, alg := range keys.Algorithms {
		tok := sign(alg)
		if err := verify(a, tok, "at+jwt"); err != nil {
			t.Fatal(alg, err)
		}
		if err := verify(b, tok, "at+jwt"); !errors.Is(err, keys.ErrInvalid) {
			t.Errorf("%s: tenant b accepted a token of tenant a: %v", alg, err)
		}
		if err := verify(a, tok, "JWT"); !errors.Is(err, keys.ErrInvalid) {
			t.Errorf("%s: accepted as another token type", alg)
		}
		if err := verify(a, tok[:len(tok)-6]+"AAAAAA", "at+jwt"); !errors.Is(err, keys.ErrInvalid) {
			t.Errorf("%s: accepted a damaged signature", alg)
		}
	}
	none := "eyJhbGciOiJub25lIiwidHlwIjoiYXQrand0In0.eyJzdWIiOiJ4In0."
	if err := verify(a, none, "at+jwt"); !errors.Is(err, keys.ErrInvalid) {
		t.Error("alg none accepted")
	}

	// KY-01: rotation keeps old tokens valid; the new key was already published.
	old := sign("ES256")
	var before, after []string
	list := func(out *[]string) {
		do(a, func(tx *db.Tx) error {
			set, err := s.JWKS(ctx, tx)
			for _, k := range set.Keys {
				if !k.IsPublic() {
					t.Fatal("private key published")
				}
				*out = append(*out, k.KeyID)
			}
			return err
		})
	}
	list(&before)
	do(a, func(tx *db.Tx) error { return s.Rotate(ctx, tx, "ES256") })
	fresh := sign("ES256")
	if err := verify(a, old, "at+jwt"); err != nil {
		t.Error("rotation broke an existing token", err)
	}
	list(&after)
	if len(before) != 6 || len(after) != 7 {
		t.Errorf("published keys %d then %d", len(before), len(after))
	}
	// Emergency: revoking the active key kills its tokens and signing goes on with the next key.
	var active string
	do(a, func(tx *db.Tx) error {
		infos, err := s.List(ctx, tx)
		for _, k := range infos {
			if k.Alg == "ES256" && k.State == "active" {
				active = k.ID
			}
		}
		return err
	})
	do(a, func(tx *db.Tx) error { return s.Revoke(ctx, tx, active) })
	if err := verify(a, fresh, "at+jwt"); !errors.Is(err, keys.ErrInvalid) {
		t.Error("token of a revoked key still verifies")
	}
	if err := verify(a, sign("ES256"), "at+jwt"); err != nil {
		t.Error(err)
	}
	// Due rotation by age.
	owner := func(sql string) { do(a, func(tx *db.Tx) error { _, err := tx.Exec(ctx, sql, a); return err }) }
	owner(`UPDATE signing_keys SET activated_at = now() - interval '91 days', created_at = created_at - interval '91 days' WHERE tenant_id = $1 AND alg = 'RS256'`)
	tok := sign("RS256")
	do(a, func(tx *db.Tx) error { return s.Maintain(ctx, tx) })
	if sign("RS256")[:60] == tok[:60] {
		t.Error("key older than 90 days was not rotated")
	}
	do(a, func(tx *db.Tx) error {
		n, err := db.Column[int](ctx, tx, `SELECT count(*)::int FROM signing_keys WHERE tenant_id = $1 AND state IN ('retired','revoked') AND private IS NOT NULL`, a)
		if err == nil && n[0] != 0 {
			t.Error("a key that no longer signs kept its private part")
		}
		return err
	})
}

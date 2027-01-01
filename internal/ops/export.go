package ops

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// format 1 is one JSON object per line: a head, rows in an order that satisfies the foreign keys,
// and a tail with the number of rows, so that a file cut short is noticed.
const format = "tenant-export/1"

type head struct {
	Format  string    `json:"format"`
	Schema  int       `json:"schema"`
	Secrets bool      `json:"secrets"`
	At      time.Time `json:"at"`
}

type line struct {
	Table string          `json:"table,omitempty"`
	Row   json.RawMessage `json:"row,omitempty"`
	End   bool            `json:"end,omitempty"`
	Rows  int             `json:"rows,omitempty"`
}

// moved lists the tables of an export and the columns that hold secrets or hashes of secrets.
// A table with "*" is left out as a whole when secrets are.
var moved = []struct {
	name   string
	secret []string
}{
	{"tenants", nil}, {"logos", nil}, {"mail_texts", nil}, {"tenant_domains", []string{"token"}}, {"users", nil}, {"groups", nil},
	{"passwords", []string{"hash"}}, {"passkeys", nil}, {"totps", []string{"secret"}}, {"recovery_codes", []string{"*"}}, {"api_tokens", []string{"hash"}}, {"devices", []string{"hash"}},
	{"roles", nil}, {"sod_rules", nil}, {"applications", nil}, {"policy_versions", nil}, {"clients", []string{"secrets"}}, {"consents", nil},
	{"signing_keys", []string{"private"}}, {"connections", []string{"secret"}}, {"external_identities", nil},
	{"tuples", nil}, {"object_names", nil}, {"delegations", []string{"token_hash"}}, {"access_requests", nil}, {"approvals", nil}, {"reviews", nil}, {"review_items", nil}, {"permission_usage", nil},
	{"audit_events", nil}, {"audit_personal", nil}, {"audit_seals", nil}, {"webhooks", []string{"secret"}},
}

// left stays behind on purpose: people sign in again after a move.
var left = []string{"one_time_tokens", "throttles", "sessions", "login_flows", "grants", "auth_codes", "refresh_tokens", "access_tokens", "device_codes", "pushed_requests", "seen_ids", "changes", "decision_log", "outbox", "agents", "marks"}

func column(table string) string {
	if table == "tenants" {
		return "id"
	}
	return "tenant_id"
}

// Export writes one consistent state of a tenant. With secrets, encrypted values stay encrypted
// under the master key; the file still holds password hashes and must be kept like a backup.
func Export(ctx context.Context, d *db.DB, tenant uuid.UUID, w io.Writer, secrets bool) error {
	out := bufio.NewWriterSize(w, 64<<10)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	n := 0
	err := d.Snapshot(ctx, tenant, func(tx *db.Tx) error {
		var schema int
		if err := tx.QueryRow(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&schema); err != nil {
			return err
		}
		if err := enc.Encode(head{format, schema, secrets, time.Now().UTC()}); err != nil {
			return err
		}
		for _, t := range moved {
			drop := t.secret
			if secrets {
				drop = nil
			}
			if slices.Contains(drop, "*") {
				continue
			}
			if drop == nil {
				drop = []string{}
			}
			// In pieces, because a statement may not take longer than 30 seconds, and a large table does.
			if _, err := tx.Exec(ctx, `DECLARE part NO SCROLL CURSOR FOR SELECT to_jsonb(t) - $2::text[] FROM `+pgx.Identifier{t.name}.Sanitize()+` t WHERE `+column(t.name)+` = $1`, tenant, drop); err != nil {
				return err
			}
			for got := some; got == some; {
				rows, err := tx.Query(ctx, `FETCH `+strconv.Itoa(some)+` FROM part`)
				if err != nil {
					return err
				}
				got = 0
				for rows.Next() {
					l := line{Table: t.name}
					if err := rows.Scan(&l.Row); err != nil {
						rows.Close()
						return err
					}
					n++
					got++
					if err := enc.Encode(l); err != nil {
						rows.Close()
						return err
					}
				}
				if err := rows.Err(); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `CLOSE part`); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := enc.Encode(line{End: true, Rows: n}); err != nil {
		return err
	}
	return out.Flush()
}

// Import creates the tenant of an export made with secrets. It must not exist here, the schema
// versions must be equal, and this installation must have the other one's master key among its own;
// Rekey then makes that key unnecessary.
func Import(ctx context.Context, d *db.DB, box *secret.Box, r io.Reader) (uuid.UUID, error) {
	in := json.NewDecoder(bufio.NewReaderSize(r, 64<<10))
	var h head
	if err := in.Decode(&h); err != nil || h.Format != format {
		return uuid.Nil, errors.New("this is not a tenant export")
	}
	if !h.Secrets {
		return uuid.Nil, errors.New("the export has no secrets, so nobody could sign in; make it with `wardreeve tenant export --secrets`")
	}
	var first line
	var t struct {
		ID uuid.UUID `json:"id"`
	}
	if err := in.Decode(&first); err != nil || first.Table != "tenants" || json.Unmarshal(first.Row, &t) != nil {
		return uuid.Nil, errors.New("the export does not begin with its tenant")
	}
	known := map[string]string{}
	for _, m := range moved {
		known[m.name] = column(m.name)
	}
	err := d.InTenant(ctx, t.ID, func(tx *db.Tx) error {
		var schema int
		if err := tx.QueryRow(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&schema); err != nil {
			return err
		}
		if schema != h.Schema {
			return fmt.Errorf("the export has schema version %d and this installation %d; bring both to the same version first", h.Schema, schema)
		}
		n := 0
		for l := first; !l.End; {
			key, ok := known[l.Table]
			if !ok {
				return fmt.Errorf("unknown table %q", l.Table)
			}
			if l.Table == "passwords" { // a crafted hash would make every sign-in expensive
				var p struct{ Hash string }
				if err := json.Unmarshal(l.Row, &p); err != nil {
					return fmt.Errorf("passwords: %w", err)
				}
				if err := authn.CheckHash(p.Hash); err != nil {
					return fmt.Errorf("passwords: %w", err)
				}
			}
			name := pgx.Identifier{l.Table}.Sanitize()
			c, err := tx.Exec(ctx, `INSERT INTO `+name+` SELECT * FROM jsonb_populate_record(null::`+name+`, $1::jsonb) x WHERE x.`+key+` = $2`, l.Row, t.ID)
			if err != nil {
				return fmt.Errorf("%s: %w", l.Table, err)
			}
			if c.RowsAffected() != 1 {
				return fmt.Errorf("%s: a row belongs to another tenant", l.Table)
			}
			n++
			l = line{}
			if err := in.Decode(&l); err != nil {
				return fmt.Errorf("the export is cut short after %d rows", n)
			}
			if l.End && l.Rows != n {
				return fmt.Errorf("the export has %d rows instead of %d", n, l.Rows)
			}
		}
		// Every sealed value must open here, or the tenant would arrive broken.
		if _, err := reseal(ctx, tx, box, true); err != nil {
			return err
		}
		// Consistency tokens and copies made before the move must not be taken for current. The seconds since 2027, so that the
		// same file brings another number the second time.
		if _, err := tx.Exec(ctx, `UPDATE tenants SET epoch = greatest(epoch + 1, (extract(epoch FROM now()) - 1798761600)::int) WHERE id = $1`, tx.Tenant); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{Type: "tenant.imported", Target: "tenant:" + t.ID.String(), Data: map[string]any{"exported_at": h.At, "rows": n}})
	})
	if db.Violates(err, "") {
		err = fmt.Errorf("the tenant, its short name or one of its host names exists here already: %w", err)
	}
	return t.ID, err
}

// sealed lists where encrypted values are: table, column, and the purpose they are bound to.
var sealed = map[string][2]string{"totps": {"secret", "totp"}, "connections": {"secret", "connection"}, "signing_keys": {"private", "signing-key"}, "webhooks": {"secret", "webhook"}}

// Rekey encrypts everything of a tenant under the first master key. Afterwards the older ones are
// not needed any more. It can run while the server works.
func Rekey(ctx context.Context, d *db.DB, box *secret.Box, tenant uuid.UUID) (n int, err error) {
	err = d.InTenant(ctx, tenant, func(tx *db.Tx) error {
		n, err = reseal(ctx, tx, box, false)
		return err
	})
	return n, err
}

// CheckSecrets reports whether everything encrypted for a tenant can be opened.
func CheckSecrets(ctx context.Context, d *db.DB, box *secret.Box, tenant uuid.UUID) error {
	return d.InTenant(ctx, tenant, func(tx *db.Tx) error { _, err := reseal(ctx, tx, box, true); return err })
}

func reseal(ctx context.Context, tx *db.Tx, box *secret.Box, onlyCheck bool) (n int, err error) {
	for _, table := range slices.Sorted(maps.Keys(sealed)) {
		col, purpose := sealed[table][0], sealed[table][1]
		rows, err := db.All[struct {
			ID    string
			Value []byte
		}](ctx, tx, `SELECT id::text AS id, `+col+` AS value FROM `+table+` WHERE tenant_id = $1 AND `+col+` IS NOT NULL FOR UPDATE`, tx.Tenant)
		if err != nil {
			return n, err
		}
		for _, r := range rows {
			v, changed, err := box.Reseal(ctx, purpose, tx.Tenant, r.ID, r.Value)
			if err != nil {
				return n, fmt.Errorf("%s %s: %w", table, r.ID, err)
			}
			if !changed || onlyCheck {
				continue
			}
			n++
			if _, err := tx.Exec(ctx, `UPDATE `+table+` SET `+col+` = $3 WHERE tenant_id = $1 AND id::text = $2`, tx.Tenant, r.ID, v); err != nil {
				return n, err
			}
		}
	}
	rows, err := db.All[struct {
		ID    string
		Value []byte
	}](ctx, tx, `SELECT id::text AS id, decode(payload->>'sealed', 'base64') AS value FROM outbox WHERE tenant_id = $1 AND payload ? 'sealed' FOR UPDATE`, tx.Tenant)
	if err != nil {
		return n, err
	}
	for _, r := range rows {
		v, changed, err := box.Reseal(ctx, "outbox", tx.Tenant, r.ID, r.Value)
		if err != nil {
			return n, err
		}
		if changed && !onlyCheck {
			n++
			if _, err := tx.Exec(ctx, `UPDATE outbox SET payload = jsonb_build_object('sealed', encode($3::bytea, 'base64')) WHERE tenant_id = $1 AND id::text = $2`, tx.Tenant, r.ID, v); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

// Comeback says what a restored backup has brought back to one tenant.
type Comeback struct {
	Tenant    string    `json:"-"`
	Until     time.Time `json:"until"` // the last thing in the backup; what happened later is unknown
	Voided    bool      `json:"voided"`
	Tokens    int       `json:"tokens"` // API tokens, and people with recovery codes: ended if Voided
	Codes     int       `json:"codes"`
	Secrets   int       `json:"secrets"` // clients with a secret
	Suspended int       `json:"suspended"`
	Invited   int       `json:"invited"` // their links are gone
	Roles     int       `json:"roles"`   // role assignments
}

func (c Comeback) String() string {
	ended := "still work; if one was withdrawn after the backup, withdraw it again"
	if c.Voided {
		ended = "were ended, because some may have been withdrawn or used after the backup: make new ones"
	}
	return fmt.Sprintf(`  The data ends at %s. What was changed after that is as it was before:
  - %d API tokens and the recovery codes of %d people %s.
  - %d clients have the secrets of then. Replace those that were replaced since.
  - %d role assignments and %d suspensions are as they were then. People dismissed since then can sign in: suspend them again.
  - %d invited people need a new link.
  Until somebody confirms on the overview of the console that this was gone through, it is shown there.
`, c.Until.UTC().Format(time.RFC3339), c.Tokens, c.Codes, ended, c.Secrets, c.Roles, c.Suspended, c.Invited)
}

// Restored must run after a restore from backup. Revisions repeat, so old consistency tokens and remote
// copies must stop being accepted; and the backup holds sessions, tokens and links that were ended or
// used after it was made. People sign in again, as after a move, and applications are told. If changes were lost, API tokens
// and recovery codes end too: some may have been withdrawn or used since, and nobody can tell which.
func Restored(ctx context.Context, d *db.DB, lost bool) (all []Comeback, err error) {
	ts, err := tenant.List(ctx, d)
	if err != nil {
		return nil, err
	}
	for _, t := range ts {
		var c Comeback
		if err := d.InTenant(ctx, t.ID, func(tx *db.Tx) error {
			c = Comeback{Tenant: t.Slug, Voided: lost}
			if err := tx.QueryRow(ctx, `SELECT (SELECT coalesce(max(at), now()) FROM audit_events WHERE tenant_id = $1 AND type <> 'tenant.restored'),
				(SELECT count(*) FROM api_tokens WHERE tenant_id = $1 AND revoked_at IS NULL AND expires_at > now()),
				(SELECT count(DISTINCT user_id) FROM recovery_codes WHERE tenant_id = $1 AND consumed_at IS NULL),
				(SELECT count(*) FROM clients WHERE tenant_id = $1 AND enabled AND secrets <> '[]'),
				(SELECT count(*) FROM users WHERE tenant_id = $1 AND status = 'suspended'),
				(SELECT count(*) FROM users WHERE tenant_id = $1 AND status = 'invited'),
				(SELECT count(*) FROM tuples WHERE tenant_id = $1 AND relation LIKE 'role.%')`, tx.Tenant).Scan(&c.Until, &c.Tokens, &c.Codes, &c.Secrets, &c.Suspended, &c.Invited, &c.Roles); err != nil {
				return err
			}
			running, err := db.Column[uuid.UUID](ctx, tx, `SELECT id FROM sessions WHERE tenant_id = $1 AND revoked_at IS NULL`, tx.Tenant)
			if err != nil {
				return err
			}
			if err := session.Tell(ctx, tx, running); err != nil {
				return err
			}
			do := []string{
				`UPDATE tenants SET epoch = greatest(epoch + 1, (extract(epoch FROM now()) - 1798761600)::int) WHERE id = $1`,
				`DELETE FROM access_tokens WHERE tenant_id = $1`, `DELETE FROM refresh_tokens WHERE tenant_id = $1`, `DELETE FROM auth_codes WHERE tenant_id = $1`,
				`DELETE FROM device_codes WHERE tenant_id = $1`, `DELETE FROM pushed_requests WHERE tenant_id = $1`, `DELETE FROM login_flows WHERE tenant_id = $1`,
				`DELETE FROM grants WHERE tenant_id = $1`, `DELETE FROM sessions WHERE tenant_id = $1`, `DELETE FROM one_time_tokens WHERE tenant_id = $1`,
				`DELETE FROM outbox WHERE tenant_id = $1 AND kind IN ('email', 'sms') AND done_at IS NULL`, // the links in them are gone
			}
			if lost {
				do = append(do, `UPDATE api_tokens SET revoked_at = now() WHERE tenant_id = $1 AND revoked_at IS NULL`, `DELETE FROM recovery_codes WHERE tenant_id = $1`)
			}
			for _, q := range do {
				if _, err := tx.Exec(ctx, q, tx.Tenant); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `INSERT INTO marks (tenant_id, name, data) VALUES ($1, 'restored', $2) ON CONFLICT (tenant_id, name) DO UPDATE SET at = now(), data = excluded.data`, tx.Tenant, c); err != nil {
				return err
			}
			return audit.Record(ctx, tx, audit.Event{Type: "tenant.restored", Target: "tenant:" + tx.Tenant.String(), Data: map[string]any{"brought_back": c}})
		}); err != nil {
			return all, fmt.Errorf("tenant %s: %w", t.Slug, err)
		}
		all = append(all, c)
	}
	return all, nil
}

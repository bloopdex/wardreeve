package ops

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/mail"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// notice is how long before its suspension the owner of an unused account hears of it.
const notice = 7 * 24 * time.Hour

const someAccounts = 200 // in one transaction

// EndAccounts suspends the accounts whose own end has passed. They do not work since that moment; this ends
// their sessions, so that applications hear of it, and tells agents of older versions.
func (w *Worker) EndAccounts(ctx context.Context, t uuid.UUID) error {
	return w.suspend(ctx, t, "ended", `SELECT id FROM users WHERE tenant_id = $1 AND status = 'active' AND valid_until <= now() AND id > $2 ORDER BY id LIMIT $3`)
}

// Remind says that something is about to expire on which others depend, before it stops them: the secret of an identity
// provider each week in its last month, and an API token once, two weeks before, if it was made for longer than four.
func (w *Worker) Remind(ctx context.Context, tx *db.Tx) error {
	type thing struct {
		ID    uuid.UUID
		Name  string
		User  uuid.UUID `db:"user_id"`
		Until string
	}
	mark := func(t thing) error {
		_, err := tx.Exec(ctx, `INSERT INTO marks (tenant_id, name) VALUES ($1, 'expiring:' || $2::text) ON CONFLICT (tenant_id, name) DO UPDATE SET at = now()`, tx.Tenant, t.ID.String())
		return err
	}
	secrets, err := db.All[thing](ctx, tx, `SELECT id, name, id AS user_id, settings->>'secret_expires_on' AS until FROM connections c WHERE tenant_id = $1 AND enabled AND secret IS NOT NULL
		AND (settings->>'secret_expires_on')::date BETWEEN current_date AND current_date + 30
		AND NOT EXISTS (SELECT 1 FROM marks m WHERE m.tenant_id = $1 AND m.name = 'expiring:' || c.id::text AND m.at > now() - interval '7 days') ORDER BY id LIMIT $2`, tx.Tenant, someAccounts)
	if err != nil {
		return err
	}
	for _, x := range secrets {
		if err := errors.Join(mark(x), audit.Record(ctx, tx, audit.Event{Type: "connection.secret_expiring", Target: "connection:" + x.ID.String(), Data: map[string]any{"until": x.Until}}),
			w.tell(ctx, tx, "connections.write", "expiring", map[string]string{"Until": x.Until, "Text": fmt.Sprintf("The secret of the identity provider %s expires. After that nobody can sign in through it.", x.Name)})); err != nil {
			return err
		}
	}
	// NOT IN, since it reads the marks once: with many tokens NOT EXISTS can read them for each, for minutes.
	tokens, err := db.All[thing](ctx, tx, `SELECT id, name, user_id, to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS until FROM api_tokens a WHERE tenant_id = $1 AND revoked_at IS NULL
		AND expires_at BETWEEN now() AND now() + interval '14 days' AND expires_at - created_at > interval '28 days'
		AND id::text NOT IN (SELECT substr(name, 10) FROM marks WHERE tenant_id = $1 AND name LIKE 'expiring:%') ORDER BY id LIMIT $2`, tx.Tenant, someAccounts)
	if err != nil {
		return err
	}
	for _, x := range tokens {
		if err := errors.Join(mark(x), audit.Record(ctx, tx, audit.Event{Type: "token.expiring", Target: "user:" + x.User.String(), Data: map[string]any{"token": x.ID, "name": x.Name, "until": x.Until}})); err != nil {
			return err
		}
		u, err := directory.GetUser(ctx, tx, x.User)
		if err != nil {
			return err
		}
		vars := map[string]string{"Until": x.Until, "Text": fmt.Sprintf("The API token “%s” of %s expires. Programs that use it stop working then.", x.Name, u.Username)}
		switch {
		case u.Status != "active":
		case u.Kind == "service": // reads no mail
			err = w.tell(ctx, tx, "users.write", "expiring", vars)
		case u.Email != nil && u.EmailVerified:
			var t tenant.Tenant
			if t, err = tenant.Get(ctx, tx); err == nil {
				vars["Tenant"] = t.Name
				err = mail.Queue(ctx, tx, w.Box, "email", *u.Email, u.Language, "expiring", vars)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// used is when somebody last did something with an account, for users AS u.
const used = `greatest(u.created_at, u.last_login_at, (SELECT max(s.last_seen_at) FROM sessions s WHERE s.tenant_id = u.tenant_id AND s.user_id = u.id),
	(SELECT max(a.last_used_at) FROM api_tokens a WHERE a.tenant_id = u.tenant_id AND a.user_id = u.id),
	(SELECT max(r.created_at) FROM grants g JOIN refresh_tokens r ON r.tenant_id = g.tenant_id AND r.grant_id = g.id WHERE g.tenant_id = u.tenant_id AND g.user_id = u.id))`

// Unused warns people who have not used their account for long, and suspends it a week later if they still
// do not. Everybody is told first, also right after the setting was changed. People whom a directory
// manages are left to it.
func (w *Worker) Unused(ctx context.Context, t tenant.Tenant) error {
	days := t.Settings.Lifecycle.InactiveDays
	if days == 0 {
		return nil
	}
	type person struct {
		ID       uuid.UUID
		Username string
		Email    *string
		Language string
		Until    time.Time
	}
	const who = ` FROM users u WHERE u.tenant_id = $1 AND u.kind = 'human' AND u.managed_by = '' AND ` + db.Live + ` AND u.id > $2`
	for after := uuid.Nil; ; {
		var people []person
		if err := w.OAuth.DB.InTenant(ctx, t.ID, func(tx *db.Tx) (err error) {
			people, err = db.All[person](ctx, tx, `SELECT u.id, u.username, u.language, CASE WHEN u.email_verified THEN u.email END AS email, greatest(now(), `+used+` + make_interval(days => $4) - interval '7 days') + interval '7 days' AS until`+who+`
				AND `+used+` < now() - make_interval(days => $4) + interval '7 days' AND (u.warned_at IS NULL OR u.warned_at < `+used+`) ORDER BY u.id LIMIT $3`, tx.Tenant, after, someAccounts, days)
			if err != nil {
				return err
			}
			for _, p := range people {
				if _, err := tx.Exec(ctx, `UPDATE users SET warned_at = now() WHERE tenant_id = $1 AND id = $2`, tx.Tenant, p.ID); err != nil {
					return err
				}
				if err := audit.Record(ctx, tx, audit.Event{Type: "user.unused", Target: "user:" + p.ID.String(), Data: map[string]any{"until": p.Until.UTC()}}); err != nil {
					return err
				}
				if p.Email == nil {
					continue
				}
				if err := mail.Queue(ctx, tx, w.Box, "email", *p.Email, p.Language, "unused", map[string]string{"Tenant": t.Name, "Username": p.Username, "Until": p.Until.UTC().Format("2006-01-02")}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if len(people) < someAccounts {
			break
		}
		after = people[len(people)-1].ID
	}
	return w.suspend(ctx, t.ID, "unused", `SELECT u.id`+who+` AND `+used+` < now() - make_interval(days => $4) AND u.warned_at < now() - make_interval(secs => $5) AND u.warned_at >= `+used+` ORDER BY u.id LIMIT $3`,
		days, notice.Seconds())
}

// suspend suspends the accounts that a query finds. The last owner stays: a tenant that nobody can enter helps nobody.
func (w *Worker) suspend(ctx context.Context, t uuid.UUID, why, query string, args ...any) error {
	var problems []error
	for after := uuid.Nil; ; {
		var ids []uuid.UUID
		if err := w.OAuth.DB.InTenant(ctx, t, func(tx *db.Tx) (err error) {
			problems = nil
			if ids, err = db.Column[uuid.UUID](ctx, tx, query, append([]any{tx.Tenant, after, someAccounts}, args...)...); err != nil || len(ids) == 0 {
				return err
			}
			if err := tx.BumpRevision(ctx); err != nil {
				return err
			}
			for _, id := range ids {
				err := tx.Savepoint(ctx, func(tx *db.Tx) error {
					u, err := directory.GetUser(ctx, tx, id)
					if err != nil {
						return err
					}
					u.Status = "suspended"
					if _, err := w.OAuth.Authn.Dir.UpdateUser(ctx, tx, u); err != nil {
						return err
					}
					return audit.Record(ctx, tx, audit.Event{Type: "user.suspended_by_rule", Target: "user:" + id.String(), Data: map[string]any{"why": why}})
				})
				if err != nil && !errors.Is(err, authz.ErrLastOwner) && !errors.Is(err, db.ErrStale) { // the second waits for the next round
					problems = append(problems, fmt.Errorf("account %s: %w", id, err))
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if len(ids) < someAccounts || len(problems) > 0 {
			return errors.Join(problems...)
		}
		after = ids[len(ids)-1]
	}
}

// forget erases the personal part of audit records that are older than the tenant wants to keep it. The
// records themselves stay, and the chain still verifies. IDs of events carry their time.
func forget(ctx context.Context, d *db.DB, t tenant.Tenant) error {
	for n := some; t.Settings.Audit.PersonalDays > 0 && n == some; {
		if err := d.InTenant(ctx, t.ID, func(tx *db.Tx) error {
			c, err := tx.Exec(ctx, `DELETE FROM audit_personal WHERE tenant_id = $1 AND event_id IN (SELECT event_id FROM audit_personal
				WHERE tenant_id = $1 AND event_id < uuidv7(make_interval(days => - $2::int)) ORDER BY event_id LIMIT $3)`, tx.Tenant, t.Settings.Audit.PersonalDays, some)
			n = int(c.RowsAffected())
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// shorten removes audit records that are older than the tenant wants to keep them.
func shorten(ctx context.Context, d *db.DB, t tenant.Tenant) error {
	for more := t.Settings.Audit.KeepDays > 0; more; {
		if err := d.InTenant(ctx, t.ID, func(tx *db.Tx) (err error) {
			more, err = audit.Shorten(ctx, tx, t.Settings.Audit.KeepDays)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// DeleteTenant removes everything of a tenant whose time has come. The database refuses it before. The
// system tenant keeps a record with the end of the deleted audit chain, so that an export or a checkpoint
// kept elsewhere can still be compared.
func DeleteTenant(ctx context.Context, d *db.DB, t tenant.Tenant) error {
	sys, err := tenant.BySlug(ctx, d, tenant.System)
	if err != nil {
		return err
	}
	return d.InTenant(ctx, t.ID, func(tx *db.Tx) (err error) {
		var users, events int64
		var by string
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = 0`); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM users WHERE tenant_id = $1), (SELECT count(*) FROM audit_events WHERE tenant_id = $1),
			coalesce((SELECT actor FROM audit_events WHERE tenant_id = $1 AND type = 'tenant.deletion_scheduled' ORDER BY id DESC LIMIT 1), '')`, tx.Tenant).Scan(&users, &events, &by); err != nil {
			return err
		}
		end, err := audit.Head(ctx, tx)
		if err != nil {
			return err
		}
		// The order of an export satisfies the foreign keys, so the other way round nothing is in use.
		for _, name := range slices.Concat(left, reversed()) {
			if _, err := tx.Exec(ctx, `DELETE FROM `+pgx.Identifier{name}.Sanitize()+` WHERE `+column(name)+` = $1`, tx.Tenant); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		c, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1`, tx.Tenant)
		if err != nil {
			return err
		}
		if c.RowsAffected() > 0 {
			return authz.Invalid{Msg: "the tenant is not due for deletion"} // undoes everything
		}
		// The rest of this transaction belongs to the system tenant: the deletion and its record are one.
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant', $1, true)`, sys.ID.String()); err != nil {
			return err
		}
		return audit.Record(ctx, &db.Tx{Tx: tx.Tx, Tenant: sys.ID}, audit.Event{Type: "tenant.deleted", Target: "tenant:" + t.ID.String(),
			Data: map[string]any{"slug": t.Slug, "asked_by": by, "users": users, "events": events, "last_seal": end.N, "last_hash": hex.EncodeToString(end.Hash)}})
	})
}

func reversed() (out []string) {
	for _, m := range moved {
		if m.name != "audit_events" && m.name != "audit_seals" { // these go with the tenant's own row: the server may not delete them
			out = append(out, m.name)
		}
	}
	slices.Reverse(out)
	return out
}

// about lists what is kept about a person, as an answer to a request for their data. A column that holds a
// secret or a hash of one is left out. TestPersonalData compares the list with the tables.
var about = []struct{ name, sql string }{
	{"account", `SELECT to_jsonb(t) - '{username_key,email_key,tenant_id}'::text[] FROM users t WHERE tenant_id = $1 AND id = $2`},
	{"password", `SELECT jsonb_build_object('changed_at', changed_at) FROM passwords WHERE tenant_id = $1 AND user_id = $2`},
	{"passkeys", `SELECT jsonb_build_object('name', name, 'created_at', created_at, 'last_used_at', last_used_at) FROM passkeys WHERE tenant_id = $1 AND user_id = $2`},
	{"authenticator_apps", `SELECT jsonb_build_object('name', name, 'confirmed_at', confirmed_at) FROM totps WHERE tenant_id = $1 AND user_id = $2`},
	{"api_tokens", `SELECT to_jsonb(t) - '{hash,tenant_id,user_id}'::text[] FROM api_tokens t WHERE tenant_id = $1 AND user_id = $2`},
	{"devices", `SELECT to_jsonb(t) - '{hash,tenant_id,user_id}'::text[] FROM devices t WHERE tenant_id = $1 AND user_id = $2`},
	{"sessions", `SELECT to_jsonb(t) - '{hash,tenant_id,user_id}'::text[] FROM sessions t WHERE tenant_id = $1 AND user_id = $2`},
	{"applications", `SELECT jsonb_build_object('client', client_id, 'scopes', scopes, 'created_at', created_at, 'ends_at', expires_at, 'revoked_at', revoked_at) FROM grants WHERE tenant_id = $1 AND user_id = $2`},
	{"consents", `SELECT to_jsonb(t) - '{tenant_id,user_id}'::text[] FROM consents t WHERE tenant_id = $1 AND user_id = $2`},
	{"identities", `SELECT to_jsonb(t) - '{tenant_id,user_id}'::text[] FROM external_identities t WHERE tenant_id = $1 AND user_id = $2`},
	{"relationships", `SELECT jsonb_build_object('object', object_type || ':' || object_id, 'relation', relation, 'created_at', created_at, 'expires_at', expires_at) FROM tuples WHERE tenant_id = $1 AND subject_type = 'user' AND subject_id = $2::text`},
	{"delegations", `SELECT to_jsonb(t) - '{tenant_id,token_hash}'::text[] FROM delegations t WHERE tenant_id = $1 AND $2 IN (delegator_id, delegatee_id)`},
	{"access_requests", `SELECT to_jsonb(t) - 'tenant_id' FROM access_requests t WHERE tenant_id = $1 AND requester_id = $2`},
	{"permission_usage", `SELECT to_jsonb(t) - '{tenant_id,principal_id}'::text[] FROM permission_usage t WHERE tenant_id = $1 AND principal_id = $2`},
	{"decisions", `SELECT jsonb_build_object('at', at, 'client', client_id, 'action', action, 'object', object, 'result', result, 'request', request) FROM decision_log WHERE tenant_id = $1 AND principal = $2::text ORDER BY id DESC LIMIT 100000`},
	{"activity", `SELECT jsonb_build_object('at', e.at, 'type', e.type, 'outcome', e.outcome, 'details', CASE WHEN p.user_id = $2 THEN p.data - CASE WHEN e.actor = 'user:' || $2::text THEN '{}' ELSE '{ip,user_agent}' END::text[] END)
		FROM audit_events e LEFT JOIN audit_personal p ON p.tenant_id = e.tenant_id AND p.event_id = e.id
		WHERE e.tenant_id = $1 AND (e.target = 'user:' || $2::text OR e.actor = 'user:' || $2::text) ORDER BY e.id DESC LIMIT 100000`},
}

// PersonalData is everything about one person, for them.
func PersonalData(ctx context.Context, tx *db.Tx, user uuid.UUID) ([]byte, error) {
	out := map[string]any{"made_at": time.Now().UTC()}
	for _, a := range about {
		rows, err := db.Column[json.RawMessage](ctx, tx, a.sql, tx.Tenant, user)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", a.name, err)
		}
		if rows == nil {
			rows = []json.RawMessage{}
		}
		out[a.name] = rows
	}
	return json.MarshalIndent(out, "", "  ")
}

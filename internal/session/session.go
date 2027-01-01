// Package session keeps sign-in sessions on the server. A cookie holds only a random token.
package session

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/google/uuid"
)

type Session struct {
	ID         uuid.UUID  `json:"id"`
	UserID     uuid.UUID  `json:"user_id"`
	AMR        []string   `json:"amr"`
	AAL        int        `json:"aal"`
	Risk       int        `json:"risk"`
	AuthTime   time.Time  `json:"auth_time"`
	CreatedAt  time.Time  `json:"created_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	IP         string     `json:"ip"`
	UserAgent  string     `json:"user_agent"`
	Connection *uuid.UUID `json:"connection_id,omitempty"`
}

// Columns are those of a Session, from sessions AS s.
const Columns = `s.id, s.user_id, s.amr, s.aal, s.risk, s.auth_time, s.created_at, s.last_seen_at, s.expires_at, s.ip, s.user_agent, s.connection_id AS connection`

// Valid is the condition under which a session counts. Every reader uses it.
const Valid = current + ` AND ` + db.Live

const current = `s.revoked_at IS NULL AND ` + Running

// Running is the part of Valid that time decides.
const Running = `s.expires_at > now() AND s.last_seen_at > now() - make_interval(secs => s.idle_seconds)`

// Count is the number of current sessions, as SQL. It asks for no users: suspending somebody ends theirs.
const Count = `(SELECT count(*) FROM sessions s WHERE s.tenant_id = $1 AND ` + current + `)`

// New describes a finished sign-in.
type New struct {
	UserID     uuid.UUID
	AMR        []string
	AAL        int
	Risk       int
	Idle, Max  time.Duration
	Concurrent int // 0: no limit
	Connection *uuid.UUID
	Upstream   string     // the provider's name for its session
	AuthTime   *time.Time // nil: now
}

// Create starts a session and returns its token. Every sign-in and step-up makes a new token, so
// one planted before is worthless (SE-01).
func Create(ctx context.Context, tx *db.Tx, n New) (Session, string, error) {
	token := secret.Token()
	s, err := db.One[Session](ctx, tx, `INSERT INTO sessions AS s (tenant_id, hash, user_id, amr, aal, risk, idle_seconds, expires_at, ip, user_agent, connection_id, upstream, auth_time)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,nullif($12, ''),coalesce($13, now())) RETURNING `+Columns, tx.Tenant, secret.Hash(token), n.UserID, n.AMR, n.AAL, n.Risk, int(n.Idle/time.Second),
		time.Now().Add(n.Max), audit.IP(ctx), audit.Agent(ctx), n.Connection, n.Upstream, n.AuthTime)
	if err != nil {
		return s, "", err
	}
	if n.Concurrent > 0 {
		old, err := db.Column[uuid.UUID](ctx, tx, `SELECT s.id FROM sessions s JOIN users u ON u.tenant_id = s.tenant_id AND u.id = s.user_id
			WHERE s.tenant_id = $1 AND s.user_id = $2 AND `+Valid+` ORDER BY s.created_at DESC, s.id DESC OFFSET $3`, tx.Tenant, n.UserID, n.Concurrent)
		if err != nil {
			return s, "", err
		}
		if err := End(ctx, tx, "limit", old...); err != nil {
			return s, "", err
		}
	}
	return s, token, nil
}

// From notes the provider through which the person signed in again.
func From(ctx context.Context, tx *db.Tx, id, connection uuid.UUID, upstream string) error {
	_, err := tx.Exec(ctx, `UPDATE sessions SET connection_id = $3, upstream = nullif($4, '') WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id, connection, upstream)
	return err
}

// Get returns the session of a token, or db.ErrNotFound. It moves the idle limit, at most once a minute.
func Get(ctx context.Context, tx *db.Tx, token string) (Session, error) {
	s, err := db.One[Session](ctx, tx, `SELECT `+Columns+` FROM sessions s JOIN users u ON u.tenant_id = s.tenant_id AND u.id = s.user_id
		WHERE s.tenant_id = $1 AND s.hash = $2 AND `+Valid, tx.Tenant, secret.Hash(token))
	if err == nil && time.Since(s.LastSeenAt) > time.Minute {
		err = Seen(ctx, tx, s.ID)
	}
	return s, err
}

// Seen moves the idle limit. Applications count too: each refresh of their tokens is a sign that the person is there.
func Seen(ctx context.Context, tx *db.Tx, id uuid.UUID) error {
	_, err := tx.Exec(ctx, `UPDATE sessions SET last_seen_at = now() WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL AND last_seen_at < now() - interval '1 minute'`, tx.Tenant, id)
	return err
}

// EndOver ends up to 200 sessions whose time is over, so that applications hear of it, and returns how many it was.
func EndOver(ctx context.Context, tx *db.Tx) (int, error) {
	ids, err := db.Column[uuid.UUID](ctx, tx, `SELECT s.id FROM sessions s WHERE s.tenant_id = $1 AND s.revoked_at IS NULL AND NOT (`+Running+`) LIMIT 200`, tx.Tenant)
	if err != nil {
		return 0, err
	}
	return len(ids), End(ctx, tx, "time", ids...)
}

// List returns a user's current sessions.
func List(ctx context.Context, tx *db.Tx, user uuid.UUID) ([]Session, error) {
	return db.All[Session](ctx, tx, `SELECT `+Columns+` FROM sessions s JOIN users u ON u.tenant_id = s.tenant_id AND u.id = s.user_id
		WHERE s.tenant_id = $1 AND s.user_id = $2 AND `+Valid+` ORDER BY s.last_seen_at DESC`, tx.Tenant, user)
}

// End revokes sessions with every token that came from them, and queues back-channel sign-out for
// the clients that asked for it (OA-09). Offline grants survive an ordinary sign-out.
func End(ctx context.Context, tx *db.Tx, why string, ids ...uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	if err := tx.BumpRevision(ctx); err != nil { // first, like everybody who takes the tenant's row
		return err
	}
	ended, err := db.All[struct{ ID, UserID uuid.UUID }](ctx, tx, `UPDATE sessions SET revoked_at = now() WHERE tenant_id = $1 AND id = ANY($2) AND revoked_at IS NULL RETURNING id, user_id`, tx.Tenant, ids)
	if err != nil {
		return err
	}
	gone := make([]uuid.UUID, len(ended))
	for i, s := range ended {
		gone[i] = s.ID
	}
	if err := doubt(ctx, tx, gone); err != nil {
		return err
	}
	if err := Tell(ctx, tx, ids); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE grants SET revoked_at = now() WHERE tenant_id = $1 AND session_id = ANY($2) AND NOT offline AND revoked_at IS NULL`, tx.Tenant, ids); err != nil {
		return err
	}
	for _, s := range ended {
		if err := audit.Record(ctx, tx, audit.Event{Type: "session.ended", Target: "user:" + s.UserID.String(), Data: map[string]any{"session": s.ID, "why": why}}); err != nil {
			return err
		}
	}
	return nil
}

// doubt makes agents leave the access tokens from these sessions to the server, which knows which of them still count.
func doubt(ctx context.Context, tx *db.Tx, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	return tx.Change(ctx, "sessions-", map[string]any{"ids": ids, "at": time.Now()})
}

// TakeBack ends what applications were given, also for when nobody is there: the grants g for which where holds. Agents
// learn of it. It returns how many it was.
func TakeBack(ctx context.Context, tx *db.Tx, where string, args ...any) (int, error) {
	args = append([]any{tx.Tenant}, args...)
	// Most often there is nothing. Then nobody has to wait, and agents have nothing to fetch.
	if some, err := db.Column[int](ctx, tx, `SELECT 1 FROM grants g WHERE g.tenant_id = $1 AND g.revoked_at IS NULL AND `+where+` LIMIT 1`, args...); err != nil || len(some) == 0 {
		return 0, err
	}
	if err := tx.BumpRevision(ctx); err != nil {
		return 0, err
	}
	from, err := db.Column[*uuid.UUID](ctx, tx, `UPDATE grants g SET revoked_at = now() WHERE g.tenant_id = $1 AND g.revoked_at IS NULL AND `+where+` RETURNING g.session_id`, args...)
	if err != nil {
		return 0, err
	}
	ids := map[uuid.UUID]bool{}
	for _, id := range from {
		if id != nil {
			ids[*id] = true
		}
	}
	return len(from), doubt(ctx, tx, slices.Collect(maps.Keys(ids)))
}

// Expel ends a session that somebody picked from a list, because they do not know it or do not want it any more. Unlike a
// sign-out it takes back offline access as well: it may be the intruder's.
func Expel(ctx context.Context, tx *db.Tx, why string, id uuid.UUID) error {
	if err := End(ctx, tx, why, id); err != nil {
		return err
	}
	_, err := TakeBack(ctx, tx, "g.session_id = $2", id)
	return err
}

// Tell queues a back-channel sign-out message for every application that took part in the sessions and wants one.
func Tell(ctx context.Context, tx *db.Tx, ids []uuid.UUID) error {
	_, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, kind, target, payload)
		SELECT DISTINCT g.tenant_id, 'logout', g.client_id, jsonb_build_object('sub', g.user_id, 'sid', g.session_id, 'iss', g.data->>'iss')
		FROM grants g JOIN clients c ON c.tenant_id = g.tenant_id AND c.id = g.client_id
		WHERE g.tenant_id = $1 AND g.session_id = ANY($2) AND coalesce(c.settings->>'backchannel_logout_uri', '') <> ''`, tx.Tenant, ids)
	return err
}

// EndEverybody signs out everybody in the tenant except keep, and with tokens also ends all API tokens. Nothing of it is
// accepted from now on. However many there are, it is a few statements: the sessions are over at once, and the background
// work, which ends those that are over, tells applications and agents within a minute. What an application still had from a
// session that was over before, an agent believes until the access token runs out.
func EndEverybody(ctx context.Context, tx *db.Tx, keep uuid.UUID, tokens bool) (int64, error) {
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = '55s'`); err != nil { // 500,000 sessions took 18 s; the request itself ends after 45
		return 0, err
	}
	ended, err := tx.Exec(ctx, `UPDATE sessions s SET expires_at = now() WHERE s.tenant_id = $1 AND s.id <> $2 AND `+current, tx.Tenant, keep)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE grants SET revoked_at = now() WHERE tenant_id = $1 AND revoked_at IS NULL AND session_id IS DISTINCT FROM $2`, tx.Tenant, keep); err != nil {
		return 0, err
	}
	all := []string{`DELETE FROM login_flows WHERE tenant_id = $1`}
	if tokens {
		all = append(all, `UPDATE api_tokens SET revoked_at = now() WHERE tenant_id = $1 AND revoked_at IS NULL`,
			`UPDATE delegations SET revoked_at = now() WHERE tenant_id = $1 AND delegatee_id IS NULL AND revoked_at IS NULL`)
	}
	for _, sql := range all {
		if _, err := tx.Exec(ctx, sql, tx.Tenant); err != nil {
			return 0, err
		}
	}
	return ended.RowsAffected(), audit.Record(ctx, tx, audit.Event{Type: "tenant.signed_out", Target: "tenant:" + tx.Tenant.String(), Data: map[string]any{"sessions": ended.RowsAffected(), "api_tokens": tokens}})
}

// EndThrough signs out everybody who came through a provider, except keep, and takes back what applications got in those
// sessions, also for when nobody is there. Like EndEverybody it is over at once, and told within a minute.
func EndThrough(ctx context.Context, tx *db.Tx, connection, keep uuid.UUID) (int64, error) {
	// The sessions first: whoever is just being given something holds theirs, and is seen afterwards.
	ended, err := tx.Exec(ctx, `UPDATE sessions s SET expires_at = now() WHERE s.tenant_id = $1 AND s.connection_id = $2 AND s.id <> $3 AND `+current, tx.Tenant, connection, keep)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE grants g SET revoked_at = now() FROM sessions s WHERE g.tenant_id = $1 AND g.revoked_at IS NULL AND s.tenant_id = g.tenant_id AND s.id = g.session_id AND s.connection_id = $2 AND s.id <> $3`, tx.Tenant, connection, keep); err != nil {
		return 0, err
	}
	return ended.RowsAffected(), audit.Record(ctx, tx, audit.Event{Type: "connection.signed_out", Target: "connection:" + connection.String(), Data: map[string]any{"sessions": ended.RowsAffected()}})
}

// EndUser ends all sessions of a user except keep, and every other way in that somebody else may have by now: offline grants,
// API tokens and capabilities.
func EndUser(ctx context.Context, tx *db.Tx, user uuid.UUID, why string, keep uuid.UUID) error {
	return EndUserBut(ctx, tx, user, why, keep, nil)
}

// EndBegun ends the sign-ins in which the user has proven something or was sent a code, except one.
func EndBegun(ctx context.Context, tx *db.Tx, user uuid.UUID, except []byte) error {
	_, err := tx.Exec(ctx, `DELETE FROM login_flows WHERE tenant_id = $1 AND $2::text IN (data->>'user', data->'code'->>'user') AND hash IS DISTINCT FROM $3`, tx.Tenant, user.String(), except)
	return err
}

// EndUserBut spares the sign-in in which this is done, by the hash of its token. The others that were begun and in
// which the user has proven something end too: whoever is in one may know the old password.
func EndUserBut(ctx context.Context, tx *db.Tx, user uuid.UUID, why string, keep uuid.UUID, flow []byte) error {
	if err := tx.BumpRevision(ctx); err != nil { // capabilities end, too, and they are authorization
		return err
	}
	if err := EndBegun(ctx, tx, user, flow); err != nil {
		return err
	}
	ids, err := db.Column[uuid.UUID](ctx, tx, `SELECT id FROM sessions WHERE tenant_id = $1 AND user_id = $2 AND id <> $3 AND revoked_at IS NULL`, tx.Tenant, user, keep)
	if err != nil {
		return err
	}
	if err := End(ctx, tx, why, ids...); err != nil {
		return err
	}
	if _, err := TakeBack(ctx, tx, "g.user_id = $2 AND g.session_id IS DISTINCT FROM $3", user, keep); err != nil {
		return err
	}
	// A capability is a token like any other. What was delegated to a person stays: they are still who they were.
	for _, sql := range []string{
		`UPDATE api_tokens SET revoked_at = now() WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL`,
		`UPDATE delegations SET revoked_at = now() WHERE tenant_id = $1 AND delegator_id = $2 AND delegatee_id IS NULL AND revoked_at IS NULL`,
	} {
		if _, err := tx.Exec(ctx, sql, tx.Tenant, user); err != nil {
			return err
		}
	}
	return nil
}

// Hold keeps a session from ending until the transaction is over, and reports whether it has not ended yet. Whatever outlasts
// a session is made under it: otherwise the person could end everything in the same moment, and miss it. Who ends sessions
// takes the tenant's row first, so whoever takes both does too, or comes here last.
func Hold(ctx context.Context, tx *db.Tx, id uuid.UUID) error {
	_, err := db.One[struct{ ID uuid.UUID }](ctx, tx, `SELECT s.id FROM sessions s WHERE s.tenant_id = $1 AND s.id = $2 AND `+current+` FOR SHARE`, tx.Tenant, id)
	return err
}

// Renew gives a user's own session a new token after they signed in again or stepped up.
func Renew(ctx context.Context, tx *db.Tx, id, user uuid.UUID, amr []string, aal, risk int) (Session, string, error) {
	token := secret.Token()
	s, err := db.One[Session](ctx, tx, `UPDATE sessions s SET hash = $4, amr = $5, aal = $6, risk = $7, auth_time = now(), last_seen_at = now()
		FROM users u WHERE s.tenant_id = $1 AND s.id = $2 AND s.user_id = $3 AND u.tenant_id = s.tenant_id AND u.id = s.user_id AND `+Valid+` RETURNING `+Columns,
		tx.Tenant, id, user, secret.Hash(token), amr, aal, risk)
	return s, token, err
}

package ops

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/governance"
	"github.com/bloopdex/wardreeve/internal/mail"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/safehttp"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Worker does what does not belong to any request. Any number of instances may run one.
type Worker struct {
	OAuth *oauth.Server
	Fed   *federation.Service
	Gov   *governance.Service
	Box   *secret.Box
	Net   *safehttp.Client
	Email mail.Sender // nil: messages wait
	SMS   mail.Sender

	Delivered, Failed, GaveUp atomic.Int64
	LastJobs                  atomic.Int64 // unix time of the last complete round
}

// Run works until ctx ends.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { w.OAuth.Authz.RunLog(ctx) })
	wg.Go(func() { every(ctx, time.Second, func() { w.report(ctx, "delivery", w.Deliver(ctx)) }) })
	wg.Go(func() {
		last := time.Time{}
		every(ctx, time.Minute, func() {
			hourly := time.Since(last) >= time.Hour
			ran := false
			err := guard(func() (err error) { ran, err = w.Jobs(ctx, hourly); return err })
			w.report(ctx, "jobs", err)
			if ran && hourly {
				last = time.Now()
			}
		})
	})
	wg.Wait()
}

// guard turns a panic into an error: one bad message must not stop the server again and again.
func guard(fn func() error) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("panic: %v", v)
			slog.Error("panic in background work", "value", fmt.Sprint(v), "stack", string(debug.Stack()))
		}
	}()
	return fn()
}

func (w *Worker) report(ctx context.Context, what string, err error) {
	if err != nil && ctx.Err() == nil {
		slog.ErrorContext(ctx, "background work failed", "work", what, "error", err)
	}
}

func every(ctx context.Context, d time.Duration, fn func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		fn()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

const jobLock = 748120932

// Jobs runs one round of maintenance over all tenants, unless another instance is doing so. A
// problem in one tenant does not keep the others waiting.
func (w *Worker) Jobs(ctx context.Context, hourly bool) (ran bool, err error) {
	d := w.OAuth.DB
	conn, err := d.Pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Release()
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, jobLock).Scan(&ran); err != nil || !ran {
		return false, err
	}
	defer conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, jobLock)
	ts, err := tenant.List(ctx, d)
	if err != nil {
		return true, err
	}
	ctx = authz.AsSystem(ctx)
	var errs []error
	for _, t := range ts {
		steps := map[string]func() error{
			"expire": func() error { return d.InTenant(ctx, t.ID, func(tx *db.Tx) error { return w.Gov.Expire(ctx, tx) }) },
			"sessions": func() error {
				for range 50 { // 10,000 a minute: the other tenants wait for this
					n := 0
					if err := d.InTenant(ctx, t.ID, func(tx *db.Tx) (err error) { n, err = session.EndOver(ctx, tx); return err }); err != nil || n == 0 {
						return err
					}
				}
				return nil
			},
			"accounts": func() error { return w.EndAccounts(ctx, t.ID) },
			"mark":     func() error { return Mark(ctx, d, t.ID, "jobs", map[string]any{}) },
			"seal": func() error {
				for {
					n := 0
					if err := d.InTenant(ctx, t.ID, func(tx *db.Tx) (err error) { n, err = audit.Seal(ctx, tx); return err }); err != nil || n == 0 {
						return err
					}
				}
			},
		}
		if hourly {
			steps["repair"] = func() error { return tenant.Repair(ctx, d, w.OAuth.Keys, t.ID) }
			steps["keys"] = func() error {
				return d.InTenant(ctx, t.ID, func(tx *db.Tx) error { return w.OAuth.Keys.Maintain(ctx, tx) })
			}
			steps["cleanup"] = func() error { return Cleanup(ctx, d, t) }
			if t.DeleteAt != nil && !time.Now().Before(*t.DeleteAt) {
				steps = map[string]func() error{"delete": func() error { return DeleteTenant(ctx, d, t) }}
			}
			if t.Status == "active" {
				steps["unused"] = func() error { return w.Unused(ctx, t) }
				steps["directories"] = func() error { return w.Fed.Sweep(ctx, t.ID) }
			}
		}
		for name, run := range steps {
			if err := run(); err != nil {
				errs = append(errs, fmt.Errorf("tenant %s: %s: %w", t.Slug, name, err))
			}
		}
	}
	w.LastJobs.Store(time.Now().Unix())
	return true, errors.Join(errs...)
}

// Mark notes that something was done now, for the status.
func Mark(ctx context.Context, d *db.DB, t uuid.UUID, name string, data map[string]any) error {
	return d.InTenant(ctx, t, func(tx *db.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO marks (tenant_id, name, data) VALUES ($1,$2,$3) ON CONFLICT (tenant_id, name) DO UPDATE SET at = now(), data = excluded.data`, tx.Tenant, name, data)
		return err
	})
}

// Cleanup deletes what has ended. Nothing here decides anything: every reader checks expiry itself.
func Cleanup(ctx context.Context, d *db.DB, t tenant.Tenant) error {
	days := t.Settings.Decisions.RetentionDays
	if days == 0 {
		days = 30
	}
	var errs []error // what does not work in one table must not let the others grow
	for _, q := range []string{
		`DELETE FROM one_time_tokens WHERE tenant_id = $1 AND expires_at < now() - interval '1 day'`,
		`DELETE FROM login_flows WHERE tenant_id = $1 AND expires_at < now()`,
		`DELETE FROM device_codes WHERE tenant_id = $1 AND expires_at < now() - interval '1 day'`,
		`DELETE FROM pushed_requests WHERE tenant_id = $1 AND expires_at < now() - interval '1 day'`,
		`DELETE FROM seen_ids WHERE tenant_id = $1 AND expires_at < now()`,
		`DELETE FROM access_tokens WHERE tenant_id = $1 AND expires_at < now()`,
		`DELETE FROM auth_codes WHERE tenant_id = $1 AND expires_at < now() - interval '1 day'`,
		`DELETE FROM refresh_tokens WHERE tenant_id = $1 AND expires_at < now()`,
		`DELETE FROM grants WHERE tenant_id = $1 AND (expires_at < now() - interval '30 days' OR revoked_at < now() - interval '30 days')`,
		`DELETE FROM sessions s WHERE tenant_id = $1 AND (expires_at < now() - interval '30 days' OR revoked_at < now() - interval '30 days')
			AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.tenant_id = $1 AND g.session_id = s.id AND g.offline AND g.revoked_at IS NULL AND g.expires_at > now())`,
		`DELETE FROM throttles WHERE tenant_id = $1 AND last_at < now() - interval '30 days' AND blocked_until < now()`,
		`DELETE FROM totps WHERE tenant_id = $1 AND confirmed_at IS NULL AND created_at < now() - interval '1 day'`,
		`DELETE FROM api_tokens WHERE tenant_id = $1 AND expires_at < now() - interval '30 days'`,
		`DELETE FROM changes WHERE tenant_id = $1 AND at < now() - interval '7 days'`,
		`DELETE FROM outbox WHERE tenant_id = $1 AND done_at < now() - interval '30 days'`,
		`DELETE FROM devices WHERE tenant_id = $1 AND last_seen < now() - interval '400 days'`,
		`DELETE FROM clients c WHERE tenant_id = $1 AND id LIKE 'http%' AND created_at < now() - interval '1 day' AND enabled
			AND NOT EXISTS (SELECT 1 FROM consents k WHERE k.tenant_id = $1 AND k.client_id = c.id) AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.tenant_id = $1 AND g.client_id = c.id)
			AND NOT EXISTS (SELECT 1 FROM pushed_requests p WHERE p.tenant_id = $1 AND p.client_id = c.id AND p.expires_at > now())`,
		`DELETE FROM agents WHERE tenant_id = $1 AND seen_at < now() - interval '1 day'`,
	} {
		errs = append(errs, sweep(ctx, d, t.ID, q))
	}
	errs = append(errs, sweep(ctx, d, t.ID, `DELETE FROM decision_log WHERE tenant_id = $1 AND at < now() - make_interval(days => $2)`, days), forget(ctx, d, t))
	return errors.Join(errs...)
}

// some is how much is deleted at a time. All at once would hold locks for long, and after a pause of the jobs, or
// with a shorter retention, take more time than a statement may, again and again.
const some = 10000

// sweep carries out a DELETE bit by bit.
func sweep(ctx context.Context, d *db.DB, t uuid.UUID, q string, args ...any) error {
	from := strings.TrimPrefix(q, "DELETE FROM ")
	table, _, _ := strings.Cut(from, " ")
	q = `DELETE FROM ` + table + ` WHERE tenant_id = $1 AND ctid = ANY(ARRAY(SELECT ctid FROM ` + from + ` LIMIT ` + strconv.Itoa(some) + `))`
	for {
		var n int64
		if err := d.InTenant(ctx, t, func(tx *db.Tx) error {
			c, err := tx.Exec(ctx, q, append([]any{tx.Tenant}, args...)...)
			n = c.RowsAffected()
			return err
		}); err != nil {
			return fmt.Errorf("%s: %w", table, err)
		}
		if n < some {
			return nil
		}
	}
}

// ---------------------------------------------------------------- delivery

type queued struct {
	ID        uuid.UUID
	Kind      string
	Target    string
	Payload   []byte
	Attempts  int
	CreatedAt time.Time
}

const maxAttempts = 12 // about two days

// errGone is what a receiver answers that is there no more.
var errGone = errors.New("gone")

// errFinal marks a refusal that a repetition will not change.
var errFinal = errors.New("refused")

// Deliver sends what is due. A message is claimed before it is sent and marked afterwards, so a
// crash in between sends it again: receivers get everything at least once, with an ID to compare.
func (w *Worker) Deliver(ctx context.Context) error {
	var due []uuid.UUID
	err := w.OAuth.DB.InPlatform(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT tenant_id FROM outbox WHERE done_at IS NULL AND next_at <= now()`)
		if err != nil {
			return err
		}
		due, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err != nil || len(due) == 0 {
		return err
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, t := range due { // each tenant gets a turn, so that a slow receiver only delays its own
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			for range 20 {
				if more, err := w.one(ctx, t); err != nil || !more {
					w.report(ctx, "delivery", err)
					return
				}
			}
		})
	}
	wg.Wait()
	return nil
}

func (w *Worker) one(ctx context.Context, t uuid.UUID) (more bool, err error) {
	var q []queued
	d := w.OAuth.DB
	if err := d.InTenant(ctx, t, func(tx *db.Tx) (err error) {
		q, err = db.All[queued](ctx, tx, `UPDATE outbox SET attempts = attempts + 1, next_at = now() + make_interval(secs => least(20 * power(3, attempts), 21600))
			WHERE tenant_id = $1 AND id = (SELECT id FROM outbox WHERE tenant_id = $1 AND done_at IS NULL AND next_at <= now() ORDER BY next_at LIMIT 1 FOR UPDATE SKIP LOCKED)
			RETURNING id, kind, target, payload, attempts, created_at`, tx.Tenant)
		return err
	}); err != nil || len(q) == 0 {
		return false, err
	}
	m := q[0]
	sendCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
	sendErr := guard(func() error { return w.send(sendCtx, t, m) })
	cancel()
	if ctx.Err() != nil {
		return false, ctx.Err() // stopped, not refused
	}
	// Letters hold links and codes. Events hold nothing secret, and stay for the history and another try.
	const done = `done_at = now(), payload = CASE WHEN kind = 'webhook' THEN payload ELSE '{}' END`
	set, note := `next_at = next_at`, ""
	switch {
	case sendErr == nil:
		w.Delivered.Add(1)
		set = done
	case errors.Is(sendErr, errFinal) || m.Attempts >= maxAttempts:
		w.GaveUp.Add(1)
		slog.WarnContext(ctx, "message given up", "tenant", t, "kind", m.Kind, "id", m.ID, "attempts", m.Attempts, "error", sendErr)
		set, note = done, sendErr.Error()
	default:
		w.Failed.Add(1)
		note = sendErr.Error()
	}
	if len(note) > 500 {
		note = note[:500]
	}
	return true, d.InTenant(ctx, t, func(tx *db.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE outbox SET `+set+`, error = $3 WHERE tenant_id = $1 AND id = $2`, tx.Tenant, m.ID, strings.ToValidUTF8(note, "?")); err != nil || sendErr == nil || m.Kind != "webhook" {
			return err
		}
		if errors.Is(sendErr, errGone) {
			return w.retire(authz.AsSystem(ctx), tx, m)
		}
		if m.Attempts >= maxAttempts {
			return w.unheard(authz.AsSystem(ctx), tx, m, strings.ToValidUTF8(note, "?"))
		}
		return nil
	})
}

// retire switches a webhook off whose receiver says that it is gone.
func (w *Worker) retire(ctx context.Context, tx *db.Tx, m queued) error {
	n, err := tx.Exec(ctx, `UPDATE webhooks SET enabled = false WHERE tenant_id = $1 AND id = $2::uuid AND enabled`, tx.Tenant, m.Target)
	if err != nil || n.RowsAffected() == 0 {
		return err
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "webhook.disabled", Target: "webhook:" + m.Target}); err != nil {
		return err
	}
	return w.tell(ctx, tx, m, "It was switched off, because its receiver answered that it is gone (410).")
}

// unheard tells the administrators that a webhook takes nothing: a message was given up after about two days,
// and none has arrived since it was made. The webhook stays on, and what it missed can be sent again for 30 days.
func (w *Worker) unheard(ctx context.Context, tx *db.Tx, m queued, why string) error {
	n, err := tx.Exec(ctx, `UPDATE webhooks w SET told_at = now() WHERE tenant_id = $1 AND id = $2::uuid AND enabled AND (told_at IS NULL OR told_at < now() - interval '7 days')
		AND NOT EXISTS (SELECT 1 FROM outbox o WHERE o.tenant_id = $1 AND o.kind = 'webhook' AND o.target = $2::text AND o.done_at > $3 AND o.error = '')`, tx.Tenant, m.Target, m.CreatedAt)
	if err != nil || n.RowsAffected() == 0 {
		return err
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "webhook.failing", Target: "webhook:" + m.Target, Data: map[string]any{"error": why}}); err != nil {
		return err
	}
	return w.tell(ctx, tx, m, "Nothing has reached it for about two days. The last answer: "+why)
}

// tell writes to at most 20 people who look after webhooks.
func (w *Worker) tell(ctx context.Context, tx *db.Tx, m queued, text string) error {
	l, err := w.OAuth.Authz.ListSubjects(ctx, tx, authz.Request{Action: "webhooks.write", Resource: authz.Resource{Ref: authz.Ref{Type: "tenant", ID: tx.Tenant.String()}}}, 20)
	if err != nil {
		return err
	}
	address, err := db.Column[string](ctx, tx, `SELECT url FROM webhooks WHERE tenant_id = $1 AND id = $2::uuid`, tx.Tenant, m.Target)
	if err != nil || len(address) == 0 {
		return err
	}
	for _, x := range l.Users {
		id, err := uuid.Parse(x.ID)
		if err != nil {
			continue
		}
		u, err := directory.GetUser(ctx, tx, id)
		if err != nil {
			return err
		}
		if u.Kind != "human" || u.Status != "active" || u.Email == nil || !u.EmailVerified {
			continue
		}
		t, err := tenant.Get(ctx, tx)
		if err != nil {
			return err
		}
		if err := mail.Queue(ctx, tx, w.Box, "email", *u.Email, "webhook", map[string]string{"Tenant": t.Name, "URL": address[0], "Text": text}); err != nil {
			return err
		}
	}
	return nil
}

func (w *Worker) send(ctx context.Context, t uuid.UUID, m queued) error {
	switch m.Kind {
	case "email", "sms":
		if time.Since(m.CreatedAt) > 3*24*time.Hour {
			return fmt.Errorf("%w: too old", errFinal)
		}
		sender := w.Email
		if m.Kind == "sms" {
			sender = w.SMS
		}
		if sender == nil {
			return errors.New("no " + m.Kind + " delivery is configured")
		}
		msg, err := mail.Unseal(ctx, w.Box, t, m.ID, m.Payload)
		if err != nil {
			return err
		}
		return sender.Send(ctx, msg)
	case "logout":
		var p struct{ Sub, Sid, Iss string }
		if err := json.Unmarshal(m.Payload, &p); err != nil {
			return err
		}
		var address, token string
		if err := w.OAuth.DB.InTenant(ctx, t, func(tx *db.Tx) (err error) {
			address, token, err = w.OAuth.LogoutToken(ctx, tx, p.Iss, m.Target, p.Sub, p.Sid)
			return err
		}); err != nil || address == "" {
			return err
		}
		return w.post(ctx, address, "application/x-www-form-urlencoded", []byte(url.Values{"logout_token": {token}}.Encode()), nil)
	case "webhook":
		var hook struct {
			URL     string
			Secret  []byte
			Enabled bool
		}
		if err := w.OAuth.DB.InTenant(ctx, t, func(tx *db.Tx) (err error) {
			hook, err = db.One[struct {
				URL     string
				Secret  []byte
				Enabled bool
			}](ctx, tx, `SELECT url, secret, enabled FROM webhooks WHERE tenant_id = $1 AND id = $2::uuid`, tx.Tenant, m.Target)
			return err
		}); errors.Is(err, db.ErrNotFound) {
			return nil // removed since
		} else if err != nil {
			return err
		} else if !hook.Enabled {
			return fmt.Errorf("%w: the webhook was switched off", errFinal)
		}
		plain, err := w.Box.Open(ctx, "webhook", t, m.Target, hook.Secret)
		if err != nil {
			return err
		}
		now := strconv.FormatInt(time.Now().Unix(), 10)
		var e struct{ ID string }
		if err := json.Unmarshal(m.Payload, &e); err != nil {
			return err
		}
		return w.post(ctx, hook.URL, "application/json", m.Payload, map[string]string{"webhook-id": e.ID, "webhook-timestamp": now, "webhook-signature": signAll(plain, e.ID, now, m.Payload)})
	}
	return fmt.Errorf("%w: unknown kind %q", errFinal, m.Kind)
}

func (w *Worker) post(ctx context.Context, address, typ string, body []byte, headers map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", typ)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	status, _, _, err := w.Net.Do(req)
	if err != nil {
		return err
	}
	if status == http.StatusGone {
		return fmt.Errorf("%w: %w: %s answered with status %d", errFinal, errGone, address, status)
	}
	if status == http.StatusBadRequest {
		return fmt.Errorf("%w: %s answered with status %d", errFinal, address, status)
	}
	if status < 200 || status > 299 {
		return fmt.Errorf("%s answered with status %d", address, status)
	}
	return nil
}

// SignWebhook makes the signature of the Standard Webhooks specification, version 1. key is the
// token as stored; receivers hold it as WebhookSecret writes it.
func SignWebhook(key []byte, id, timestamp string, body []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(id + "." + timestamp + "."))
	m.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// signAll signs with the secret and, for a day after a change, also with the one before it. Receivers
// accept a message if one of the signatures is right.
func signAll(kept []byte, id, timestamp string, body []byte) string {
	now, before, _ := strings.Cut(string(kept), "\n")
	out := SignWebhook([]byte(now), id, timestamp, body)
	if old, until, ok := strings.Cut(before, "\n"); ok {
		if end, err := strconv.ParseInt(until, 10, 64); err == nil && time.Now().Unix() < end {
			out += " " + SignWebhook([]byte(old), id, timestamp, body)
		}
	}
	return out
}

// NextWebhookSecret is what to keep for a webhook when its secret changes: the new one, and the one
// before it with its end. One encrypted value holds both, so that nothing can lose one of them.
func NextWebhookSecret(kept []byte, token string, overlap time.Duration) []byte {
	now, _, _ := strings.Cut(string(kept), "\n")
	if overlap <= 0 {
		return []byte(token)
	}
	return []byte(token + "\n" + now + "\n" + strconv.FormatInt(time.Now().Add(overlap).Unix(), 10))
}

// WebhookSecret writes a webhook's key the way libraries for Standard Webhooks expect it.
func WebhookSecret(token string) string {
	return "whsec_" + base64.StdEncoding.EncodeToString([]byte(token))
}

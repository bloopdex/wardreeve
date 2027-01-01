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
	LastJobs                  atomic.Int64 // unix time of the last round in which everything worked
	JobsFailed                atomic.Int64

	lanes sync.Mutex
	busy  map[lane]bool // where this instance is sending
	free  chan struct{} // one of them has ended
}

// Run works until ctx ends.
func (w *Worker) Run(ctx context.Context) {
	w.free = make(chan struct{}, 1)
	var wg sync.WaitGroup
	wg.Go(func() { w.OAuth.Authz.RunLog(ctx) })
	wg.Go(func() {
		var sending sync.WaitGroup
		for ctx.Err() == nil {
			waits, err := w.dispatch(ctx, &sending)
			w.report(ctx, "delivery", err)
			next := w.free
			if !waits {
				next = nil
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			case <-next: // there is room for what waits
				time.Sleep(20 * time.Millisecond)
			}
		}
		sending.Wait()
	})
	wg.Go(func() {
		last := time.Time{}
		every(ctx, time.Minute, func() {
			w.report(ctx, "directories", hourly(&last, func() (bool, error) { return w.Directories(ctx) }))
		})
	})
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

// hourly does the work if an hour has passed since it was last done. What could not be done, because the database was away
// or another instance had it, is tried again the next time: whoever left the company should not have an hour more for that.
func hourly(last *time.Time, work func() (ran bool, err error)) error {
	if time.Since(*last) < time.Hour {
		return nil
	}
	return guard(func() error {
		ran, err := work()
		if ran && err == nil {
			*last = time.Now()
		}
		return err
	})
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
				for range 100 { // 100,000 a minute: with something new each time, there would be no end
					n := 0
					if err := d.InTenant(ctx, t.ID, func(tx *db.Tx) (err error) { n, err = audit.Seal(ctx, tx); return err }); err != nil || n == 0 {
						return err
					}
				}
				return nil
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
				steps["remind"] = func() error { return d.InTenant(ctx, t.ID, func(tx *db.Tx) error { return w.Remind(ctx, tx) }) }
			}
		}
		for name, run := range steps {
			if err := guard(run); err != nil {
				errs = append(errs, fmt.Errorf("tenant %s: %s: %w", t.Slug, name, err))
			}
		}
	}
	if w.JobsFailed.Add(int64(len(errs))); len(errs) == 0 {
		w.LastJobs.Store(time.Now().Unix())
	}
	return true, errors.Join(errs...)
}

const (
	directoryLock = 748120933
	directoryTime = 30 * time.Minute // for the directories of one tenant
)

// Directories compares accounts with the LDAP directories they come from, unless another instance is doing so. It is not
// among the Jobs because it waits for servers of others: a slow one must not keep every tenant's sessions and keys waiting.
func (w *Worker) Directories(ctx context.Context) (ran bool, err error) {
	d := w.OAuth.DB
	conn, err := d.Pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Release()
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, directoryLock).Scan(&ran); err != nil || !ran {
		return false, err
	}
	defer conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, directoryLock)
	ts, err := tenant.List(ctx, d)
	if err != nil {
		return false, err
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, t := range ts {
		if t.Status != "active" {
			continue
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			own, cancel := context.WithTimeout(authz.AsSystem(ctx), directoryTime)
			defer cancel()
			if err := guard(func() error { return w.Fed.Sweep(own, t.ID) }); err != nil {
				w.report(ctx, "directories", fmt.Errorf("tenant %s: %w", t.Slug, err))
			}
		})
	}
	wg.Wait()
	return true, nil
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
		`DELETE FROM marks WHERE tenant_id = $1 AND name LIKE 'expiring:%' AND at < now() - interval '60 days'`,
		`DELETE FROM devices WHERE tenant_id = $1 AND last_seen < now() - interval '400 days'`,
		`DELETE FROM clients c WHERE tenant_id = $1 AND id LIKE 'http%' AND created_at < now() - interval '1 day' AND enabled
			AND NOT EXISTS (SELECT 1 FROM consents k WHERE k.tenant_id = $1 AND k.client_id = c.id) AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.tenant_id = $1 AND g.client_id = c.id)
			AND NOT EXISTS (SELECT 1 FROM pushed_requests p WHERE p.tenant_id = $1 AND p.client_id = c.id AND p.expires_at > now())`,
		`DELETE FROM agents WHERE tenant_id = $1 AND seen_at < now() - interval '1 day'`,
	} {
		errs = append(errs, sweep(ctx, d, t.ID, q))
	}
	errs = append(errs, sweep(ctx, d, t.ID, `DELETE FROM decision_log WHERE tenant_id = $1 AND at < now() - make_interval(days => $2)`, days), forget(ctx, d, t), shorten(ctx, d, t))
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

const maxAttempts = 15 // about two days

// pause is how long a message waits after an attempt that failed.
func pause(attempts int) time.Duration {
	wait := 20 * time.Second
	for range attempts - 1 {
		wait = min(3*wait, 6*time.Hour)
	}
	return wait
}

// errGone is what a receiver answers that is there no more.
var errGone = errors.New("gone")

// errFinal marks a refusal that a repetition will not change.
var errFinal = errors.New("refused")

// errNoSender is not the fault of the message: it waits for somebody to set the delivery up, until it is too old.
var errNoSender = errors.New("no delivery is configured for it")

// lane is what is sent one after the other. Receivers that take long delay their own messages and nobody else's: a webhook
// that never answers must not keep the codes waiting that people sign in with, of its tenant or of any other.
type lane struct {
	Tenant uuid.UUID
	Kind   string
	Target string // the webhook or client; empty for mails and text messages, which all go to one server
}

const (
	lanes       = 64               // at the same time; 8 of them for mails and text messages each
	lanesTenant = 4                // of them for the webhooks of one tenant
	laneTurn    = 30 * time.Second // then others that wait get the place
)

func (l lane) letters() bool { return l.Kind == "email" || l.Kind == "sms" }

// Deliver sends what is due and waits until it is sent. A message is claimed before it is sent and marked afterwards, so a
// crash in between sends it again: receivers get everything at least once, with an ID to compare.
func (w *Worker) Deliver(ctx context.Context) error {
	var sending sync.WaitGroup
	for {
		waits, err := w.dispatch(ctx, &sending)
		sending.Wait()
		if err != nil || !waits {
			return err
		}
	}
}

// dispatch starts to send what is due where nothing is being sent yet. waits: there is more, for which there was no room.
func (w *Worker) dispatch(ctx context.Context, sending *sync.WaitGroup) (waits bool, err error) {
	var due []lane
	err = w.OAuth.DB.InPlatform(ctx, func(tx pgx.Tx) (err error) {
		due, err = db.All[lane](ctx, tx, `SELECT tenant_id AS tenant, kind, CASE WHEN kind IN ('email', 'sms') THEN '' ELSE target END AS target
			FROM outbox WHERE done_at IS NULL AND next_at <= now() GROUP BY 1, 2, 3 ORDER BY min(next_at)`)
		return err
	})
	if err != nil {
		return false, err
	}
	for _, l := range due {
		if !w.enter(l) {
			waits = true
			continue
		}
		sending.Go(func() {
			defer w.leave(l)
			for start, n := time.Now(), 0; n < 20 && time.Since(start) < laneTurn; n++ {
				if more, err := w.one(ctx, l); err != nil || !more {
					w.report(ctx, "delivery", err)
					return
				}
			}
		})
	}
	return waits, nil
}

func (w *Worker) enter(l lane) bool {
	w.lanes.Lock()
	defer w.lanes.Unlock()
	same, others := 0, 0
	for x := range w.busy {
		if x == l {
			return false
		}
		if !x.letters() {
			others++
			if x.Tenant == l.Tenant {
				same++
			}
		} else if x.Kind == l.Kind {
			same++
		}
	}
	if l.letters() && same >= 8 || !l.letters() && (same >= lanesTenant || others >= lanes-16) {
		return false
	}
	if w.busy == nil {
		w.busy = map[lane]bool{}
	}
	w.busy[l] = true
	return true
}

func (w *Worker) leave(l lane) {
	w.lanes.Lock()
	defer w.lanes.Unlock()
	delete(w.busy, l)
	select {
	case w.free <- struct{}{}:
	default:
	}
}

func (w *Worker) one(ctx context.Context, l lane) (more bool, err error) {
	var q []queued
	d, t := w.OAuth.DB, l.Tenant
	order := "next_at"
	if l.letters() { // the newest first: somebody waits for a code to sign in while ten thousand invitations go out
		order = "created_at DESC"
	}
	if err := d.InTenant(ctx, t, func(tx *db.Tx) (err error) {
		// It is taken for longer than sending may last, or another instance would send it as well.
		q, err = db.All[queued](ctx, tx, `UPDATE outbox SET attempts = attempts + 1, next_at = now() + interval '1 minute'
			WHERE tenant_id = $1 AND id = (SELECT id FROM outbox WHERE tenant_id = $1 AND kind = $2 AND ($3 = '' OR target = $3) AND done_at IS NULL AND next_at <= now() ORDER BY `+order+` LIMIT 1 FOR UPDATE SKIP LOCKED)
			RETURNING id, kind, target, payload, attempts, created_at`, tx.Tenant, l.Kind, l.Target)
		return err
	}); err != nil || len(q) == 0 {
		return false, err
	}
	m := q[0]
	sendCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
	sendErr := guard(func() error { return w.send(sendCtx, t, m) })
	cancel()
	if ctx.Err() != nil && sendErr != nil {
		return false, ctx.Err() // stopped, not refused
	}
	ctx = context.WithoutCancel(ctx) // what has been sent must not be sent again because the server stops now
	// Letters hold links and codes. Events hold nothing secret, and stay for the history and another try.
	const done = `, done_at = now(), payload = CASE WHEN kind = 'webhook' THEN payload ELSE '{}' END`
	set, wait, note := "", pause(m.Attempts), ""
	switch {
	case sendErr == nil:
		w.Delivered.Add(1)
		set = done
	case errors.Is(sendErr, errNoSender):
		set, wait, note = `, attempts = attempts - 1`, 5*time.Minute, sendErr.Error()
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
		if _, err := tx.Exec(ctx, `UPDATE outbox SET next_at = now() + $4::interval, error = $3`+set+` WHERE tenant_id = $1 AND id = $2`, tx.Tenant, m.ID, strings.ToValidUTF8(note, "?"), wait); err != nil || sendErr == nil || m.Kind != "webhook" {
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
	return w.troubled(ctx, tx, m, "It was switched off, because its receiver answered that it is gone (410).")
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
	return w.troubled(ctx, tx, m, "Nothing has reached it for about two days. The last answer: "+why)
}

// troubled writes about a webhook to those who look after webhooks.
func (w *Worker) troubled(ctx context.Context, tx *db.Tx, m queued, text string) error {
	address, err := db.Column[string](ctx, tx, `SELECT url FROM webhooks WHERE tenant_id = $1 AND id = $2::uuid`, tx.Tenant, m.Target)
	if err != nil || len(address) == 0 {
		return err
	}
	return w.tell(ctx, tx, "webhooks.write", "webhook", map[string]string{"URL": address[0], "Text": text})
}

// tell writes to at most 20 people who may do something in the tenant, chosen from 200: some have no address.
func (w *Worker) tell(ctx context.Context, tx *db.Tx, action, letter string, vars map[string]string) error {
	l, err := w.OAuth.Authz.ListSubjects(ctx, tx, authz.Request{Action: action, Resource: authz.Resource{Ref: authz.Ref{Type: "tenant", ID: tx.Tenant.String()}}}, 200, true)
	if err != nil {
		return err
	}
	t, err := tenant.Get(ctx, tx)
	if err != nil {
		return err
	}
	vars["Tenant"] = t.Name
	told := 0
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
		if err := mail.Queue(ctx, tx, w.Box, "email", *u.Email, u.Language, letter, vars); err != nil {
			return err
		}
		if told++; told == 20 {
			break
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
			return errNoSender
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

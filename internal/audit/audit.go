// Package audit writes the append-only record of security-relevant events, in the same transaction
// as the change itself, and seals it into a per-tenant hash chain.
package audit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Event describes what happened. Actor and Target are opaque IDs ("user:<id>", "client:<id>").
// Personal holds names, addresses and IPs; it is stored apart so that it can be erased.
type Event struct {
	Type     string
	Actor    string // default: the actor in the context
	Target   string
	Outcome  string // default "ok"
	Data     map[string]any
	Personal map[string]any
	User     uuid.UUID // whose personal data this is; default: the actor or target
}

type origin struct{ actor, ip, agent string }
type originKey struct{}
type requestKey struct{}
type viaKey struct{}
type withKey struct{}

// Via keeps the address in the context as that of the application, before WithOrigin names the browser
// that the application says it serves.
func Via(ctx context.Context) context.Context { return context.WithValue(ctx, viaKey{}, IP(ctx)) }

// With records what the actor used to act, such as api_token:ID or client:ID. A stolen token is followed by it.
func With(ctx context.Context, credential string) context.Context {
	return context.WithValue(ctx, withKey{}, credential)
}

// WithRequest records the ID under which the request that causes the events is in the server's log.
func WithRequest(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestKey{}, id)
}

// WithOrigin records who causes the events written under ctx, and from where.
func WithOrigin(ctx context.Context, actor, ip, agent string) context.Context {
	if o, ok := ctx.Value(originKey{}).(origin); ok && ip == "" {
		ip, agent = o.ip, o.agent
	}
	// Any bytes may arrive as a User-Agent, but the database takes only text.
	return context.WithValue(ctx, originKey{}, origin{actor, ip, strings.ToValidUTF8(agent[:min(len(agent), 300)], "")})
}

// Actor returns the actor set by WithOrigin.
func Actor(ctx context.Context) string {
	if o, ok := ctx.Value(originKey{}).(origin); ok && o.actor != "" {
		return o.actor
	}
	return "system"
}

// IP returns the caller's address set by WithOrigin.
func IP(ctx context.Context) string { o, _ := ctx.Value(originKey{}).(origin); return o.ip }

// Peer returns the address that the request came from itself: that of the application, if it speaks for a browser.
func Peer(ctx context.Context) string {
	if via, ok := ctx.Value(viaKey{}).(string); ok {
		return via
	}
	return IP(ctx)
}

// Agent returns the caller's User-Agent set by WithOrigin.
func Agent(ctx context.Context) string { o, _ := ctx.Value(originKey{}).(origin); return o.agent }

// Record inserts the event and queues it for matching webhooks.
func Record(ctx context.Context, tx *db.Tx, e Event) error {
	if e.Actor == "" {
		e.Actor = Actor(ctx)
	}
	if e.Outcome == "" {
		e.Outcome = "ok"
	}
	if e.Data == nil {
		e.Data = map[string]any{}
	}
	if with, ok := ctx.Value(withKey{}).(string); ok && with != e.Actor {
		e.Data = maps.Clone(e.Data)
		e.Data["with"] = with
	}
	if ip := IP(ctx); ip != "" {
		p := map[string]any{"ip": ip, "user_agent": Agent(ctx)}
		if id, ok := ctx.Value(requestKey{}).(string); ok {
			p["request_id"] = id
		}
		if via, ok := ctx.Value(viaKey{}).(string); ok && via != ip {
			p["via"] = via
		}
		for k, v := range e.Personal {
			p[k] = v
		}
		e.Personal = p
	}
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	var commitment []byte
	if e.Personal != nil {
		salt := make([]byte, 16)
		rand.Read(salt)
		raw, err := canonical(e.Personal)
		if err != nil {
			return err
		}
		commitment = commit(salt, raw)
		var user *uuid.UUID
		for _, who := range []string{"user:" + e.User.String(), e.Actor, e.Target} {
			if id, ok := strings.CutPrefix(who, "user:"); ok && user == nil {
				if u, err := uuid.Parse(id); err == nil && u != uuid.Nil {
					user = &u
				}
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO audit_personal (tenant_id, event_id, user_id, salt, data) VALUES ($1,$2,$3,$4,$5)`, tx.Tenant, id, user, salt, e.Personal); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_events (tenant_id, id, type, actor, target, outcome, data, commitment) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		tx.Tenant, id, e.Type, e.Actor, e.Target, e.Outcome, e.Data, commitment); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO outbox (tenant_id, kind, target, payload)
		SELECT w.tenant_id, 'webhook', w.id::text, jsonb_build_object('id', $2::uuid, 'type', $3::text, 'actor', $4::text, 'target', $5::text, 'outcome', $6::text, 'data', $7::jsonb, 'at', now())
		FROM webhooks w WHERE w.tenant_id = $1 AND w.enabled AND EXISTS (SELECT 1 FROM unnest(w.events) p WHERE p = '*' OR starts_with($3::text, p))`,
		tx.Tenant, id, e.Type, e.Actor, e.Target, e.Outcome, e.Data)
	return err
}

func commit(salt, data []byte) []byte {
	m := hmac.New(sha256.New, salt)
	m.Write(data)
	return m.Sum(nil)
}

// canonical re-encodes JSON with sorted keys, so that a value read back from jsonb hashes the same.
func canonical(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var x any
	if err := d.Decode(&x); err != nil {
		return nil, err
	}
	return json.Marshal(x)
}

// Row is a stored event.
type Row struct {
	ID         uuid.UUID       `json:"id" db:"id"`
	At         time.Time       `json:"at" db:"at"`
	Type       string          `json:"type" db:"type"`
	Title      string          `json:"title" db:"-" say:"yes"` // the type in words, for people
	Actor      string          `json:"actor" db:"actor"`
	Target     string          `json:"target" db:"target"`
	Outcome    string          `json:"outcome" db:"outcome"`
	Data       json.RawMessage `json:"data" db:"data"`
	Commitment []byte          `json:"-" db:"commitment"`
	Personal   json.RawMessage `json:"personal,omitempty" db:"personal"`
}

func (r Row) hash() ([]byte, error) {
	data, err := canonical(r.Data)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal([]string{r.ID.String(), r.At.UTC().Format(time.RFC3339Nano), r.Type, r.Actor, r.Target, r.Outcome, string(data), hex.EncodeToString(r.Commitment)})
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(raw)
	return h[:], nil
}

const batch = 1000

const eventColumns = `SELECT id, at, type, actor, target, outcome, data, commitment, NULL::jsonb AS personal FROM audit_events `

// Seal appends unsealed events to the chain in batches. It returns how many it sealed.
// Until an event is sealed there is a short window without tamper evidence.
func Seal(ctx context.Context, tx *db.Tx) (int, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('audit' || $1::text, 0))`, tx.Tenant); err != nil {
		return 0, err
	}
	events, err := db.All[Row](ctx, tx, eventColumns+`WHERE tenant_id = $1 AND seal IS NULL ORDER BY id LIMIT $2`, tx.Tenant, batch)
	if err != nil || len(events) == 0 {
		return 0, err
	}
	last, err := head(ctx, tx)
	if err != nil {
		return 0, err
	}
	ids := make([]uuid.UUID, len(events))
	for i, e := range events {
		ids[i] = e.ID
	}
	sum, err := link(last.N+1, last.Hash, events)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE audit_events e SET seal = $2, pos = x.pos - 1 FROM unnest($3::uuid[]) WITH ORDINALITY x(id, pos) WHERE e.tenant_id = $1 AND e.id = x.id`, tx.Tenant, last.N+1, ids); err != nil {
		return 0, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_seals (tenant_id, n, events, prev, hash) VALUES ($1,$2,$3,$4,$5)`, tx.Tenant, last.N+1, len(events), last.Hash, sum)
	return len(events), err
}

func link(n int64, prev []byte, events []Row) ([]byte, error) {
	h := sha256.New()
	h.Write([]byte("audit/1"))
	binary.Write(h, binary.BigEndian, n)
	binary.Write(h, binary.BigEndian, int64(len(events)))
	h.Write(prev)
	for _, e := range events {
		x, err := e.hash()
		if err != nil {
			return nil, err
		}
		h.Write(x)
	}
	return h.Sum(nil), nil
}

// Checkpoint names a position in the chain. Kept outside Wardreeve, it proves later that nothing before it changed.
type Checkpoint struct {
	N    int64     `json:"n" db:"n"`
	Hash []byte    `json:"hash" db:"hash"`
	At   time.Time `json:"at" db:"at"`
}

func head(ctx context.Context, tx *db.Tx) (Checkpoint, error) {
	c, err := db.One[Checkpoint](ctx, tx, `SELECT n, hash, at FROM audit_seals WHERE tenant_id = $1 ORDER BY n DESC LIMIT 1`, tx.Tenant)
	if errors.Is(err, db.ErrNotFound) {
		return Checkpoint{Hash: make([]byte, 32)}, nil
	}
	return c, err
}

// Head returns the newest checkpoint.
func Head(ctx context.Context, tx *db.Tx) (Checkpoint, error) { return head(ctx, tx) }

// Report is the result of checking the chain.
type Report struct {
	Seals    int64     `json:"seals"`
	Events   int64     `json:"events"`
	Unsealed int64     `json:"unsealed"`
	Erased   int64     `json:"erased"` // events whose personal part was removed on purpose
	OK       bool      `json:"ok"`
	Problem  string    `json:"problem,omitempty"`
	Begins   time.Time `json:"begins,omitzero"` // set if the tenant's rule has removed what was older
}

// Verify recomputes the whole chain and compares it with an optional outside checkpoint.
func Verify(ctx context.Context, tx *db.Tx, outside *Checkpoint) (Report, error) {
	r := Report{}
	fail := func(f string, a ...any) (Report, error) { r.Problem = fmt.Sprintf(f, a...); return r, nil }
	prev := make([]byte, 32)
	first := Checkpoint{N: 1}
	if err := tx.QueryRow(ctx, `SELECT n, at FROM audit_seals WHERE tenant_id = $1 ORDER BY n LIMIT 1`, tx.Tenant).Scan(&first.N, &first.At); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return r, err
	}
	matched := outside == nil || outside.N == 0
	if first.N > 1 { // only the rule may shorten it, and says where it cut
		cut, err := lastCut(ctx, tx)
		if err != nil {
			return r, err
		}
		if cut.Seal != first.N-1 {
			return fail("seals 1 to %d are missing", first.N-1)
		}
		if prev, err = hex.DecodeString(cut.Hash); err != nil {
			return r, err
		}
		if r.Begins = first.At; !matched && outside.N < first.N {
			if outside.N < cut.Seal {
				return fail("the outside checkpoint names seal %d, which the tenant's rule has removed since; compare with a newer one", outside.N)
			}
			if !bytes.Equal(outside.Hash, prev) {
				return fail("seal %d differs from the outside checkpoint", outside.N)
			}
			matched = true
		}
	}
	n := first.N
	for ; ; n++ {
		type seal struct {
			Events int    `db:"events"`
			Prev   []byte `db:"prev"`
			Hash   []byte `db:"hash"`
		}
		s, err := db.One[seal](ctx, tx, `SELECT events, prev, hash FROM audit_seals WHERE tenant_id = $1 AND n = $2`, tx.Tenant, n)
		if errors.Is(err, db.ErrNotFound) {
			break
		} else if err != nil {
			return r, err
		}
		events, err := db.All[Row](ctx, tx, `SELECT e.id, e.at, e.type, e.actor, e.target, e.outcome, e.data, e.commitment, to_jsonb(p) AS personal
			FROM audit_events e LEFT JOIN audit_personal p ON p.tenant_id = e.tenant_id AND p.event_id = e.id
			WHERE e.tenant_id = $1 AND e.seal = $2 ORDER BY e.pos`, tx.Tenant, n)
		if err != nil {
			return r, err
		}
		if len(events) != s.Events {
			return fail("seal %d covers %d events, found %d", n, s.Events, len(events))
		}
		sum, err := link(n, prev, events)
		if err != nil {
			return r, err
		}
		if !bytes.Equal(s.Prev, prev) || !bytes.Equal(s.Hash, sum) {
			return fail("seal %d does not match its events", n)
		}
		for _, e := range events {
			if e.Commitment == nil {
				continue
			}
			if e.Personal == nil {
				r.Erased++
				continue
			}
			var p struct {
				Salt string          `json:"salt"`
				Data json.RawMessage `json:"data"`
			}
			if err := json.Unmarshal(e.Personal, &p); err != nil {
				return r, err
			}
			salt, err := hex.DecodeString(p.Salt[2:]) // jsonb shows bytea as \x…
			if err != nil {
				return r, err
			}
			raw, err := canonical(p.Data)
			if err != nil {
				return r, err
			}
			if !hmac.Equal(commit(salt, raw), e.Commitment) {
				return fail("personal data of event %s was altered", e.ID)
			}
		}
		prev = sum
		r.Seals, r.Events = r.Seals+1, r.Events+int64(len(events))
		if outside != nil && outside.N == n {
			if !bytes.Equal(outside.Hash, sum) {
				return fail("seal %d differs from the outside checkpoint", n)
			}
			matched = true
		}
	}
	if !matched {
		return fail("the outside checkpoint names seal %d, but the chain ends at %d", outside.N, first.N+r.Seals-1)
	}
	// What lies behind a hole was not looked at.
	var end int64
	if err := tx.QueryRow(ctx, `SELECT greatest((SELECT max(n) FROM audit_seals WHERE tenant_id = $1), (SELECT max(seal) FROM audit_events WHERE tenant_id = $1 AND seal IS NOT NULL), 0)`, tx.Tenant).Scan(&end); err != nil {
		return r, err
	}
	if end >= n {
		return fail("seal %d is missing", n)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND seal IS NULL`, tx.Tenant).Scan(&r.Unsealed); err != nil {
		return r, err
	}
	r.OK = true
	return r, nil
}

// cut is what the event audit.shortened says: the last seal that is gone.
type cut struct {
	Seal   int64  `json:"seal"`
	Hash   string `json:"hash"`
	Events int64  `json:"events"`
}

func lastCut(ctx context.Context, tx *db.Tx) (c cut, err error) {
	raw, err := db.One[struct {
		Data json.RawMessage `db:"data"`
	}](ctx, tx, `SELECT data FROM audit_events WHERE tenant_id = $1 AND type = 'audit.shortened' ORDER BY id DESC LIMIT 1`, tx.Tenant)
	if errors.Is(err, db.ErrNotFound) {
		return c, nil
	} else if err != nil {
		return c, err
	}
	return c, json.Unmarshal(raw.Data, &c)
}

const atOnce = 20000 // events that one transaction removes

// Shorten removes the oldest seals with their events, at most atOnce events, once a whole day of them is older than
// days, and records where it cut, so that the rest still verifies. It says whether there is more.
func Shorten(ctx context.Context, tx *db.Tx, days int) (more bool, err error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('audit' || $1::text, 0))`, tx.Tenant); err != nil {
		return false, err
	}
	var last cut
	err = tx.QueryRow(ctx, `WITH old AS (SELECT n, hash, sum(events) OVER (ORDER BY n) AS sum, row_number() OVER (ORDER BY n) AS i FROM audit_seals
			WHERE tenant_id = $1 AND at < now() - make_interval(days => $2) AND n < (SELECT max(n) FROM audit_seals WHERE tenant_id = $1) ORDER BY n LIMIT $3)
		SELECT n, encode(hash, 'hex'), sum FROM old WHERE (sum <= $3 OR i = 1)
			AND (SELECT at FROM audit_seals WHERE tenant_id = $1 ORDER BY n LIMIT 1) < now() - make_interval(days => $2 + 1) ORDER BY n DESC LIMIT 1`, tx.Tenant, days, atOnce).Scan(&last.Seal, &last.Hash, &last.Events)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM audit_personal WHERE tenant_id = $1 AND event_id IN (SELECT id FROM audit_events WHERE tenant_id = $1 AND seal <= $2)`, tx.Tenant, last.Seal); err != nil {
		return false, err
	}
	c, err := tx.Exec(ctx, `DELETE FROM audit_events WHERE tenant_id = $1 AND seal <= $2`, tx.Tenant, last.Seal)
	if err != nil {
		return false, err
	}
	if c.RowsAffected() != last.Events { // the database keeps what is too young, or somebody changed the log
		return false, fmt.Errorf("the audit log is not shortened: %d of %d events could be removed", c.RowsAffected(), last.Events)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM audit_seals WHERE tenant_id = $1 AND n <= $2`, tx.Tenant, last.Seal); err != nil {
		return false, err
	}
	return true, Record(ctx, tx, Event{Type: "audit.shortened", Target: "tenant:" + tx.Tenant.String(), Data: map[string]any{"events": last.Events, "seal": last.Seal, "hash": last.Hash}})
}

// Erase removes a person's data from the audit trail. The chain still verifies.
func Erase(ctx context.Context, tx *db.Tx, user uuid.UUID) error {
	_, err := tx.Exec(ctx, `DELETE FROM audit_personal WHERE tenant_id = $1 AND user_id = $2`, tx.Tenant, user)
	return err
}

// Filter selects events for List. Zero fields match everything.
type Filter struct {
	Type, Actor, Target string // Actor is also what somebody acted with: api_token:ID or client:ID
	Since, Until        time.Time
	Request             string    // ID of the request that caused them
	Before              uuid.UUID // page cursor: older than this event
	Limit               int
	Personal            bool
}

// List returns the newest matching events first.
func List(ctx context.Context, tx *db.Tx, f Filter) ([]Row, error) {
	// Three filters are left out of the statement when nobody asks for them, so that PostgreSQL sees which index helps. The
	// credential is searched only when the filter names one: together with it, no index helps with the actor.
	where := ""
	if f.Actor != "" {
		where = ` AND (e.target = $3 AND e.actor = $3 OR e.actor = $3 AND e.actor <> e.target)` // each half has its index
		if !strings.HasPrefix(f.Actor, "user:") {
			where = ` AND (e.actor = $3 OR e.data->>'with' = $3)`
		}
	}
	if f.Target != "" {
		where += ` AND e.target = $4`
	}
	if f.Request != "" {
		where += ` AND p.data->>'request_id' = $10`
	}
	rows, err := db.All[Row](ctx, tx, `SELECT e.id, e.at, e.type, e.actor, e.target, e.outcome, e.data, e.commitment, CASE WHEN $9 THEN p.data END AS personal
		FROM audit_events e LEFT JOIN audit_personal p ON p.tenant_id = e.tenant_id AND p.event_id = e.id
		WHERE e.tenant_id = $1 AND ($2 = '' OR starts_with(e.type, $2)) AND $3::text IS NOT NULL AND $4::text IS NOT NULL AND $10::text IS NOT NULL
		  AND ($5::timestamptz IS NULL OR e.at >= $5) AND ($6::timestamptz IS NULL OR e.at < $6) AND ($7::uuid IS NULL OR e.id < $7)`+where+`
		ORDER BY e.id DESC LIMIT $8`, tx.Tenant, f.Type, f.Actor, f.Target, nz(f.Since), nz(f.Until), nz(f.Before), f.Limit, f.Personal, f.Request)
	for i := range rows {
		rows[i].Title = titles[rows[i].Type]
	}
	return rows, err
}

func nz[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}
	return &v
}

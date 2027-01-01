package authz

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	_ "time/tzdata" // the zones of tenants, on machines that have none

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Engine answers questions from the database and applies authorization changes to it.
type Engine struct {
	DB      *db.DB
	sets    sync.Map // setKey -> *Set; versions are immutable, so entries never go stale
	log     chan logged
	Dropped atomic.Int64 // decision log entries lost because the writer was behind
}

func NewEngine(d *db.DB) *Engine { return &Engine{DB: d, log: make(chan logged, 10000)} }

type setKey struct {
	tenant, app uuid.UUID
	epoch       int // a tenant that came back from an export may have another text under the same number
	version     int
}

// Options apply to a whole batch.
type Options struct {
	MinRevision string          // refuse as stale if the data is older
	Sets        map[string]*Set // preview: evaluate these instead of the active versions, by application slug
	listing     bool
	could       bool
}

type tenantRow struct {
	Epoch    int
	Revision int64
	Status   string
	Settings struct {
		Timezone  string `json:"timezone"`
		Decisions struct {
			Permits bool `json:"log_permits"`
			Inputs  bool `json:"log_inputs"`
		} `json:"decisions"`
	}
}

// Revision renders the consistency token of a tenant state (DA-02).
func Revision(tenant uuid.UUID, epoch int, rev int64) string {
	return tenant.String()[24:] + "." + strconv.Itoa(epoch) + "." + strconv.FormatInt(rev, 10)
}

// AtLeast reports whether have is as new as want. A different tenant or restore epoch never is.
func AtLeast(have, want string) bool {
	h, w := strings.Split(have, "."), strings.Split(want, ".")
	if len(h) != 3 || len(w) != 3 || h[0] != w[0] || h[1] != w[1] {
		return false
	}
	a, err1 := strconv.ParseInt(h[2], 10, 64)
	b, err2 := strconv.ParseInt(w[2], 10, 64)
	return err1 == nil && err2 == nil && a >= b
}

// Check answers each request from one snapshot of the primary database. A returned error means no
// decision was made; callers must refuse.
func (e *Engine) Check(ctx context.Context, tenant uuid.UUID, reqs []Request, opt Options) ([]Decision, error) {
	var out []Decision
	err := e.DB.Consistent(ctx, tenant, func(tx *db.Tx) (err error) {
		out, err = e.Decide(ctx, tx, reqs, opt)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Decide is Check inside an existing transaction, which must be a single snapshot. Permits that a
// policy wants recorded are recorded in the same transaction: without the record there is no permit.
func (e *Engine) Decide(ctx context.Context, tx *db.Tx, reqs []Request, opt Options) ([]Decision, error) {
	out, err := e.CheckTx(ctx, tx, reqs, opt)
	if err != nil {
		return nil, err
	}
	for i, d := range out {
		if d.audit {
			if err := audit.Record(ctx, tx, audit.Event{Type: "decision.allowed", Actor: "user:" + reqs[i].Principal, Target: reqs[i].Resource.String(),
				Data: map[string]any{"action": reqs[i].Action, "policy_version": d.Version, "client": reqs[i].Session.Client}}); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// CheckTx answers without recording. It serves Wardreeve's own permission checks, lists and previews.
func (e *Engine) CheckTx(ctx context.Context, tx *db.Tx, reqs []Request, opt Options) ([]Decision, error) {
	out := make([]Decision, len(reqs))
	fail := func(result, reason, detail, rev string) {
		for i := range out {
			d := Decision{Revision: rev}
			if reqs[i].Explain {
				d.Explanation = &Explanation{Source: "central"}
			}
			out[i] = d.with(result, reason, detail)
		}
	}
	t, err := db.One[tenantRow](ctx, tx, `SELECT epoch, revision, status, settings FROM tenants WHERE id = $1`, tx.Tenant)
	if err != nil {
		return nil, err
	}
	rev := Revision(tx.Tenant, t.Epoch, t.Revision)
	if t.Status != "active" {
		fail(Deny, ReasonDisabled, "the tenant is "+t.Status, rev)
		return out, nil
	}
	if opt.MinRevision != "" && !AtLeast(rev, opt.MinRevision) {
		fail(Indeterminate, ReasonStale, "data is at "+rev+", asked for "+opt.MinRevision, rev)
		return out, nil
	}
	en := env{now: time.Now(), zone: zone(t.Settings.Timezone), listing: opt.listing, could: opt.could}

	sets, apps, err := e.active(ctx, tx, reqs, opt)
	if err != nil {
		return nil, err
	}
	var parts []part
	var ws []want
	delegated := chainsFunc(e.chains)
	if opt.listing {
		delegated = e.chainsOnce()
	}
	for i, r := range reqs {
		out[i].Revision = rev
		if r.Explain {
			out[i].Explanation = &Explanation{Source: "central"}
		}
		err := checkParents(r.Resource, sets)
		if !opt.listing || r.Resource.ID != unknown {
			err = errors.Join(r.Resource.check(), err)
		}
		if err != nil {
			out[i] = out[i].with(Indeterminate, ReasonInvalid, err.Error())
			continue
		}
		w := want{principal: r.Principal, resource: r.Resource.Ref, parents: r.Resource.Parents, action: r.Action, explain: r.Explain,
			implicit: []Ref{{"tenant", tx.Tenant.String()}}}
		if app, _, owned := strings.Cut(r.Resource.Type, "."); owned {
			if w.set = sets[app]; w.set == nil {
				out[i] = out[i].with(Indeterminate, ReasonNoPolicy, "application "+app+" does not exist or has no active policy version")
				continue
			}
			w.implicit = append(w.implicit, Ref{"application", apps[app].String()})
		}
		ways, err := waysTo(ctx, tx, i, r, delegated)
		if err != nil {
			return nil, err
		}
		if len(ways) == 0 {
			out[i] = out[i].with(Deny, ReasonDelegation, "no valid delegation covers this")
			continue
		}
		for _, p := range ways {
			w.principal = p.who
			parts, ws = append(parts, p), append(ws, w)
		}
	}
	fs, err := load(ctx, tx, ws)
	if err != nil {
		return nil, err
	}
	var way Decision // the answer of the way that is being evaluated
	for j, p := range parts {
		r := reqs[p.req]
		r.Principal = p.who
		en.delegated = len(p.via) > 0 || !p.first
		d := decide(ws[j], fs[j], r, en)
		d.Revision = rev
		if p.first {
			if d.Explanation != nil {
				d.Explanation.Delegation = p.via
			}
			way = d
		} else if (way.Allowed || en.listing && way.Reason == ReasonNoMatch) && !d.Allowed && d.Reason != ReasonNoMatch {
			// Those acting for someone else need no permission of their own, but a prohibition or an
			// unanswerable question about them still refuses.
			way = d
		} else if way.Allowed && d.unsure {
			way.Obligations = nil
			way = way.with(conditional, "", "")
		}
		// A delegation that no longer helps must not hide another one that does. Without any, the first one's reason counts.
		if last := j+1 == len(parts) || parts[j+1].first; last && (out[p.req].Result == "" || !out[p.req].Allowed && (way.Allowed || way.Result == conditional)) {
			out[p.req] = way
		}
	}
	return out, nil
}

// part is somebody whose facts an answer needs: the principal, and everyone in a delegation chain.
type part struct {
	req   int
	who   string
	via   []string // delegation IDs, on the first part
	first bool     // of one way to an answer; a request that relies on a delegation may have several
}

// chainsFunc finds the delegations that a request relies on: see chains.
type chainsFunc func(ctx context.Context, tx *db.Tx, r Request, every bool) ([][]delegation, bool, error)

// waysTo returns the ways to an answer for request i, one after another. There is none if it relies on a delegation that is not valid.
func waysTo(ctx context.Context, tx *db.Tx, i int, r Request, delegated chainsFunc) (ways []part, err error) {
	if r.Capability == "" && r.OnBehalfOf == "" {
		return []part{{req: i, who: r.Principal, first: true}}, nil
	}
	chains, _, err := delegated(ctx, tx, r, false)
	for _, ds := range chains {
		start := len(ways)
		ways = append(ways, part{req: i, who: ds[len(ds)-1].Delegator.String(), first: true})
		for _, d := range ds {
			ways[start].via = append(ways[start].via, d.ID.String())
			if d.Delegatee != nil {
				ways = append(ways, part{req: i, who: d.Delegatee.String()})
			}
		}
	}
	return ways, err
}

// checkParents looks at the containers that the application names. They are its own, or groups if its model puts any type
// into groups: who has access to those of others is not its business.
func checkParents(r Resource, sets map[string]*Set) error {
	if len(r.Parents) > 20 {
		return errors.New("more than 20 parents")
	}
	app, _, owned := strings.Cut(r.Type, ".")
	for _, p := range r.Parents {
		if err := p.check(); err != nil {
			return err
		}
		own := owned && strings.HasPrefix(p.Type, app+".")
		if set := sets[app]; p.Type == "group" && set != nil {
			own = slices.ContainsFunc(slices.Collect(maps.Values(set.Model.Types)), func(t Type) bool { return slices.Contains(t.Relations["parent"].Subjects, "group") })
		}
		if !own {
			return fmt.Errorf("%s cannot be a parent of %s", p.Type, r.Type)
		}
	}
	return nil
}

func zone(name string) *time.Location {
	if l, err := time.LoadLocation(name); err == nil {
		return l
	}
	return time.UTC
}

// Without answers as far as that is possible without attributes and context. It is no permit.
func (e *Engine) Without(ctx context.Context, tx *db.Tx, r Request) (Decision, error) {
	ds, err := e.CheckTx(ctx, tx, []Request{r}, Options{listing: true})
	if err != nil {
		return Decision{}, err
	}
	ds[0].Allowed = false
	return ds[0], nil
}

// Covers reports whether an approval for these details is one for the question.
func (e *Engine) Covers(ctx context.Context, tx *db.Tx, d Details, r Request) (bool, error) {
	sets, _, err := e.active(ctx, tx, []Request{r}, Options{})
	app, _, _ := strings.Cut(r.Resource.Type, ".")
	return err == nil && (d.Empty() || sets[app] != nil && sets[app].same(r.Resource.Type, d, r)), err
}

// CheckDetails reports values that the model does not know or that are of another type.
func (e *Engine) CheckDetails(ctx context.Context, tx *db.Tx, typ string, d Details) error {
	if d.Empty() {
		return nil
	}
	if len(d.Attributes)+len(d.Context) > 50 || len(mustJSON(d)) > 8<<10 {
		return invalid("details are at most 50 values in 8 KiB")
	}
	sets, _, err := e.active(ctx, tx, []Request{{Resource: Resource{Ref: Ref{Type: typ}}}}, Options{})
	if err != nil {
		return err
	}
	app, _, _ := strings.Cut(typ, ".")
	s := sets[app]
	// Compared with themselves as they will be read from the database.
	var stored Details
	if s == nil || json.Unmarshal(mustJSON(d), &stored) != nil || !s.same(typ, stored, Request{Resource: Resource{Attributes: d.Attributes}, Context: d.Context}) {
		return invalid("details has a name that the model does not know, or a value of another type")
	}
	return nil
}

// ApproveWith is the action whose holders decide about requests for objects of a type, as the active model says. Mostly none.
func (e *Engine) ApproveWith(ctx context.Context, tx *db.Tx, typ string) (string, error) {
	app, name, owned := strings.Cut(typ, ".")
	if !owned {
		return "", nil
	}
	sets, _, err := e.active(ctx, tx, []Request{{Resource: Resource{Ref: Ref{Type: typ}}}}, Options{})
	if err != nil || sets[app] == nil {
		return "", err
	}
	return sets[app].Model.Types[name].Approve, nil
}

type appRow struct {
	ID            uuid.UUID
	Slug          string
	ActiveVersion *int
	Epoch         int
}

func (e *Engine) active(ctx context.Context, tx *db.Tx, reqs []Request, opt Options) (map[string]*Set, map[string]uuid.UUID, error) {
	var slugs []string
	for _, r := range reqs {
		if app, _, ok := strings.Cut(r.Resource.Type, "."); ok && !slices.Contains(slugs, app) {
			slugs = append(slugs, app)
		}
	}
	sets, ids := map[string]*Set{}, map[string]uuid.UUID{}
	if len(slugs) == 0 {
		return sets, ids, nil
	}
	rows, err := db.All[appRow](ctx, tx, `SELECT id, slug, active_version, (SELECT epoch FROM tenants WHERE id = $1) AS epoch FROM applications WHERE tenant_id = $1 AND slug = ANY($2)`, tx.Tenant, slugs)
	if err != nil {
		return nil, nil, err
	}
	for _, a := range rows {
		ids[a.Slug] = a.ID
		if s := opt.Sets[a.Slug]; s != nil {
			sets[a.Slug] = s
		} else if a.ActiveVersion != nil {
			if sets[a.Slug], err = e.set(ctx, tx, a); err != nil {
				return nil, nil, err
			}
		}
	}
	return sets, ids, nil
}

// Active returns the version of an application that decides now, or nil.
func (e *Engine) Active(ctx context.Context, tx *db.Tx, a App) (*Set, error) {
	if a.ActiveVersion == nil {
		return nil, nil
	}
	var epoch int
	if err := tx.QueryRow(ctx, `SELECT epoch FROM tenants WHERE id = $1`, tx.Tenant).Scan(&epoch); err != nil {
		return nil, err
	}
	return e.set(ctx, tx, appRow{a.ID, a.Slug, a.ActiveVersion, epoch})
}

// set returns the compiled version that is active.
func (e *Engine) set(ctx context.Context, tx *db.Tx, a appRow) (*Set, error) {
	app, slug, version := a.ID, a.Slug, *a.ActiveVersion
	key := setKey{tx.Tenant, app, a.Epoch, version}
	if s, ok := e.sets.Load(key); ok {
		return s.(*Set), nil
	}
	v, err := db.One[struct {
		Model    []byte
		Policies string
		State    string
	}](ctx, tx, `SELECT model, policies, state FROM policy_versions WHERE tenant_id = $1 AND app_id = $2 AND version = $3`, tx.Tenant, app, version)
	if err != nil {
		return nil, err
	}
	m, err := UnmarshalModel(v.Model)
	if err != nil {
		return nil, err
	}
	s, problems := Compile(slug, version, m, v.Policies)
	if len(problems) > 0 {
		return nil, fmt.Errorf("policy version %d of %s: %w", version, slug, problems[0])
	}
	if v.State == "published" { // only frozen text may be cached
		e.keep(key, s)
	}
	return s, nil
}

const kept = 4 // versions of one application: the active one, and some that are compared with it or came before

// keep remembers a compiled version instead of the oldest one of its application. Whoever publishes every hour must not
// fill the memory that all tenants share.
func (e *Engine) keep(key setKey, s *Set) {
	e.sets.Store(key, s)
	var others []setKey
	e.sets.Range(func(k, _ any) bool {
		if x := k.(setKey); x.tenant == key.tenant && x.app == key.app && x != key {
			others = append(others, x)
		}
		return true
	})
	slices.SortFunc(others, func(a, b setKey) int { return cmp.Or(a.epoch-b.epoch, a.version-b.version) })
	for i := range len(others) - (kept - 1) {
		e.sets.Delete(others[i])
	}
}

type delegation struct {
	ID         uuid.UUID
	Parent     *uuid.UUID
	Delegator  uuid.UUID
	Delegatee  *uuid.UUID
	Actions    []string
	ObjectType string
	ObjectID   string
	Live       bool
}

func (d delegation) covers(action string, o Ref) bool {
	return d.Live && (slices.Contains(d.Actions, action) || slices.Contains(d.Actions, "*")) &&
		d.ObjectType == o.Type && (d.ObjectID == "*" || d.ObjectID == o.ID)
}

const (
	maxChain = 5
	maxWays  = 10 // delegations that are tried for one request
)

// chains finds the delegations the request can rely on, newest first, each with everything it was derived from.
// Every link must be live and cover the request; with every also those for other objects of the type, for lists.
func (e *Engine) chains(ctx context.Context, tx *db.Tx, r Request, every bool) ([][]delegation, bool, error) {
	const cols = `id, parent_id AS parent, delegator_id AS delegator, delegatee_id AS delegatee, actions, object_type, object_id,
		revoked_at IS NULL AND not_before <= now() AND expires_at > now() AS live`
	var starts []delegation
	var err error
	if r.Capability != "" {
		starts, err = db.All[delegation](ctx, tx, `SELECT `+cols+` FROM delegations WHERE tenant_id = $1 AND token_hash = $2`, tx.Tenant, hashToken(r.Capability))
	} else if id, perr := uuid.Parse(r.Principal); perr == nil {
		// Anybody can delegate to anybody, so only what matters here counts towards the limit.
		starts, err = db.All[delegation](ctx, tx, `SELECT `+cols+` FROM delegations d WHERE tenant_id = $1 AND delegatee_id = $2
			AND object_type = $3 AND ($7 OR object_id IN ('*', $4)) AND actions && ARRAY['*', $5] AND revoked_at IS NULL AND not_before <= now() AND expires_at > now()
			AND EXISTS (WITH RECURSIVE up(parent, who) AS (SELECT d.parent_id, d.delegator_id
				UNION SELECT p.parent_id, p.delegator_id FROM up JOIN delegations p ON p.tenant_id = $1 AND p.id = up.parent)
				SELECT 1 FROM up WHERE who::text = $6)
			ORDER BY created_at DESC LIMIT 100`, tx.Tenant, id, r.Resource.Type, r.Resource.ID, r.Action, r.OnBehalfOf, every)
	}
	if err != nil {
		return nil, false, err
	}
	var out [][]delegation
	for _, d := range starts {
		on := r.Resource.Ref
		if every {
			on.ID = d.ObjectID
		}
		list := []delegation{d}
		ok := d.covers(r.Action, on)
		for ok && d.Parent != nil {
			if d, err = db.One[delegation](ctx, tx, `SELECT `+cols+` FROM delegations WHERE tenant_id = $1 AND id = $2`, tx.Tenant, *d.Parent); err != nil {
				return nil, false, err
			}
			list = append(list, d)
			ok = len(list) <= maxChain && d.covers(r.Action, on)
		}
		if ok && (r.OnBehalfOf == "" || slices.ContainsFunc(list, func(d delegation) bool { return d.Delegator.String() == r.OnBehalfOf })) {
			if out = append(out, list); len(out) == maxWays && !every {
				break
			}
		}
	}
	return out, len(starts) < 100, nil
}

// chainsOnce is chains for the many questions of a list, which differ in nothing but the object or the one who asks: it reads
// the delegations of each only once.
func (e *Engine) chainsOnce() chainsFunc {
	type known struct {
		chains [][]delegation
		all    bool
	}
	seen := map[[5]string]known{}
	return func(ctx context.Context, tx *db.Tx, r Request, _ bool) ([][]delegation, bool, error) {
		key := [5]string{r.Principal, r.OnBehalfOf, r.Capability, r.Resource.Type, r.Action}
		k, ok := seen[key]
		if !ok {
			var err error
			if k.chains, k.all, err = e.chains(ctx, tx, r, true); err != nil {
				return nil, false, err
			}
			seen[key] = k
		}
		if !k.all {
			return e.chains(ctx, tx, r, false)
		}
		var out [][]delegation
		for _, ds := range k.chains {
			if len(out) < maxWays && !slices.ContainsFunc(ds, func(d delegation) bool { return !d.covers(r.Action, r.Resource.Ref) }) {
				out = append(out, ds)
			}
		}
		return out, true, nil
	}
}

// ---------------------------------------------------------------- decision log and usage

type logged struct {
	tenant uuid.UUID
	at     time.Time
	req    Request
	d      Decision
	inputs bool
	write  bool
}

// Log queues decisions for the decision log (AU-03) and the usage statistics. It never delays or
// changes an answer; what does not fit the queue is counted in Dropped.
func (e *Engine) Log(tenant uuid.UUID, reqs []Request, ds []Decision, permits, inputs bool) {
	for i := range ds {
		e.LogAt(tenant, time.Now(), reqs[i], ds[i], permits, inputs)
	}
}

// LogAt queues a decision that was made elsewhere.
func (e *Engine) LogAt(tenant uuid.UUID, at time.Time, r Request, d Decision, permits, inputs bool) {
	// All entries of a tenant are written together: text that the database refuses must not cost the others.
	for _, s := range []*string{&r.Principal, &r.Action, &r.Resource.Type, &r.Resource.ID, &d.Reason} {
		*s = strings.ReplaceAll(strings.ToValidUTF8(*s, "\uFFFD"), "\x00", "\uFFFD")
	}
	d.Version = min(max(d.Version, 0), math.MaxInt32)
	select {
	case e.log <- logged{tenant, at, r, d, inputs, permits || !d.Allowed}:
	default:
		e.Dropped.Add(1)
	}
}

// RunLog writes queued decisions until ctx ends, then writes what is left.
func (e *Engine) RunLog(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			e.FlushLog(context.WithoutCancel(ctx))
			return
		case <-tick.C:
			e.FlushLog(ctx)
		}
	}
}

// FlushLog writes everything queued now.
func (e *Engine) FlushLog(ctx context.Context) {
	byTenant := map[uuid.UUID][]logged{}
	for n := len(e.log); n > 0; n-- {
		l := <-e.log
		byTenant[l.tenant] = append(byTenant[l.tenant], l)
	}
	for tenant, list := range byTenant {
		e.writeLog(ctx, tenant, list)
	}
}

// writeLog writes the decisions of one tenant together. If the database refuses a value, such as a zero byte in the
// attributes of a question, it looks for the entry with it, so that one caller cannot make the decisions of others vanish.
func (e *Engine) writeLog(ctx context.Context, tenant uuid.UUID, list []logged) {
	err := e.DB.InTenant(ctx, tenant, func(tx *db.Tx) error {
		b := &pgx.Batch{}
		used := map[[3]string]bool{}
		for _, l := range list {
			if l.write {
				var in []byte
				if l.inputs {
					in = mustJSON(l.req)
				}
				b.Queue(`INSERT INTO decision_log (tenant_id, at, client_id, principal, action, object, result, reason, version, revision, request)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, tenant, l.at, l.req.Session.Client, l.req.Principal, l.req.Action, l.req.Resource.String(),
					l.d.Result, l.d.Reason, l.d.Version, revNumber(l.d.Revision), in)
			}
			if l.d.Allowed && uuid.Validate(l.req.Principal) == nil { // whoever holds a capability is nobody in particular
				used[[3]string{l.req.Principal, l.req.Resource.Type, l.req.Action}] = true
			}
		}
		keys := make([][3]string, 0, len(used))
		for k := range used {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b [3]string) int { return slices.Compare(a[:], b[:]) }) // same lock order everywhere
		for _, k := range keys {
			b.Queue(`INSERT INTO permission_usage (tenant_id, principal_id, object_type, action, last_used) VALUES ($1,$2,$3,$4,current_date)
				ON CONFLICT (tenant_id, principal_id, object_type, action) DO UPDATE SET last_used = current_date WHERE permission_usage.last_used < current_date`,
				tenant, k[0], k[1], k[2])
		}
		return tx.SendBatch(ctx, b).Close()
	})
	if err == nil {
		return
	}
	var refused *pgconn.PgError
	if errors.As(err, &refused) && strings.HasPrefix(refused.Code, "22") { // a value, and not the database, is the trouble
		if n := len(list) / 2; n > 0 {
			e.writeLog(ctx, tenant, list[:n])
			e.writeLog(ctx, tenant, list[n:])
			return
		}
		if list[0].inputs { // better without its inputs than not at all
			list[0].inputs = false
			e.writeLog(ctx, tenant, list)
			return
		}
	}
	e.Dropped.Add(int64(len(list)))
	slog.Error("decision log not written", "tenant", tenant, "entries", len(list), "error", err)
}

func revNumber(token string) int64 {
	n, _ := strconv.ParseInt(token[strings.LastIndexByte(token, '.')+1:], 10, 64)
	return n
}

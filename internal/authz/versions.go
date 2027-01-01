package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Version is one state of an application's model and policies. Once submitted it cannot change.
type Version struct {
	Version     int             `json:"version"`
	Model       json.RawMessage `json:"model"`
	Policies    string          `json:"policies"`
	Scenarios   json.RawMessage `json:"scenarios"`
	Note        string          `json:"note"`
	State       string          `json:"state"` // draft, review, published
	CreatedBy   string          `json:"created_by"`
	CreatedAt   time.Time       `json:"created_at"`
	ApprovedBy  *string         `json:"approved_by,omitempty"`
	PublishedBy *string         `json:"published_by,omitempty"`
	PublishedAt *time.Time      `json:"published_at,omitempty"`
	Active      bool            `json:"active"`
}

const versionSQL = `SELECT v.version, v.model, v.policies, v.scenarios, v.note, v.state, v.created_by, v.created_at, v.approved_by, v.published_by, v.published_at,
	coalesce(a.active_version = v.version, false) AS active
	FROM policy_versions v JOIN applications a ON a.tenant_id = v.tenant_id AND a.id = v.app_id WHERE v.tenant_id = $1 AND v.app_id = $2 `

// Versions lists the versions of an application, newest first.
func Versions(ctx context.Context, tx *db.Tx, app uuid.UUID, before, limit int) ([]Version, error) {
	return db.All[Version](ctx, tx, versionSQL+`AND ($3 = 0 OR v.version < $3) ORDER BY v.version DESC LIMIT $4`, tx.Tenant, app, before, limit)
}

// GetVersion reads one version.
func GetVersion(ctx context.Context, tx *db.Tx, app uuid.UUID, n int) (Version, error) {
	return db.One[Version](ctx, tx, versionSQL+`AND v.version = $3`, tx.Tenant, app, n)
}

// Suite is a policy version's own test data and expectations. It uses nothing from the directory,
// so it gives the same result anywhere.
type Suite struct {
	Users  map[string]*Principal `json:"users,omitempty"`  // by a readable ID
	Groups map[string]string     `json:"groups,omitempty"` // ID -> name
	Roles  map[string][]string   `json:"roles,omitempty"`
	Tuples []string              `json:"tuples,omitempty"` // "billing.document:1#viewer@user:ana"
	Tests  []Scenario            `json:"tests"`
}

// Scenario is one expectation.
type Scenario struct {
	Name      string         `json:"name"`
	Principal string         `json:"principal"`
	Action    string         `json:"action"`
	Resource  Resource       `json:"resource"`
	Context   map[string]any `json:"context,omitempty"`
	AAL       int            `json:"aal,omitempty"`
	AuthAge   *int           `json:"auth_age,omitempty"` // seconds since sign-in
	Risk      int            `json:"risk,omitempty"`
	Approvals int            `json:"approvals,omitempty"`
	At        *time.Time     `json:"at,omitempty"`
	Expect    string         `json:"expect"` // allow, deny or indeterminate
	Reason    string         `json:"reason,omitempty"`
	Oblige    []string       `json:"obligations,omitempty"` // exact set, when given
}

// Outcome is the result of one scenario.
type Outcome struct {
	Name     string   `json:"name"`
	Passed   bool     `json:"passed"`
	Problem  string   `json:"problem,omitempty" say:"yes"`
	Decision Decision `json:"decision"`
}

// ParseTuple reads "type:id#relation@type:id" with an optional "#relation" on the subject.
func ParseTuple(s string) (Tuple, error) {
	left, right, ok := strings.Cut(s, "@")
	if !ok {
		return Tuple{}, fmt.Errorf("%q is not of the form object#relation@subject", s)
	}
	o, err := ParseNode(left)
	if err != nil {
		return Tuple{}, err
	}
	sub, err := ParseNode(right)
	if err != nil {
		return Tuple{}, err
	}
	if o.Rel == "" {
		return Tuple{}, fmt.Errorf("%q names no relation", s)
	}
	return Tuple{Object: o.Ref, Relation: o.Rel, Subject: sub}, nil
}

func strict(raw []byte, v any) error {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	d.UseNumber()
	return d.Decode(v)
}

// ParseSuite reads the scenarios of a version. Empty input is an empty suite.
func ParseSuite(raw []byte) (Suite, error) {
	var s Suite
	if len(raw) == 0 || string(raw) == "[]" || string(raw) == "null" {
		return s, nil
	}
	err := strict(raw, &s)
	return s, err
}

// Run evaluates the suite with the same code that decides live requests.
func (s Suite) Run(set *Set) ([]Outcome, error) {
	st := NewState()
	for id, u := range s.Users {
		p := *u
		p.ID, p.Status, p.Kind, p.Username = id, cmpOr(p.Status, "active"), cmpOr(p.Kind, "human"), cmpOr(p.Username, id)
		st.Users[id] = &p
	}
	if s.Groups != nil {
		st.Groups = s.Groups
	}
	st.Roles = s.Roles
	for _, x := range s.Tuples {
		t, err := ParseTuple(x)
		if err != nil {
			return nil, err
		}
		st.Put(t)
	}
	out := []Outcome{}
	for _, sc := range s.Tests {
		at := time.Now().UTC()
		if sc.At != nil {
			at = *sc.At
		}
		r := Request{Principal: sc.Principal, Action: sc.Action, Resource: sc.Resource, Context: sc.Context, Explain: true,
			Session: Session{AAL: sc.AAL, Risk: sc.Risk, Present: sc.AuthAge != nil || sc.AAL > 0, AuthAt: at}}
		if sc.AuthAge != nil {
			r.Session.AuthAt = at.Add(-time.Duration(*sc.AuthAge) * time.Second)
		}
		for _, p := range set.info {
			for _, o := range p.Obligations {
				r.Supports = append(r.Supports, o.Kind)
			}
		}
		w := want{principal: sc.Principal, action: sc.Action, resource: sc.Resource.Ref, parents: sc.Resource.Parents, set: set, explain: true,
			implicit: []Ref{{"tenant", "this"}, {"application", "this"}}}
		f := st.load(w, at)
		f.approvals = []approval{{n: sc.Approvals, any: true}}
		d := decide(w, f, r, env{now: at, zone: at.Location()})
		o := Outcome{Name: sc.Name, Decision: d}
		var got []string
		for _, x := range d.Obligations {
			got = append(got, x.String())
		}
		switch {
		case d.Result != sc.Expect:
			o.Problem = fmt.Sprintf("expected %s, got %s (%s: %s)", sc.Expect, d.Result, d.Reason, d.Explanation.Detail)
		case sc.Reason != "" && d.Reason != sc.Reason:
			o.Problem = fmt.Sprintf("expected reason %s, got %s", sc.Reason, d.Reason)
		case sc.Oblige != nil && !slices.Equal(uniq(slices.Clone(sc.Oblige)), uniq(got)):
			o.Problem = fmt.Sprintf("expected obligations %q, got %q", sc.Oblige, got)
		}
		o.Passed = o.Problem == ""
		out = append(out, o)
	}
	return out, nil
}

// Inspect compiles a version without storing it and runs its scenarios.
func Inspect(app string, version int, model []byte, policies string, scenarios []byte) (*Set, []Outcome, []Problem) {
	m, err := UnmarshalModel(model)
	if err != nil {
		return nil, nil, []Problem{{Message: "model: " + err.Error()}}
	}
	set, problems := Compile(app, version, m, policies)
	if len(problems) > 0 {
		return nil, nil, problems
	}
	// Said here and not by Compile: a version that was published before this was noticed goes on deciding.
	for _, p := range set.Policies() {
		if p.strangers {
			problems = append(problems, Problem{p.ID, p.Line, "a policy sees groups and attributes of principal only. Of anybody else, such as resource.owner, it can only ask whether they are principal; for the rest the application sends an attribute of the resource"})
		}
	}
	if len(problems) > 0 {
		return nil, nil, problems
	}
	suite, err := ParseSuite(scenarios)
	if err == nil {
		var out []Outcome
		if out, err = suite.Run(set); err == nil {
			return set, out, nil
		}
	}
	return set, nil, []Problem{{Message: "scenarios: " + err.Error()}}
}

// SaveDraft stores a draft: a new version when n is 0, otherwise a change to draft n.
// Drafts may contain errors; Submit does not accept them.
func SaveDraft(ctx context.Context, tx *db.Tx, app uuid.UUID, n int, v Version) (int, error) {
	if len(v.Scenarios) == 0 {
		v.Scenarios = json.RawMessage(`{"tests":[]}`)
	}
	if !json.Valid(v.Model) || !json.Valid(v.Scenarios) {
		return 0, invalid("model and scenarios must be JSON")
	}
	if len(v.Model)+len(v.Policies)+len(v.Scenarios) > 4<<20 {
		return 0, invalid("the version is larger than 4 MiB")
	}
	if n > 0 {
		c, err := tx.Exec(ctx, `UPDATE policy_versions SET model = $4, policies = $5, scenarios = $6, note = $7, created_by = $8, editors = CASE WHEN $8 = ANY(editors || created_by) THEN editors || created_by ELSE editors || created_by || $8::text END
			WHERE tenant_id = $1 AND app_id = $2 AND version = $3 AND state = 'draft'`, tx.Tenant, app, n, v.Model, v.Policies, v.Scenarios, v.Note, audit.Actor(ctx))
		if err == nil && c.RowsAffected() == 0 {
			return 0, invalid("version %d is not a draft", n)
		}
		return n, err
	}
	// Never a number that was used before: who approves or publishes version 7 means what they have seen under that number.
	// A server of an older version, during an update, does not write it down.
	err := tx.QueryRow(ctx, `WITH a AS (UPDATE applications SET last_version = 1 + greatest(last_version, (SELECT max(version) FROM policy_versions WHERE tenant_id = $1 AND app_id = $2))
			WHERE tenant_id = $1 AND id = $2 RETURNING last_version)
		INSERT INTO policy_versions (tenant_id, app_id, version, model, policies, scenarios, note, created_by) SELECT $1, $2, last_version, $3, $4, $5, $6, $7 FROM a RETURNING version`,
		tx.Tenant, app, v.Model, v.Policies, v.Scenarios, v.Note, audit.Actor(ctx)).Scan(&n)
	return n, err
}

// Discard deletes a draft, or rejects a version in review. Its author can start again from a draft.
func Discard(ctx context.Context, tx *db.Tx, app uuid.UUID, n int) error {
	var state string
	err := tx.QueryRow(ctx, `DELETE FROM policy_versions WHERE tenant_id = $1 AND app_id = $2 AND version = $3 AND state <> 'published' RETURNING state`, tx.Tenant, app, n).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return invalid("version %d does not exist or is published", n)
	} else if err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "policy.discarded", Target: "application:" + app.String(), Data: map[string]any{"version": n, "state": state}})
}

// Rejected carries the findings that stopped a version.
type Rejected struct {
	Problems []Problem `json:"problems"`
	Failed   []Outcome `json:"failed"`
}

func (r Rejected) Error() string {
	if len(r.Problems) > 0 {
		return fmt.Sprintf("%d problems; first: %v", len(r.Problems), r.Problems[0])
	}
	return fmt.Sprintf("%d scenarios failed; first: %s: %s", len(r.Failed), r.Failed[0].Name, r.Failed[0].Problem)
}

func proven(slug string, v Version) error {
	_, outs, problems := Inspect(slug, v.Version, v.Model, v.Policies, v.Scenarios)
	failed := slices.DeleteFunc(outs, func(o Outcome) bool { return o.Passed })
	if len(problems)+len(failed) > 0 {
		return Rejected{problems, failed}
	}
	return nil
}

// Submit freezes a draft for review. It must compile and pass its scenarios.
func Submit(ctx context.Context, tx *db.Tx, app uuid.UUID, n int) error {
	a, err := GetApp(ctx, tx, app)
	if err != nil {
		return err
	}
	c, err := tx.Exec(ctx, `UPDATE policy_versions SET state = 'review' WHERE tenant_id = $1 AND app_id = $2 AND version = $3 AND state = 'draft'`, tx.Tenant, app, n)
	if err != nil {
		return err
	}
	if c.RowsAffected() == 0 {
		return invalid("version %d is not a draft", n)
	}
	v, err := GetVersion(ctx, tx, app, n)
	if err != nil {
		return err
	}
	if err := proven(a.Slug, v); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "policy.submitted", Target: "application:" + app.String(), Data: map[string]any{"version": n}})
}

// Approve records the approval of a version by someone who has not written any of it.
func Approve(ctx context.Context, tx *db.Tx, app uuid.UUID, n int) error {
	c, err := tx.Exec(ctx, `UPDATE policy_versions SET approved_by = $4 WHERE tenant_id = $1 AND app_id = $2 AND version = $3 AND state = 'review' AND created_by <> $4 AND $4 <> ALL(editors)`,
		tx.Tenant, app, n, audit.Actor(ctx))
	if err != nil {
		return err
	}
	if c.RowsAffected() == 0 {
		return invalid("version %d is not in review, or you wrote some of it yourself", n)
	}
	return audit.Record(ctx, tx, audit.Event{Type: "policy.approved", Target: "application:" + app.String(), Data: map[string]any{"version": n}})
}

// Activate makes a version the one that decides, from the next check on. A version in review is
// published by this; activating an older published version is a rollback (AZ-07).
func (e *Engine) Activate(ctx context.Context, tx *db.Tx, app uuid.UUID, n int) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	a, err := GetApp(ctx, tx, app)
	if err != nil {
		return err
	}
	v, err := GetVersion(ctx, tx, app, n)
	if err != nil {
		return err
	}
	event := "policy.activated"
	switch v.State {
	case "draft":
		return invalid("version %d is a draft; submit it first", n)
	case "review":
		if a.Settings.FourEyes && v.ApprovedBy == nil {
			return invalid("version %d needs the approval of a second person", n)
		}
		event = "policy.published"
		if _, err := tx.Exec(ctx, `UPDATE policy_versions SET state = 'published', published_by = $4, published_at = now() WHERE tenant_id = $1 AND app_id = $2 AND version = $3`,
			tx.Tenant, app, n, audit.Actor(ctx)); err != nil {
			return err
		}
	case "published":
		if a.ActiveVersion != nil && n < *a.ActiveVersion {
			event = "policy.rolled_back"
		}
	}
	// Compiled again: the program may have been updated since the version was written.
	if err := proven(a.Slug, v); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE applications SET active_version = $3 WHERE tenant_id = $1 AND id = $2`, tx.Tenant, app, n); err != nil {
		return err
	}
	if err := tx.Change(ctx, "policy", map[string]any{"app": a.Slug, "app_id": app, "version": n}); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: event, Target: "application:" + app.String(), Data: map[string]any{"version": n, "previous": a.ActiveVersion}})
}

// Diff is the difference between two versions, policy by policy.
type Diff struct {
	Added   []PolicyInfo    `json:"added"`
	Removed []PolicyInfo    `json:"removed"`
	Changed [][2]PolicyInfo `json:"changed"`
	Model   []string        `json:"model"` // changed parts of the model, as paths
}

// Compare reports what changed from a to b.
func Compare(a, b *Set) Diff {
	d := Diff{Added: []PolicyInfo{}, Removed: []PolicyInfo{}, Changed: [][2]PolicyInfo{}, Model: []string{}}
	for _, p := range b.Policies() {
		if old, ok := a.info[p.ID]; !ok {
			d.Added = append(d.Added, p)
		} else if old.Text != p.Text {
			d.Changed = append(d.Changed, [2]PolicyInfo{old, p})
		}
	}
	for _, p := range a.Policies() {
		if _, ok := b.info[p.ID]; !ok {
			d.Removed = append(d.Removed, p)
		}
	}
	var x, y any
	json.Unmarshal(mustJSON(a.Model), &x)
	json.Unmarshal(mustJSON(b.Model), &y)
	diffJSON("", x, y, &d.Model)
	slices.Sort(d.Model)
	return d
}

func diffJSON(path string, a, b any, out *[]string) {
	am, ok1 := a.(map[string]any)
	bm, ok2 := b.(map[string]any)
	if !ok1 || !ok2 {
		if string(mustJSON(a)) != string(mustJSON(b)) {
			*out = append(*out, fmt.Sprintf("%s: %s → %s", strings.TrimPrefix(path, "."), mustJSON(a), mustJSON(b)))
		}
		return
	}
	for k := range am {
		diffJSON(path+"."+k, am[k], bm[k], out)
	}
	for k := range bm {
		if _, ok := am[k]; !ok {
			diffJSON(path+"."+k, nil, bm[k], out)
		}
	}
}

// Hints says what the scenarios of a version leave open, and what in it has no effect. Nothing of it stops a version.
func (s *Set) Hints(outs []Outcome) []Problem {
	at := map[string]bool{}
	for _, o := range outs {
		if o.Decision.Explanation != nil {
			for _, p := range o.Decision.Explanation.Policies {
				at[p.ID] = true
			}
		}
	}
	out := []Problem{}
	sees := false // a policy can ask for any relation by its name
	for _, p := range s.Policies() {
		if !at[p.ID] {
			out = append(out, Problem{Policy: p.ID, Line: p.Line, Message: "no scenario shows this policy deciding"})
		}
		for _, x := range p.names {
			if _, err := uuid.Parse(x.ID); err != nil && (x.Type == "Group" || x.Type == "User") {
				out = append(out, Problem{Policy: p.ID, Line: p.Line, Message: fmt.Sprintf("%s is not an ID, so this matches nobody: ask for principal.groups.contains(NAME) or principal.username", strconv.Quote(x.ID))})
			}
		}
		sees = sees || slices.Contains(p.Reads, "context.sys.relations")
	}
	for _, tn := range slices.Sorted(maps.Keys(s.Model.Types)) {
		t := s.Model.Types[tn]
		for _, rn := range slices.Sorted(maps.Keys(t.Relations)) {
			if rn != "parent" && !sees && !s.Model.useful(tn, rn) {
				out = append(out, Problem{Message: fmt.Sprintf("%s.%s allows nothing: no action, other relation or policy uses it", tn, rn)})
			}
		}
	}
	return out
}

// useful reports whether holding a relation can lead to anything.
func (m Model) useful(typ, rel string) bool {
	t := m.Types[typ]
	if len(t.Relations[rel].Implies) > 0 {
		return true
	}
	for _, rels := range t.Actions {
		if slices.Contains(rels, rel) {
			return true
		}
	}
	for _, x := range m.Types {
		for _, r := range x.Relations {
			if slices.Contains(r.Subjects, typ+"#"+rel) || slices.Contains(r.Inherit, rel) && slices.Contains(x.Relations["parent"].Subjects, typ) {
				return true
			}
		}
	}
	return false
}

// Impact reports how a version would have answered recorded questions differently (AZ-10).
type Impact struct {
	Compared int           `json:"compared"` // recorded questions that carried their input
	Skipped  int           `json:"skipped"`  // recorded without input, so not comparable
	Changes  []ImpactEntry `json:"changes"`
	Misfits  int           `json:"misfits"` // stored relationships that the model of this version would not accept
	Examples []Tuple       `json:"examples,omitempty"`
	Note     string        `json:"note"`
}

type ImpactEntry struct {
	Principal string `json:"principal"`
	Action    string `json:"action"`
	Resource  string `json:"resource"`
	Before    string `json:"before"`
	After     string `json:"after"`
	Reason    string `json:"reason"`
}

// Preview replays recorded questions against today's facts with the active and the given version.
func (e *Engine) Preview(ctx context.Context, tx *db.Tx, set *Set, limit int) (Impact, error) {
	im := Impact{Changes: []ImpactEntry{}, Note: "A sample of recorded questions, evaluated with today's relationships. It is not a proof that nothing else changes."}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM decision_log WHERE tenant_id = $1 AND starts_with(object, $2) AND request IS NULL`, tx.Tenant, set.App+".").Scan(&im.Skipped); err != nil {
		return im, err
	}
	var err error
	if im.Misfits, im.Examples, err = e.Misfits(ctx, tx, set); err != nil {
		return im, err
	}
	raws, err := db.All[struct {
		Request []byte
		At      time.Time
	}](ctx, tx, `SELECT request, at FROM (SELECT DISTINCT ON (request) request, at FROM decision_log
		WHERE tenant_id = $1 AND starts_with(object, $2) AND request IS NOT NULL ORDER BY request, at DESC) x ORDER BY at DESC LIMIT $3`, tx.Tenant, set.App+".", limit)
	if err != nil {
		return im, err
	}
	var reqs []Request
	for _, raw := range raws {
		var r Request
		if err := json.Unmarshal(raw.Request, &r); err != nil {
			im.Skipped++
			continue
		}
		if !r.Session.AuthAt.IsZero() { // the sign-in is as long ago as it was then: a question is not answered differently because it is an old one
			r.Session.AuthAt = r.Session.AuthAt.Add(time.Since(raw.At))
		}
		reqs = append(reqs, r)
	}
	for part := range slices.Chunk(reqs, checkChunk) {
		before, err := e.CheckTx(ctx, tx, part, Options{})
		if err != nil {
			return im, err
		}
		after, err := e.CheckTx(ctx, tx, part, Options{Sets: map[string]*Set{set.App: set}})
		if err != nil {
			return im, err
		}
		im.Compared += len(part)
		for i := range part {
			if before[i].Result != after[i].Result || string(mustJSON(before[i].Obligations)) != string(mustJSON(after[i].Obligations)) {
				im.Changes = append(im.Changes, ImpactEntry{part[i].Principal, part[i].Action, part[i].Resource.String(), before[i].Result, after[i].Result, after[i].Reason})
			}
		}
	}
	return im, nil
}

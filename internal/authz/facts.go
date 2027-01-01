package authz

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Limits on one evaluation. Beyond them the answer is "could not tell", which refuses (AZ-05).
const (
	maxMemberships = 10000
	maxAncestors   = 100
)

// Node is an object, or with Rel the set of subjects that hold Rel on it.
type Node struct {
	Ref
	Rel string `json:"relation,omitempty"`
}

func (n Node) String() string {
	if n.Rel == "" {
		return n.Ref.String()
	}
	return n.Ref.String() + "#" + n.Rel
}

// ParseNode reads "type:id" or "type:id#relation".
func ParseNode(s string) (Node, error) {
	o, rel, set := strings.Cut(s, "#")
	r, err := ParseRef(o)
	if err == nil && set && !relRE.MatchString(rel) {
		err = fmt.Errorf("relation %q is not valid", rel)
	}
	return Node{r, rel}, err
}

// Tuple states that Subject has Relation on Object.
type Tuple struct {
	Object    Ref        `json:"object"`
	Relation  string     `json:"relation"`
	Subject   Node       `json:"subject"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Source    string     `json:"source,omitempty"`
}

func (t Tuple) String() string {
	return t.Object.String() + "#" + t.Relation + "@" + t.Subject.String()
}

// Principal is what the directory knows about the subject of a decision.
type Principal struct {
	ID         string         `json:"id"`
	Kind       string         `json:"kind"`
	Username   string         `json:"username"`
	Status     string         `json:"status"`
	Attributes map[string]any `json:"attributes,omitempty"`
	ValidUntil *time.Time     `json:"valid_until,omitempty"` // from then on the account counts as suspended
}

// facts is the slice of tenant state one decision needs, read from a single snapshot.
type facts struct {
	principal *Principal      // nil: no such user
	member    map[Node]string // usersets the principal is in; value: group name
	links     []Tuple         // how it got there (explain only)
	parents   map[Ref][]Ref
	held      []Tuple             // tuples on the resource or above whose subject is the principal or one of its sets
	roles     map[string][]string // effective permissions of the held roles
	approvals []approval
	overflow  string // the limit that was exceeded, if any
}

// want describes the slice to load.
type want struct {
	principal string
	resource  Ref
	parents   []Ref // supplied by the application with the request
	implicit  []Ref // application and tenant
	action    string
	set       *Set // nil for directory objects
	explain   bool
	until     *time.Time // count only what still holds at this time; nil means now
}

// forever is a time that only unlimited tuples reach.
var forever = time.Date(9000, 1, 1, 0, 0, 0, 0, time.UTC)

const factSQL = `WITH RECURSIVE
us(t, r) AS (SELECT * FROM unnest($3::text[], $4::text[])),
imp(t, r, i) AS (SELECT * FROM unnest($5::text[], $6::text[], $7::text[])),
mem(t, i, r) AS (
  SELECT * FROM (VALUES ('user', $2::text, ''), ('user', '*', '')) v
  UNION
  SELECT n.* FROM mem CROSS JOIN LATERAL (
    SELECT x.object_type, x.object_id, x.relation FROM us JOIN tuples x
      ON x.tenant_id = $1 AND x.subject_type = mem.t AND x.subject_id = mem.i AND x.subject_rel = mem.r
     AND x.object_type = us.t AND x.relation = us.r AND (x.expires_at IS NULL OR x.expires_at > coalesce($13, now()))
    UNION ALL
    SELECT mem.t, mem.i, imp.i FROM imp WHERE imp.t = mem.t AND imp.r = mem.r) n),
m AS MATERIALIZED (SELECT * FROM mem LIMIT $11),
anc(t, i) AS (
  SELECT * FROM unnest($8::text[], $9::text[])
  UNION
  SELECT x.subject_type, x.subject_id FROM anc JOIN tuples x
    ON x.tenant_id = $1 AND x.object_type = anc.t AND x.object_id = anc.i AND x.relation = 'parent'
   AND (x.expires_at IS NULL OR x.expires_at > coalesce($13, now()))),
a AS MATERIALIZED (SELECT * FROM anc LIMIT $12)
SELECT 'm' AS k, m.t AS ot, m.i AS oi, m.r AS rel, '' AS st, '' AS si, '' AS sr, NULL::timestamptz AS exp,
       coalesce(CASE WHEN m.t = 'group' THEN (SELECT g.name FROM groups g WHERE g.tenant_id = $1 AND g.id = m.i::uuid) END, '') AS src, NULL::text[] AS perms
  FROM m
UNION ALL
SELECT 'a', a.t, a.i, '', '', '', '', NULL, '', NULL FROM a
UNION ALL
SELECT 'h', x.object_type, x.object_id, x.relation, x.subject_type, x.subject_id, x.subject_rel, x.expires_at, x.source, ro.effective
  FROM a CROSS JOIN m JOIN tuples x ON x.tenant_id = $1 AND x.object_type = a.t AND x.object_id = a.i
   AND x.subject_type = m.t AND x.subject_id = m.i AND x.subject_rel = m.r AND x.relation <> 'parent'
   AND (x.expires_at IS NULL OR x.expires_at > coalesce($13, now()))
  LEFT JOIN roles ro ON ro.tenant_id = $1 AND x.relation = 'role.' || ro.name
UNION ALL
SELECT 'p', x.object_type, x.object_id, x.relation, x.subject_type, x.subject_id, '', NULL, '', NULL
  FROM a JOIN tuples x ON x.tenant_id = $1 AND x.object_type = a.t AND x.object_id = a.i AND x.relation = 'parent'
   AND (x.expires_at IS NULL OR x.expires_at > coalesce($13, now()))
UNION ALL
SELECT 'l', x.object_type, x.object_id, x.relation, x.subject_type, x.subject_id, x.subject_rel, x.expires_at, x.source, NULL
  FROM m JOIN tuples x ON $10 AND x.tenant_id = $1 AND x.subject_type = m.t AND x.subject_id = m.i AND x.subject_rel = m.r
   AND (x.expires_at IS NULL OR x.expires_at > coalesce($13, now()))
  JOIN us ON us.t = x.object_type AND us.r = x.relation`

const principalSQL = `SELECT id::text, kind, username, status, attributes, valid_until FROM users WHERE tenant_id = $1 AND id = $2`

const approvalSQL = `SELECT r.action, r.object_type, r.object_id, r.details, (count(*) FILTER (WHERE p.approve))::int FROM access_requests r
      JOIN approvals p ON p.tenant_id = r.tenant_id AND p.request_id = r.id
      JOIN users u ON u.tenant_id = p.tenant_id AND u.id = p.approver_id AND ` + db.Live + `
     WHERE r.tenant_id = $1 AND r.requester_id = $2 AND r.kind = 'operation' AND r.state = 'approved' AND r.expires_at > now()
     GROUP BY r.tenant_id, r.id`

// Details are what an approval was given for, besides the action and the object. It counts only while they are the same.
type Details struct {
	Attributes map[string]any `json:"attributes,omitempty"` // of the object
	Context    map[string]any `json:"context,omitempty"`
}

// Empty reports that nothing was named: the approval counts whatever the values are.
func (d Details) Empty() bool { return len(d.Attributes)+len(d.Context) == 0 }

// String lists the values, as in "amount=500, context.channel=web". Approvers read it, and the one who asks chose the values:
// a text that could pass for another value, or turn the line around, stands in quotes.
func (d Details) String() string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(d.Attributes)) {
		out = append(out, fmt.Sprintf("%s=%s", k, Legible(d.Attributes[k])))
	}
	for _, k := range slices.Sorted(maps.Keys(d.Context)) {
		out = append(out, fmt.Sprintf("context.%s=%s", k, Legible(d.Context[k])))
	}
	return strings.Join(out, ", ")
}

var plainRE = regexp.MustCompile(`^[\pL\pM\pN][\pL\pM\pN .:@/_-]*$`)

// Legible is a value that somebody else chose, for the one who decides by it.
func Legible(v any) string {
	switch v := v.(type) {
	case string:
		if !plainRE.MatchString(v) {
			return strconv.Quote(v)
		}
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64) // not 1.25e+07
	case []any:
		var l []string
		for _, x := range v {
			l = append(l, Legible(x))
		}
		return "[" + strings.Join(l, ", ") + "]"
	}
	return fmt.Sprint(v)
}

// Names reports whether the details say something about a value, written as in an obligation.
func (d Details) Names(name string) bool {
	in := d.Attributes
	if c, ok := strings.CutPrefix(name, "context."); ok {
		name, in = c, d.Context
	}
	return in[name] != nil
}

// approval is how many people approved an operation, and for what.
type approval struct {
	n       int
	details Details
	any     bool // of a scenario: for whatever it says
}

// approved is the largest number of approvals that one request has for this question, among those that name all of names.
func (f *facts) approved(q want, r Request, names []string) int {
	n := 0
	for _, a := range f.approvals {
		if a.n > n && (a.any || q.set != nil && q.set.same(q.resource.Type, a.details, r) && !slices.ContainsFunc(names, func(x string) bool { return !a.details.Names(x) })) {
			n = a.n
		}
	}
	return n
}

// same reports whether a question has the values that somebody approved. A value that the model does not know any more, or
// that cannot be read, is not the same.
func (s *Set) same(typ string, d Details, r Request) bool {
	for _, x := range []struct {
		decl      map[string]string
		then, now map[string]any
	}{{s.Model.Types[strings.TrimPrefix(typ, s.App+".")].Attributes, d.Attributes, r.Resource.Attributes}, {s.Model.Context, d.Context, r.Context}} {
		for name, v := range x.then {
			t := strings.TrimSuffix(x.decl[name], "?")
			was, err1 := value(t, v)
			is, err2 := value(t, x.now[name])
			if err1 != nil || err2 != nil || !was.Equal(is) {
				return false
			}
		}
	}
	return true
}

// load reads the slices for several questions in one round trip. Questions about one principal share
// their queries, which is what makes long lists affordable; an explanation gets queries of its own.
func load(ctx context.Context, tx *db.Tx, ws []want) ([]*facts, error) {
	type key struct {
		principal string
		set       *Set
		until     *time.Time
		explain   int // the question that wants an explanation, or -1
	}
	type share struct {
		w         want
		ws        []int
		facts     facts
		on        map[Ref][]Tuple
		ancestors int
		approvals map[operation][]approval
	}
	shares := map[key]*share{}
	b := &pgx.Batch{}
	for i, w := range ws {
		k := key{w.principal, w.set, w.until, -1}
		if w.explain {
			k.explain = i
		}
		if shares[k] == nil {
			shares[k] = &share{w: w, on: map[Ref][]Tuple{}, approvals: map[operation][]approval{},
				facts: facts{member: map[Node]string{}, parents: map[Ref][]Ref{}, roles: map[string][]string{}}}
		}
		shares[k].ws = append(shares[k].ws, i)
	}
	for _, sh := range shares {
		f := &sh.facts
		id, err := uuid.Parse(sh.w.principal)
		if err != nil || id.String() != sh.w.principal {
			// Nobody. Another way to write the same ID would find the person, but not what is denied to them.
			id = uuid.Nil
		}
		b.Queue(principalSQL, tx.Tenant, id).Query(func(rows pgx.Rows) error {
			for rows.Next() {
				p := &Principal{}
				if err := rows.Scan(&p.ID, &p.Kind, &p.Username, &p.Status, &p.Attributes, &p.ValidUntil); err != nil {
					return err
				}
				f.principal = p
			}
			return rows.Err()
		})
		b.Queue(approvalSQL, tx.Tenant, id).Query(func(rows pgx.Rows) error {
			for rows.Next() {
				var o operation
				var a approval
				if err := rows.Scan(&o.action, &o.on.Type, &o.on.ID, &a.details, &a.n); err != nil {
					return err
				}
				sh.approvals[o] = append(sh.approvals[o], a)
			}
			return rows.Err()
		})
		usT, usR, impT, impR, impI := sh.w.set.closure()
		var rt, ri []string
		seen := map[Ref]bool{}
		for _, i := range sh.ws {
			for _, r := range slices.Concat([]Ref{ws[i].resource}, ws[i].parents, ws[i].implicit) {
				if !seen[r] {
					seen[r] = true
					rt, ri = append(rt, r.Type), append(ri, r.ID)
				}
			}
		}
		b.Queue(factSQL, tx.Tenant, sh.w.principal, usT, usR, impT, impR, impI, rt, ri, sh.w.explain, maxMemberships+3, maxAncestors*len(sh.ws)+1, sh.w.until).Query(func(rows pgx.Rows) error {
			for rows.Next() {
				var k string
				var t Tuple
				var perms []string
				if err := rows.Scan(&k, &t.Object.Type, &t.Object.ID, &t.Relation, &t.Subject.Type, &t.Subject.ID, &t.Subject.Rel, &t.ExpiresAt, &t.Source, &perms); err != nil {
					return err
				}
				switch k {
				case "m":
					f.member[Node{t.Object, t.Relation}] = t.Source
				case "a":
					sh.ancestors++
				case "h":
					sh.on[t.Object] = append(sh.on[t.Object], t)
					if name, ok := strings.CutPrefix(t.Relation, "role."); ok {
						f.roles[name] = perms
					}
				case "p":
					f.parents[t.Object] = append(f.parents[t.Object], t.Subject.Ref)
				case "l":
					f.links = append(f.links, t)
				}
			}
			return rows.Err()
		})
	}
	if err := tx.SendBatch(ctx, b).Close(); err != nil {
		return nil, err
	}
	out := make([]*facts, len(ws))
	for _, sh := range shares {
		for _, i := range sh.ws {
			f := sh.facts // the maps are shared and only read from here on
			f.approvals = sh.approvals[operation{ws[i].action, ws[i].resource}]
			above := f.ancestors(ws[i])
			for _, o := range above {
				f.held = append(f.held, sh.on[o]...)
			}
			n := len(above)
			if sh.ancestors > maxAncestors*len(sh.ws) {
				n = maxAncestors + 1 // cut off, so nobody knows whose are missing: none of the answers may permit
			}
			f.limits(len(f.member), n)
			out[i] = &f
		}
	}
	return out, nil
}

// operation is what somebody can ask approval for.
type operation struct {
	action string
	on     Ref
}

func (f *facts) hold(t Tuple, perms []string) {
	f.held = append(f.held, t)
	if name, ok := strings.CutPrefix(t.Relation, "role."); ok {
		f.roles[name] = perms
	}
}

func (f *facts) limits(members, ancestors int) {
	if members > maxMemberships+2 {
		f.overflow = fmt.Sprintf("the principal is in more than %d groups or sets", maxMemberships)
	} else if ancestors > maxAncestors {
		f.overflow = fmt.Sprintf("the resource has more than %d ancestors", maxAncestors)
	}
}

// closure returns the usersets to follow and the implications among them, as columns.
// A relation that implies a followed one is followed too.
func (s *Set) closure() (usT, usR, impT, impR, impI []string) {
	usT, usR = []string{"group", "group"}, []string{"member", "manager"}
	// Managers of a group are its members, too.
	impT, impR, impI = []string{"group"}, []string{"manager"}, []string{"member"}
	if s == nil {
		return
	}
	seen := map[string]bool{"group#member": true, "group#manager": true}
	var add func(typ, rel string)
	add = func(typ, rel string) {
		if seen[typ+"#"+rel] {
			return
		}
		seen[typ+"#"+rel] = true
		usT, usR = append(usT, s.App+"."+typ), append(usR, rel)
		for name, r := range s.Model.Types[typ].Relations {
			if slices.Contains(r.Implies, rel) {
				impT, impR, impI = append(impT, s.App+"."+typ), append(impR, name), append(impI, rel)
				add(typ, name)
			}
		}
	}
	for _, u := range s.usersets {
		typ, rel, _ := strings.Cut(strings.TrimPrefix(u, s.App+"."), "#")
		if typ != "group" {
			add(typ, rel)
		}
	}
	return
}

// State is a full copy of what decisions for one tenant need. Remote evaluators keep one in memory
// and update it from the change feed.
type State struct {
	Users  map[string]*Principal
	Groups map[string]string // ID -> name
	Roles  map[string][]string
	bySubj map[Node]map[Node]Tuple // subject -> (object, relation)
	byObj  map[Ref]map[string]map[Node]Tuple
	ended  map[string]time.Time // sessions, only in a Replica
}

func NewState() *State {
	return &State{Users: map[string]*Principal{}, Groups: map[string]string{}, Roles: map[string][]string{},
		bySubj: map[Node]map[Node]Tuple{}, byObj: map[Ref]map[string]map[Node]Tuple{}, ended: map[string]time.Time{}}
}

// Put adds or replaces a tuple.
func (s *State) Put(t Tuple) {
	k := Node{t.Object, t.Relation}
	if s.bySubj[t.Subject] == nil {
		s.bySubj[t.Subject] = map[Node]Tuple{}
	}
	s.bySubj[t.Subject][k] = t
	if s.byObj[t.Object] == nil {
		s.byObj[t.Object] = map[string]map[Node]Tuple{}
	}
	if s.byObj[t.Object][t.Relation] == nil {
		s.byObj[t.Object][t.Relation] = map[Node]Tuple{}
	}
	s.byObj[t.Object][t.Relation][t.Subject] = t
}

// Delete removes a tuple.
func (s *State) Delete(t Tuple) {
	delete(s.bySubj[t.Subject], Node{t.Object, t.Relation})
	if len(s.bySubj[t.Subject]) == 0 {
		delete(s.bySubj, t.Subject)
	}
	if o := s.byObj[t.Object]; o != nil {
		delete(o[t.Relation], t.Subject)
		if len(o[t.Relation]) == 0 {
			delete(o, t.Relation)
		}
		if len(o) == 0 {
			delete(s.byObj, t.Object)
		}
	}
}

func live(t Tuple, now time.Time) bool { return t.ExpiresAt == nil || t.ExpiresAt.After(now) }

// load answers the same question as the SQL query above.
func (s *State) load(w want, now time.Time) *facts {
	f := &facts{principal: s.Users[w.principal], member: map[Node]string{}, parents: map[Ref][]Ref{}, roles: map[string][]string{}}
	usT, usR, impT, impR, impI := w.set.closure()
	follow := map[string]bool{}
	for i := range usT {
		follow[usT[i]+"#"+usR[i]] = true
	}
	queue := []Node{{Ref{"user", w.principal}, ""}, {Ref{"user", "*"}, ""}}
	for _, n := range queue {
		f.member[n] = ""
	}
	visit := func(n Node) {
		if _, ok := f.member[n]; !ok {
			name := ""
			if n.Type == "group" {
				name = s.Groups[n.ID]
			}
			f.member[n] = name
			queue = append(queue, n)
		}
	}
	for i := 0; i < len(queue) && len(f.member) <= maxMemberships+3; i++ {
		n := queue[i]
		for k, t := range s.bySubj[n] {
			if follow[k.Type+"#"+k.Rel] && live(t, now) {
				visit(k)
				if w.explain {
					f.links = append(f.links, t)
				}
			}
		}
		for j := range impT {
			if impT[j] == n.Type && impR[j] == n.Rel {
				visit(Node{n.Ref, impI[j]})
			}
		}
	}
	seen := map[Ref]bool{}
	objects := slices.Concat([]Ref{w.resource}, w.parents, w.implicit)
	for i := 0; i < len(objects) && len(seen) <= maxAncestors; i++ {
		o := objects[i]
		if seen[o] {
			continue
		}
		seen[o] = true
		for rel, subjects := range s.byObj[o] {
			if rel == "parent" {
				for p, t := range subjects {
					if live(t, now) {
						f.parents[o] = append(f.parents[o], p.Ref)
						objects = append(objects, p.Ref)
					}
				}
				continue
			}
			// Walk whichever side is smaller.
			if len(subjects) < len(f.member) {
				for sub, t := range subjects {
					if _, ok := f.member[sub]; ok && live(t, now) {
						f.hold(t, s.Roles[strings.TrimPrefix(rel, "role.")])
					}
				}
			} else {
				for m := range f.member {
					if t, ok := subjects[m]; ok && live(t, now) {
						f.hold(t, s.Roles[strings.TrimPrefix(rel, "role.")])
					}
				}
			}
		}
	}
	f.limits(len(f.member), len(seen))
	return f
}

// Tuples returns every tuple, sorted.
func (s *State) Tuples() []Tuple {
	var out []Tuple
	for _, m := range s.bySubj {
		for _, t := range m {
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b Tuple) int { return cmp.Compare(a.String(), b.String()) })
	return out
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // only called with plain data types
	}
	return b
}

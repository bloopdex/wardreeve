// Package governance handles access that people ask for, take in an emergency, and confirm from
// time to time, and it looks for access that nobody needs.
package governance

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/google/uuid"
)

type Service struct {
	Authz *authz.Engine
	Authn *authn.Service
}

func invalid(f string, a ...any) error { return authz.Invalid{Msg: fmt.Sprintf(f, a...)} }

// Request asks for something that others must approve.
type Request struct {
	ID          uuid.UUID     `json:"id"`
	Kind        string        `json:"kind"` // role: hold a role for a while; operation: do one thing; emergency: a role at once, reviewed afterwards
	RequesterID uuid.UUID     `json:"requester_id"`
	Requester   string        `json:"requester"`
	Role        string        `json:"role,omitempty"`
	Action      string        `json:"action,omitempty"`
	ObjectType  string        `json:"object_type"`
	ObjectID    string        `json:"object_id"`
	Details     authz.Details `json:"details,omitzero"` // of an operation: the values it is approved for
	Reason      string        `json:"reason"`
	Minutes     int           `json:"minutes"`
	Needed      int           `json:"needed"`
	Approvals   int           `json:"approvals"`
	State       string        `json:"state"` // pending, approved, rejected, cancelled, expired, used
	CreatedAt   time.Time     `json:"created_at"`
	DecidedAt   *time.Time    `json:"decided_at,omitempty"`
	ExpiresAt   time.Time     `json:"expires_at"`
	ReviewedBy  *string       `json:"reviewed_by,omitempty"`
	ReviewedAt  *time.Time    `json:"reviewed_at,omitempty"`
}

func (r Request) scope() authz.Ref { return authz.Ref{Type: r.ObjectType, ID: r.ObjectID} }

func (r Request) source() string {
	if r.Kind == "emergency" {
		return "emergency:" + r.ID.String()
	}
	return "request:" + r.ID.String()
}

// maxWaiting is how many requests of one person can wait at a time.
const maxWaiting = 20

const requestSQL = `SELECT r.id, r.kind, r.requester_id, u.username AS requester, r.role, r.action, r.object_type, r.object_id, r.details, r.reason, r.minutes, r.needed,
	(SELECT count(*)::int FROM approvals a WHERE a.tenant_id = r.tenant_id AND a.request_id = r.id AND a.approve) AS approvals,
	r.state, r.created_at, r.decided_at, r.expires_at, r.reviewed_by, r.reviewed_at
	FROM access_requests r JOIN users u ON u.tenant_id = r.tenant_id AND u.id = r.requester_id WHERE r.tenant_id = $1 `

func GetRequest(ctx context.Context, tx *db.Tx, id uuid.UUID) (Request, error) {
	return db.One[Request](ctx, tx, requestSQL+`AND r.id = $2`, tx.Tenant, id)
}

// RequestFilter selects requests for lists.
type RequestFilter struct {
	Requester uuid.UUID
	State     string
	Unchecked bool // emergency access nobody has reviewed yet
	Before    uuid.UUID
	Limit     int
}

func Requests(ctx context.Context, tx *db.Tx, f RequestFilter) ([]Request, error) {
	return db.All[Request](ctx, tx, requestSQL+`AND ($2 = '00000000-0000-0000-0000-000000000000'::uuid OR r.requester_id = $2) AND ($3 = '' OR r.state = $3) AND (NOT $4 OR r.kind = 'emergency' AND r.reviewed_at IS NULL)
		AND ($6 = '00000000-0000-0000-0000-000000000000'::uuid OR r.id < $6) ORDER BY r.id DESC LIMIT $5`, tx.Tenant, f.Requester, f.State, f.Unchecked, f.Limit, f.Before)
}

// approveOn is the object on which an approver needs requests.approve.
func (s *Service) approveOn(ctx context.Context, tx *db.Tx, scope authz.Ref) (authz.Ref, error) {
	app, _, owned := strings.Cut(scope.Type, ".")
	if !owned {
		return scope, nil
	}
	id, err := db.Column[uuid.UUID](ctx, tx, `SELECT id FROM applications WHERE tenant_id = $1 AND slug = $2`, tx.Tenant, app)
	if err != nil {
		return scope, err
	}
	if len(id) == 0 {
		return scope, invalid("application %q does not exist", app)
	}
	return authz.Ref{Type: "application", ID: id[0].String()}, nil
}

// Ask creates a request for the given person.
func (s *Service) Ask(ctx context.Context, tx *db.Tx, r Request) (Request, error) {
	r.Reason = strings.TrimSpace(r.Reason)
	if len(r.Reason) < 5 || len(r.Reason) > 1000 {
		return r, invalid("give a reason of 5 to 1000 bytes")
	}
	if err := tx.BumpRevision(ctx); err != nil {
		return r, err
	}
	user, err := directory.GetUser(ctx, tx, r.RequesterID)
	if err != nil {
		return r, err
	}
	if user.Status != "active" {
		return r, invalid("the account is not active")
	}
	var waiting, withdrawn int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state = 'pending' AND expires_at > now()), count(*) FILTER (WHERE state = 'cancelled' AND created_at > now() - interval '1 hour')
		FROM access_requests WHERE tenant_id = $1 AND requester_id = $2 AND (state = 'pending' OR state = 'cancelled' AND created_at > now() - interval '1 hour')`, tx.Tenant, r.RequesterID).Scan(&waiting, &withdrawn); err != nil {
		return r, err
	}
	if waiting >= maxWaiting && r.Kind != "emergency" { // each one writes to up to 50 people
		return r, invalid("%d of your requests are waiting; withdraw one or wait for an answer", waiting)
	}
	if withdrawn >= maxWaiting && r.Kind != "emergency" { // or the limit would be none
		return r, invalid("you withdrew many requests within an hour; try again later")
	}
	if _, err := authz.ParseRef(r.scope().String()); err != nil {
		return r, invalid("%v", err)
	}
	switch r.Kind {
	case "role", "emergency":
		err = s.askRole(ctx, tx, &r)
	case "operation":
		err = s.askOperation(ctx, tx, &r)
	default:
		err = invalid("kind is role, operation or emergency")
	}
	if err != nil {
		return r, err
	}
	if r.Kind != "operation" && !r.Details.Empty() {
		return r, invalid("only an operation has details")
	}
	if err := tx.QueryRow(ctx, `INSERT INTO access_requests (tenant_id, kind, requester_id, role, action, object_type, object_id, reason, minutes, needed, details, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11, now() + interval '7 days') RETURNING id`, tx.Tenant, r.Kind, r.RequesterID, r.Role, r.Action, r.ObjectType, r.ObjectID, r.Reason, r.Minutes, r.Needed, r.Details).Scan(&r.ID); err != nil {
		return r, err
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "access.requested", Target: "request:" + r.ID.String(), Data: map[string]any{"user": r.RequesterID, "kind": r.Kind, "role": r.Role, "action": r.Action, "scope": r.scope().String(), "minutes": r.Minutes, "details": r.Details.String(), "reason": r.Reason}}); err != nil {
		return r, err
	}
	what := r.what()
	if r.Needed == 0 {
		if r, err = s.grant(ctx, tx, r); err != nil {
			return r, err
		}
		if r.Kind == "emergency" {
			return r, s.tellApprovers(ctx, tx, r, user.Username+" has taken emergency access: "+what+". Reason: "+quote(r.Reason)+". Please review it.")
		}
		return r, nil
	}
	if err := s.tellApprovers(ctx, tx, r, user.Username+" asks for "+what+". Reason: "+quote(r.Reason)); err != nil {
		return r, err
	}
	return GetRequest(ctx, tx, r.ID)
}

// askRole checks a request for a role, and says how long and with how many approvals it can be had.
func (s *Service) askRole(ctx context.Context, tx *db.Tx, r *Request) error {
	role, err := authz.GetRole(ctx, tx, r.Role)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return err
	}
	if r.Kind == "role" && !role.Settings.Requestable || r.Kind == "emergency" && !role.Settings.Emergency {
		return invalid("the role %q cannot be requested this way", r.Role)
	}
	if r.Minutes == 0 {
		r.Minutes = min(60, role.Settings.MaxMinutes)
	}
	if r.Minutes < 1 || r.Minutes > role.Settings.MaxMinutes {
		return invalid("this role can be held for 1 to %d minutes", role.Settings.MaxMinutes)
	}
	r.Action, r.Needed = "", role.Settings.Approvals
	if r.Kind == "emergency" {
		r.Needed = 0
		d, err := s.Authz.CheckTx(ctx, tx, []authz.Request{{Principal: r.RequesterID.String(), Action: "emergency.use", Resource: authz.Resource{Ref: authz.Ref{Type: "tenant", ID: tx.Tenant.String()}}}}, authz.Options{})
		if err != nil {
			return err
		}
		if !d[0].Allowed {
			return ErrNotApprover
		}
	}
	return s.free(ctx, tx, *r)
}

// askOperation checks a request for one action on one object, which the policies refuse without an approval.
func (s *Service) askOperation(ctx context.Context, tx *db.Tx, r *Request) error {
	if r.Minutes == 0 {
		r.Minutes = 60
	}
	if r.Minutes < 1 || r.Minutes > 60*24*7 {
		return invalid("an approved operation is open for 1 minute to 7 days")
	}
	r.Role, r.Needed = "", max(1, r.Needed)
	if !actionRE.MatchString(r.Action) { // approvers get it by mail
		return invalid("the action is not valid")
	}
	if err := s.Authz.CheckDetails(ctx, tx, r.ObjectType, r.Details); err != nil {
		return err
	}
	d, err := s.Authz.CheckTx(ctx, tx, []authz.Request{{Principal: r.RequesterID.String(), Action: r.Action, Resource: authz.Resource{Ref: r.scope(), Attributes: r.Details.Attributes}, Context: r.Details.Context}}, authz.Options{})
	if err != nil {
		return err
	}
	if d[0].Allowed {
		return invalid("this is already allowed")
	}
	if d[0].Result == authz.Indeterminate { // the model wants values that the request does not have
		if d[0], err = s.Authz.Without(ctx, tx, authz.Request{Principal: r.RequesterID.String(), Action: r.Action, Resource: authz.Resource{Ref: r.scope()}}); err != nil {
			return err
		}
	}
	if n, names, ok := d[0].Approval(); ok { // the policy knows how many it wants
		r.Needed = max(r.Needed, n)
		for _, name := range names {
			if !r.Details.Names(name) {
				return invalid("this is approved for certain values only: say in details what %s is", name)
			}
		}
	}
	if r.Needed > 10 {
		return invalid("at most 10 approvals can be asked for")
	}
	return nil
}

var actionRE = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,100}$`)

// quote keeps what somebody wrote from looking like another part of the mail.
func quote(s string) string { return strconv.Quote(strings.Join(strings.Fields(s), " ")) }

func (r Request) what() string {
	on := r.ObjectType + ":" + authz.Legible(r.ObjectID)
	if r.Kind == "operation" {
		if !r.Details.Empty() {
			on += " (" + r.Details.String() + ")"
		}
		return fmt.Sprintf("permission to %s %s", r.Action, on)
	}
	return fmt.Sprintf("the role %s on %s for %d minutes", r.Role, on, r.Minutes)
}

// free makes sure that the temporary role would not replace a lasting one.
func (s *Service) free(ctx context.Context, tx *db.Tx, r Request) error {
	held, err := authz.Find(ctx, tx, authz.Filter{Object: r.scope(), Relation: "role." + r.Role, Subject: authz.Ref{Type: "user", ID: r.RequesterID.String()}})
	if err != nil {
		return err
	}
	for _, t := range held {
		if t.ExpiresAt == nil || t.ExpiresAt.After(time.Now()) {
			return invalid("%s already holds the role %s there", r.RequesterID, r.Role)
		}
	}
	return nil
}

// tellApprovers writes to at most 50 people who can approve, chosen from 200: some have no address. Those who may through the object itself come first.
func (s *Service) tellApprovers(ctx context.Context, tx *db.Tx, r Request, text string) error {
	on, err := s.approveOn(ctx, tx, r.scope())
	if err != nil {
		return err
	}
	l, err := s.Authz.ListSubjects(ctx, tx, authz.Request{Action: "requests.approve", Resource: authz.Resource{Ref: on}}, 200, true)
	if err != nil {
		return err
	}
	people := l.Users
	if with, err := s.Authz.ApproveWith(ctx, tx, r.ObjectType); err != nil {
		return err
	} else if with != "" && r.Kind != "emergency" {
		near, err := s.Authz.ListSubjects(ctx, tx, authz.Request{Action: with, Resource: authz.Resource{Ref: r.scope()}}, 200, true)
		if err != nil {
			return err
		}
		for _, x := range near.Users { // policies have the last word, with the values of this request
			if id, err := uuid.Parse(x.ID); err != nil {
				return err
			} else if may, err := s.MayDecide(ctx, tx, []Request{r}, id); err != nil {
				return err
			} else if may[r.ID] {
				people = append([]authz.SubjectEntry{x}, people...)
			}
		}
	}
	seen, told := map[uuid.UUID]bool{r.RequesterID: true}, 0
	for _, x := range people {
		id, err := uuid.Parse(x.ID)
		if err != nil || seen[id] {
			continue
		}
		seen[id] = true
		u, err := directory.GetUser(ctx, tx, id)
		if err != nil {
			return err
		}
		if u.Status != "active" || u.Kind != "human" || u.Email == nil || !u.EmailVerified {
			continue
		}
		if err := s.Authn.Notify(ctx, tx, u, text); err != nil {
			return err
		}
		if told++; told == 50 {
			break
		}
	}
	return nil
}

// grant carries out an approved request.
func (s *Service) grant(ctx context.Context, tx *db.Tx, r Request) (Request, error) {
	until := time.Now().Add(time.Duration(r.Minutes) * time.Minute).Truncate(time.Microsecond)
	if _, err := tx.Exec(ctx, `UPDATE access_requests SET state = 'approved', decided_at = now(), expires_at = $3 WHERE tenant_id = $1 AND id = $2`, tx.Tenant, r.ID, until); err != nil {
		return r, err
	}
	if r.Kind != "operation" {
		if err := s.free(ctx, tx, r); err != nil {
			return r, err
		}
		// The rules of the role, and of who may approve, are the authority for this.
		if err := s.Authz.Assign(authz.AsSystem(ctx), tx, authz.Assignment{Role: r.Role, Scope: r.scope(), Subject: authz.Node{Ref: authz.Ref{Type: "user", ID: r.RequesterID.String()}}, ExpiresAt: &until, Source: r.source()}); err != nil {
			return r, err
		}
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "access.granted", Target: "request:" + r.ID.String(), Data: map[string]any{"kind": r.Kind, "user": r.RequesterID, "until": until.UTC().Format(time.RFC3339)}}); err != nil {
		return r, err
	}
	return GetRequest(ctx, tx, r.ID)
}

// MayDecide says about which of these requests a person may decide: with requests.approve, or with the action that the
// model names for it on the object itself, and never about one's own. An emergency is for the first only.
func (s *Service) MayDecide(ctx context.Context, tx *db.Tx, rs []Request, who uuid.UUID) (map[uuid.UUID]bool, error) {
	out := map[uuid.UUID]bool{}
	// ask puts the same question once, however many requests depend on it.
	ask := func(question func(Request) (*authz.Request, error)) error {
		of := map[string][]uuid.UUID{}
		var reqs []authz.Request
		var keys []string
		for _, r := range rs {
			if out[r.ID] || r.RequesterID == who {
				continue
			}
			q, err := question(r)
			if err != nil {
				return err
			}
			if q == nil {
				continue
			}
			q.Principal = who.String()
			key := q.Action + "\n" + q.Resource.Ref.String() // no name contains a line break
			if len(q.Resource.Attributes)+len(q.Context) > 0 {
				key += "\n" + r.ID.String()
			}
			if of[key] == nil {
				reqs, keys = append(reqs, *q), append(keys, key)
			}
			of[key] = append(of[key], r.ID)
		}
		for len(reqs) > 0 {
			n := min(len(reqs), 100)
			ds, err := s.Authz.CheckTx(ctx, tx, reqs[:n], authz.Options{})
			if err != nil {
				return err
			}
			for i, d := range ds {
				for _, id := range of[keys[i]] {
					out[id] = d.Allowed
				}
			}
			reqs, keys = reqs[n:], keys[n:]
		}
		return nil
	}
	on, with := map[string]*authz.Ref{}, map[string]string{}
	if err := ask(func(r Request) (*authz.Request, error) {
		scope := r.scope()
		if app, _, owned := strings.Cut(scope.Type, "."); owned {
			if _, known := on[app]; !known {
				ref, err := s.approveOn(ctx, tx, scope)
				var gone authz.Invalid
				if errors.As(err, &gone) {
					on[app] = nil
				} else if err != nil {
					return nil, err
				} else {
					on[app] = &ref
				}
			}
			if on[app] == nil {
				return nil, nil
			}
			scope = *on[app]
		}
		return &authz.Request{Action: "requests.approve", Resource: authz.Resource{Ref: scope}}, nil
	}); err != nil {
		return nil, err
	}
	err := ask(func(r Request) (*authz.Request, error) {
		action, known := with[r.ObjectType]
		if !known {
			var err error
			if action, err = s.Authz.ApproveWith(ctx, tx, r.ObjectType); err != nil {
				return nil, err
			}
			with[r.ObjectType] = action
		}
		if action == "" || r.Kind == "emergency" {
			return nil, nil
		}
		return &authz.Request{Action: action, Resource: authz.Resource{Ref: r.scope(), Attributes: r.Details.Attributes}, Context: r.Details.Context}, nil
	})
	return out, err
}

// approver checks that a person may decide about a request.
func (s *Service) approver(ctx context.Context, tx *db.Tx, r Request, who uuid.UUID) error {
	if who == r.RequesterID {
		return invalid("nobody decides about their own request")
	}
	may, err := s.MayDecide(ctx, tx, []Request{r}, who)
	if err == nil && !may[r.ID] {
		err = ErrNotApprover
	}
	return err
}

// ErrNotApprover refuses someone who has no say in a request, or may not take emergency access.
var ErrNotApprover = errors.New("you do not have the permission for this")

// Decide records one person's decision. Enough approvals grant the request, one refusal ends it.
func (s *Service) Decide(ctx context.Context, tx *db.Tx, id, who uuid.UUID, approve bool, comment string) (Request, error) {
	if err := tx.BumpRevision(ctx); err != nil {
		return Request{}, err
	}
	r, err := GetRequest(ctx, tx, id) // decisions are serialized by BumpRevision
	if err != nil {
		return r, err
	}
	if err := s.approver(ctx, tx, r, who); err != nil {
		return r, err
	}
	if r.State != "pending" || r.ExpiresAt.Before(time.Now()) {
		return r, invalid("the request is no longer open")
	}
	if len(comment) > 1000 {
		return r, invalid("the comment is too long")
	}
	c, err := tx.Exec(ctx, `INSERT INTO approvals (tenant_id, request_id, approver_id, approve, comment) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, tx.Tenant, id, who, approve, comment)
	if err != nil {
		return r, err
	}
	if c.RowsAffected() == 0 {
		return r, invalid("you have already decided about this request")
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "access.decided", Target: "request:" + id.String(), Data: map[string]any{"approve": approve, "comment": comment}}); err != nil {
		return r, err
	}
	u, err := directory.GetUser(ctx, tx, r.RequesterID)
	if err != nil {
		return r, err
	}
	if !approve {
		if _, err := tx.Exec(ctx, `UPDATE access_requests SET state = 'rejected', decided_at = now() WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id); err != nil {
			return r, err
		}
		if err := s.Authn.Notify(ctx, tx, u, "Your request for "+r.what()+" was refused."); err != nil {
			return r, err
		}
		return GetRequest(ctx, tx, id)
	}
	if u.Status != "active" {
		return r, invalid("the account is not active")
	}
	enough, err := s.enough(ctx, tx, r)
	if err != nil {
		return r, err
	}
	if !enough {
		return GetRequest(ctx, tx, id)
	}
	if r, err = s.grant(ctx, tx, r); err != nil {
		return r, err
	}
	return r, s.Authn.Notify(ctx, tx, u, "Your request for "+r.what()+" was approved.")
}

// enough reports whether the approvals suffice under the rules of this moment, for a role that can still be requested
// like this. An approval of somebody who could not give it any more is taken back.
func (s *Service) enough(ctx context.Context, tx *db.Tx, r Request) (bool, error) {
	if r.Kind == "role" {
		role, err := authz.GetRole(ctx, tx, r.Role)
		if err != nil && !errors.Is(err, db.ErrNotFound) {
			return false, err
		}
		if !role.Settings.Requestable || r.Minutes > role.Settings.MaxMinutes {
			return false, invalid("the role %q can no longer be requested this way", r.Role)
		}
		r.Needed = max(r.Needed, role.Settings.Approvals)
	}
	who, err := db.Column[uuid.UUID](ctx, tx, `SELECT approver_id FROM approvals WHERE tenant_id = $1 AND request_id = $2 AND approve`, tx.Tenant, r.ID)
	if err != nil {
		return false, err
	}
	n := 0
	for _, w := range who {
		may, err := s.MayDecide(ctx, tx, []Request{r}, w)
		if err != nil {
			return false, err
		}
		if may[r.ID] {
			n++
		} else if _, err := tx.Exec(ctx, `DELETE FROM approvals WHERE tenant_id = $1 AND request_id = $2 AND approver_id = $3`, tx.Tenant, r.ID, w); err != nil {
			return false, err
		}
	}
	return n >= r.Needed, nil
}

// End withdraws a pending request or ends approved access early. The requester may do so, and so
// may anyone who could have decided about it.
func (s *Service) End(ctx context.Context, tx *db.Tx, id, who uuid.UUID) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	r, err := GetRequest(ctx, tx, id)
	if err != nil {
		return err
	}
	if who != r.RequesterID {
		if err := s.approver(ctx, tx, r, who); err != nil {
			return err
		}
	}
	if r.State != "pending" && r.State != "approved" {
		return invalid("the request is already closed")
	}
	if err := s.takeBack(ctx, tx, r); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE access_requests SET state = 'cancelled', decided_at = now() WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "access.ended", Target: "request:" + id.String()})
}

// ErrUsed: the approval cannot be used any more, or not yet.
var ErrUsed = errors.New("there is no approval here that can still be used")

// Use ends the approval of an operation because the application carries it out now. It says what it is about to do, so that
// it cannot use up an approval for something else. Of several calls at once only one succeeds, and none when the requester,
// or too many of those who approved, have been suspended since.
func (s *Service) Use(ctx context.Context, tx *db.Tx, id uuid.UUID, does authz.Request) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	r, err := GetRequest(ctx, tx, id)
	if err != nil {
		return err
	}
	same := r.RequesterID.String() == does.Principal && r.Action == does.Action && r.scope() == does.Resource.Ref
	if same {
		if same, err = s.Authz.Covers(ctx, tx, r.Details, does); err != nil {
			return err
		}
	}
	if !same {
		return ErrUsed
	}
	c, err := tx.Exec(ctx, `UPDATE access_requests r SET state = 'used' WHERE tenant_id = $1 AND id = $2 AND kind = 'operation' AND state = 'approved' AND expires_at > now()
		AND EXISTS (SELECT 1 FROM users u WHERE u.tenant_id = $1 AND u.id = r.requester_id AND `+db.Live+`)
		AND needed <= (SELECT count(*) FROM approvals p JOIN users u ON u.tenant_id = p.tenant_id AND u.id = p.approver_id AND `+db.Live+` WHERE p.tenant_id = $1 AND p.request_id = r.id AND p.approve)`, tx.Tenant, id)
	if err != nil {
		return err
	}
	if c.RowsAffected() == 0 {
		return ErrUsed
	}
	return audit.Record(ctx, tx, audit.Event{Type: "access.used", Target: "request:" + id.String()})
}

func (s *Service) takeBack(ctx context.Context, tx *db.Tx, r Request) error {
	if r.Kind == "operation" || r.State != "approved" {
		return nil
	}
	user := authz.Ref{Type: "user", ID: r.RequesterID.String()}
	held, err := authz.Find(ctx, tx, authz.Filter{Object: r.scope(), Relation: "role." + r.Role, Subject: user})
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(held, func(t authz.Tuple) bool { return t.Source == r.source() }) {
		return nil // an administrator has replaced it since
	}
	return s.Authz.Unassign(authz.AsSystem(ctx), tx, authz.Assignment{Role: r.Role, Scope: r.scope(), Subject: authz.Node{Ref: user}})
}

// Review closes the look back at emergency access. The person who took it cannot do so.
func (s *Service) Review(ctx context.Context, tx *db.Tx, id, who uuid.UUID, comment string) error {
	r, err := GetRequest(ctx, tx, id)
	if err != nil {
		return err
	}
	if r.Kind != "emergency" || r.ReviewedAt != nil {
		return invalid("there is nothing to review")
	}
	if err := s.approver(ctx, tx, r, who); err != nil {
		return err
	}
	if strings.TrimSpace(comment) == "" || len(comment) > 1000 {
		return invalid("say what you found, in at most 1000 bytes")
	}
	n, err := tx.Exec(ctx, `UPDATE access_requests SET reviewed_by = $3, reviewed_at = now() WHERE tenant_id = $1 AND id = $2 AND reviewed_at IS NULL`, tx.Tenant, id, who.String())
	if err != nil {
		return err
	}
	if n.RowsAffected() == 0 { // somebody else was faster, and stays the one who did it
		return invalid("there is nothing to review")
	}
	return audit.Record(ctx, tx, audit.Event{Type: "access.reviewed", Target: "request:" + id.String(), Data: map[string]any{"comment": comment}})
}

// Expire closes requests whose time is over and removes relationships that have ended. Ended
// relationships stopped counting at their time already; this only cleans up.
func (s *Service) Expire(ctx context.Context, tx *db.Tx) error {
	if _, err := tx.Exec(ctx, `UPDATE access_requests SET state = 'expired' WHERE tenant_id = $1 AND state IN ('pending','approved') AND expires_at < now()`, tx.Tenant); err != nil {
		return err
	}
	var any bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tuples WHERE tenant_id = $1 AND expires_at < now() - interval '1 hour')`, tx.Tenant).Scan(&any); err != nil || !any {
		return err
	}
	return s.Authz.Purge(ctx, tx, time.Now().Add(-time.Hour))
}

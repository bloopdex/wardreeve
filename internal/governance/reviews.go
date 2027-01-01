package governance

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ReviewFilter chooses what a review covers. Empty fields match everything.
type ReviewFilter struct {
	Role       string     `json:"role,omitempty"`
	ScopeType  string     `json:"scope_type,omitempty"`
	ScopeID    string     `json:"scope_id,omitempty"`
	Group      *uuid.UUID `json:"group,omitempty"`       // members of this group instead of roles
	StaleDays  int        `json:"stale_days,omitempty"`  // only what was not used for so long
	DropUnseen bool       `json:"drop_unseen,omitempty"` // at the end, remove what nobody decided about
}

// Review is a campaign in which people confirm or withdraw access.
type Review struct {
	ID        uuid.UUID    `json:"id"`
	Name      string       `json:"name"`
	Filter    ReviewFilter `json:"filter"`
	DueAt     time.Time    `json:"due_at"`
	CreatedBy string       `json:"created_by"`
	CreatedAt time.Time    `json:"created_at"`
	ClosedAt  *time.Time   `json:"closed_at,omitempty"`
	Items     int          `json:"items"`
	Open      int          `json:"open"`
}

// ReviewItem is one relationship to decide about.
type ReviewItem struct {
	N         int         `json:"n"`
	Tuple     authz.Tuple `json:"tuple"`
	Name      string      `json:"name"` // of the user or group that has the access
	LastUsed  *time.Time  `json:"last_used,omitempty"`
	Keep      *bool       `json:"keep,omitempty"`
	DecidedBy *string     `json:"decided_by,omitempty"`
	DecidedAt *time.Time  `json:"decided_at,omitempty"`
}

const reviewSQL = `SELECT v.id, v.name, v.filter, v.due_at, v.created_by, v.created_at, v.closed_at,
	(SELECT count(*)::int FROM review_items i WHERE i.tenant_id = v.tenant_id AND i.review_id = v.id) AS items,
	(SELECT count(*)::int FROM review_items i WHERE i.tenant_id = v.tenant_id AND i.review_id = v.id AND i.keep IS NULL) AS open
	FROM reviews v WHERE v.tenant_id = $1 `

func Reviews(ctx context.Context, tx *db.Tx, before uuid.UUID, limit int) ([]Review, error) {
	return db.All[Review](ctx, tx, reviewSQL+`AND ($2 = '00000000-0000-0000-0000-000000000000'::uuid OR v.id < $2) ORDER BY v.id DESC LIMIT $3`, tx.Tenant, before, limit)
}

func GetReview(ctx context.Context, tx *db.Tx, id uuid.UUID) (Review, error) {
	return db.One[Review](ctx, tx, reviewSQL+`AND v.id = $2`, tx.Tenant, id)
}

func ReviewItems(ctx context.Context, tx *db.Tx, id uuid.UUID, after, limit int) ([]ReviewItem, error) {
	return db.All[ReviewItem](ctx, tx, `SELECT i.n, i.tuple, coalesce(u.username, g.name, '') AS name, i.last_used::timestamptz, i.keep, i.decided_by, i.decided_at FROM review_items i
		LEFT JOIN users u ON u.tenant_id = i.tenant_id AND i.tuple->'subject'->>'type' = 'user' AND u.id::text = i.tuple->'subject'->>'id'
		LEFT JOIN groups g ON g.tenant_id = i.tenant_id AND i.tuple->'subject'->>'type' = 'group' AND g.id::text = i.tuple->'subject'->>'id'
		WHERE i.tenant_id = $1 AND i.review_id = $2 AND i.n > $3 ORDER BY i.n LIMIT $4`, tx.Tenant, id, after, limit)
}

const maxItems = 20000

// StartReview takes a snapshot of the access to review.
func (s *Service) StartReview(ctx context.Context, tx *db.Tx, name string, f ReviewFilter, due time.Time) (Review, error) {
	if name = strings.TrimSpace(name); name == "" || len(name) > 200 {
		return Review{}, invalid("a review needs a name of at most 200 bytes")
	}
	if !due.After(time.Now()) {
		return Review{}, invalid("the due date is in the past")
	}
	af := authz.Filter{Relation: "role.*", Object: authz.Ref{Type: f.ScopeType, ID: f.ScopeID}, Limit: maxItems + 1}
	if f.Role != "" {
		af.Relation = "role." + f.Role
	}
	if f.Group != nil {
		af = authz.Filter{Relation: "member", Object: authz.Ref{Type: "group", ID: f.Group.String()}, Limit: maxItems + 1}
	}
	ts, err := authz.Find(ctx, tx, af)
	if err != nil {
		return Review{}, err
	}
	if f.Group != nil { // whoever manages a group has everything its members have
		af.Relation = "manager"
		ms, err := authz.Find(ctx, tx, af)
		if err != nil {
			return Review{}, err
		}
		ts = append(ts, ms...)
	}
	used, err := usage(ctx, tx)
	if err != nil {
		return Review{}, err
	}
	var id uuid.UUID
	if err := tx.QueryRow(ctx, `INSERT INTO reviews (tenant_id, name, filter, due_at, created_by) VALUES ($1,$2,$3,$4,$5) RETURNING id`, tx.Tenant, name, f, due, audit.Actor(ctx)).Scan(&id); err != nil {
		return Review{}, err
	}
	n := 0
	for _, t := range ts {
		if t.ExpiresAt != nil && t.ExpiresAt.Before(time.Now()) {
			continue
		}
		last := used.of(t)
		if f.StaleDays > 0 && last != nil && time.Since(*last) < time.Duration(f.StaleDays)*24*time.Hour {
			continue
		}
		if n++; n > maxItems {
			return Review{}, invalid("more than %d relationships match; narrow the review", maxItems)
		}
		raw, _ := json.Marshal(t)
		if _, err := tx.Exec(ctx, `INSERT INTO review_items (tenant_id, review_id, n, tuple, last_used) VALUES ($1,$2,$3,$4,$5)`, tx.Tenant, id, n, raw, last); err != nil {
			return Review{}, err
		}
	}
	if n == 0 {
		return Review{}, invalid("nothing matches this review")
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "review.started", Target: "review:" + id.String(), Data: map[string]any{"name": name, "items": n}}); err != nil {
		return Review{}, err
	}
	return GetReview(ctx, tx, id)
}

// DecideItem keeps or withdraws one entry. Nobody confirms their own access.
func (s *Service) DecideItem(ctx context.Context, tx *db.Tx, review uuid.UUID, n int, keep bool) error {
	actor := audit.Actor(ctx)
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT i.tuple FROM review_items i JOIN reviews v ON v.tenant_id = i.tenant_id AND v.id = i.review_id
		WHERE i.tenant_id = $1 AND i.review_id = $2 AND i.n = $3 AND v.closed_at IS NULL FOR UPDATE OF i FOR SHARE OF v`, tx.Tenant, review, n).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return db.ErrNotFound
	} else if err != nil {
		return err
	}
	var t authz.Tuple
	if err := json.Unmarshal(raw, &t); err != nil {
		return err
	}
	if t.Subject.Ref.String() == actor {
		return invalid("nobody reviews their own access")
	}
	if t.Subject.Type == "group" {
		ms, err := s.members(ctx, tx, t.Subject)
		if err != nil {
			return err
		}
		if slices.Contains(ms, strings.TrimPrefix(actor, "user:")) {
			return invalid("nobody reviews their own access, which this group gives you")
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE review_items SET keep = $4, decided_by = $5, decided_at = now() WHERE tenant_id = $1 AND review_id = $2 AND n = $3`, tx.Tenant, review, n, keep, actor); err != nil {
		return err
	}
	// The row names only the last one who decided. The log keeps all of them, where nobody can change it unnoticed.
	return audit.Record(ctx, tx, audit.Event{Type: "review.decided", Target: "review:" + review.String(), Data: map[string]any{"access": t.String(), "keep": keep}})
}

func sameTime(a, b *time.Time) bool { return a == b || a != nil && b != nil && a.Equal(*b) }

// CloseReview ends a review and removes what was withdrawn. An entry that has changed since the
// review began is left alone.
func (s *Service) CloseReview(ctx context.Context, tx *db.Tx, id uuid.UUID) (removed int, err error) {
	if err := tx.BumpRevision(ctx); err != nil {
		return 0, err
	}
	// Whoever decides at this moment is waited for, or is told that the review is closed.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM reviews WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tx.Tenant, id); err != nil {
		return 0, err
	}
	v, err := GetReview(ctx, tx, id)
	if err != nil {
		return 0, err
	}
	if v.ClosedAt != nil {
		return 0, invalid("the review is already closed")
	}
	items, err := ReviewItems(ctx, tx, id, 0, maxItems)
	if err != nil {
		return 0, err
	}
	var gone []authz.Tuple
	for _, i := range items {
		if i.Keep != nil && *i.Keep || i.Keep == nil && !v.Filter.DropUnseen {
			continue
		}
		now, err := authz.Find(ctx, tx, authz.Filter{Object: i.Tuple.Object, Relation: i.Tuple.Relation, Subject: i.Tuple.Subject.Ref})
		if err != nil {
			return 0, err
		}
		if slices.ContainsFunc(now, func(t authz.Tuple) bool {
			return t.String() == i.Tuple.String() && t.Source == i.Tuple.Source && sameTime(t.ExpiresAt, i.Tuple.ExpiresAt)
		}) {
			gone = append(gone, i.Tuple)
		}
	}
	// reviews.write is the permission to do this, whatever the roles contain.
	if err := s.Authz.Withdraw(authz.AsSystem(ctx), tx, gone); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE reviews SET closed_at = now() WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id); err != nil {
		return 0, err
	}
	return len(gone), audit.Record(ctx, tx, audit.Event{Type: "review.closed", Target: "review:" + id.String(), Data: map[string]any{"removed": len(gone), "undecided": v.Open}})
}

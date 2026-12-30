package authz

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/google/uuid"
)

// App is an application protected by Wardreeve: the owner of a model, of policies and of clients.
type App struct {
	ID            uuid.UUID   `json:"id"`
	Slug          string      `json:"slug"` // prefix of its types: shop.order
	Name          string      `json:"name"`
	Audience      string      `json:"audience"` // the aud of access tokens for it
	Settings      AppSettings `json:"settings"`
	ActiveVersion *int        `json:"active_version"`
	CreatedAt     time.Time   `json:"created_at"`
}

// AppSettings are the rules of one application.
type AppSettings struct {
	MinAAL            int  `json:"min_aal,omitempty"`
	RequireAssignment bool `json:"require_assignment,omitempty"` // only users with application:use may sign in
	FourEyes          bool `json:"four_eyes,omitempty"`          // policies need a second person's approval
}

const appColumns = `id, slug, name, audience, settings, active_version, created_at`

var appSlugRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,38}$`)

func Apps(ctx context.Context, tx *db.Tx) ([]App, error) {
	return db.All[App](ctx, tx, `SELECT `+appColumns+` FROM applications WHERE tenant_id = $1 ORDER BY slug`, tx.Tenant)
}

func GetApp(ctx context.Context, tx *db.Tx, id uuid.UUID) (App, error) {
	return db.One[App](ctx, tx, `SELECT `+appColumns+` FROM applications WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id)
}

// SaveApp creates an application when it has no ID, else updates name, audience and settings.
func SaveApp(ctx context.Context, tx *db.Tx, a App) (App, error) {
	a.Name, a.Audience = strings.TrimSpace(a.Name), strings.TrimSpace(a.Audience)
	if a.Name == "" || len(a.Name) > 100 {
		return a, invalid("an application needs a name of at most 100 bytes")
	}
	if a.Settings.MinAAL < 0 || a.Settings.MinAAL > 2 {
		return a, invalid("min_aal is 0, 1 or 2")
	}
	if a.Audience == "" {
		a.Audience = "app:" + a.Slug
	}
	if len(a.Audience) > 200 || strings.ContainsAny(a.Audience, " \t\r\n\"\\") || strings.HasSuffix(strings.TrimRight(a.Audience, "/"), "/api") && strings.Contains(a.Audience, "/t/") {
		return a, invalid("the audience is not valid; the address of Wardreeve's own API is reserved")
	}
	var err error
	event := "application.updated"
	if a.ID == uuid.Nil {
		event = "application.created"
		if !appSlugRE.MatchString(a.Slug) || Management[a.Slug] != nil || slices.Contains([]string{"user", "sys"}, a.Slug) {
			return a, invalid("the short name %q is not valid: use lower-case letters, digits and '_'", a.Slug)
		}
		a, err = db.One[App](ctx, tx, `INSERT INTO applications (tenant_id, slug, name, audience, settings) VALUES ($1,$2,$3,$4,$5) RETURNING `+appColumns, tx.Tenant, a.Slug, a.Name, a.Audience, a.Settings)
	} else {
		a, err = db.One[App](ctx, tx, `UPDATE applications SET name = $3, audience = $4, settings = $5 WHERE tenant_id = $1 AND id = $2 RETURNING `+appColumns, tx.Tenant, a.ID, a.Name, a.Audience, a.Settings)
	}
	switch {
	case db.Violates(err, "slug"):
		return a, invalid("the short name is taken")
	case db.Violates(err, "audience"):
		return a, invalid("the audience is taken")
	case err != nil:
		return a, err
	}
	if event == "application.created" {
		if err := tx.Room(ctx, "applications"); err != nil {
			return a, err
		}
	}
	return a, audit.Record(ctx, tx, audit.Event{Type: event, Target: "application:" + a.ID.String(), Data: map[string]any{"slug": a.Slug, "audience": a.Audience, "settings": a.Settings}})
}

// DeleteApp removes an application with its clients, versions and every relationship of its types,
// so that a later application of the same name starts empty.
func (e *Engine) DeleteApp(ctx context.Context, tx *db.Tx, id uuid.UUID) error {
	a, err := GetApp(ctx, tx, id)
	if err != nil {
		return err
	}
	if err := e.RemoveObject(ctx, tx, Ref{Type: "application", ID: id.String()}); err != nil {
		return err
	}
	ts, err := scanTuples(tx.Query(ctx, `SELECT `+tupleColumns+` FROM tuples WHERE tenant_id = $1 AND (split_part(object_type, '.', 1) = $2 OR split_part(subject_type, '.', 1) = $2)`, tx.Tenant, a.Slug))
	if err != nil {
		return err
	}
	if err := drop(ctx, tx, ts); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM object_names WHERE tenant_id = $1 AND split_part(object_type, '.', 1) = $2`, tx.Tenant, a.Slug); err != nil {
		return err
	}
	if err := tx.Change(ctx, "policy", map[string]any{"app": a.Slug, "version": 0}); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM applications WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "application.deleted", Target: "application:" + id.String(), Data: map[string]any{"slug": a.Slug, "relationships": len(ts)}})
}

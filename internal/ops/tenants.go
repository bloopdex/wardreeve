// Package ops holds the work around the server: creating tenants, background jobs, delivery of
// messages, export and import, and replacing the master key.
package ops

import (
	"context"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/tenant"
)

// NewTenant describes a tenant to create, with its first owner.
type NewTenant struct {
	Slug  string `json:"slug"`
	Name  string `json:"name"`
	Owner struct {
		Username string `json:"username"`
		Email    string `json:"email,omitempty"`
	} `json:"owner"`
}

// CreatedTenant is the result. Link is the owner's invitation when there is no address to send it to.
type CreatedTenant struct {
	tenant.Tenant
	Issuer string `json:"issuer"`
	Link   string `json:"link,omitempty"`
}

// CLIClient is the public client that every tenant has for the command line.
const CLIClient = "cli"

// CreateTenant makes a tenant that can be used at once: keys, built-in roles, an invited owner and
// the client for the command line. The caller has checked that the actor may do so.
func CreateTenant(ctx context.Context, s *oauth.Server, site func(tenant.Tenant) oauth.Site, in NewTenant) (out CreatedTenant, err error) {
	if _, err := directory.Key(in.Owner.Username); err != nil {
		return out, err
	}
	if in.Name == "" {
		in.Name = in.Slug
	}
	// Together: a tenant without an owner looks finished, and nobody gets in.
	out.Tenant, err = tenant.Create(ctx, s.DB, s.Keys, in.Slug, in.Name, func(tx *db.Tx, t tenant.Tenant) error {
		at, sys := site(t), authz.AsSystem(ctx)
		out.Issuer = at.Issuer()
		app, err := authz.SaveApp(sys, tx, authz.App{Slug: "cli", Name: "Command line"})
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO clients (tenant_id, id, app_id, settings) VALUES ($1,$2,$3,'{}')`, tx.Tenant, CLIClient, app.ID); err != nil {
			return err
		}
		if _, _, err := s.SaveClient(sys, tx, CLIClient, app.ID, oauth.Settings{Name: "Command line", Auth: "none", RedirectURIs: []string{"http://127.0.0.1/callback"},
			Grants: []string{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"}, Scopes: []string{"openid", "offline_access", "admin"}, RefreshIdleHours: 24 * 14, RefreshMaxDays: 90}, true); err != nil {
			return err
		}
		out.Link, err = invite(sys, tx, s, at, in.Owner.Username, in.Owner.Email)
		return err
	})
	return out, err
}

// AddOwner invites another owner, for example when the first one has lost everything. For the
// server's command line only.
func AddOwner(ctx context.Context, s *oauth.Server, at oauth.Site, username, email string) (link string, err error) {
	err = s.DB.InTenant(ctx, at.Tenant.ID, func(tx *db.Tx) error {
		link, err = invite(authz.AsSystem(ctx), tx, s, at, username, email)
		return err
	})
	return link, err
}

func invite(ctx context.Context, tx *db.Tx, s *oauth.Server, at oauth.Site, username, email string) (string, error) {
	u, err := s.Authn.Dir.CreateUser(ctx, tx, directory.User{Username: username, Email: &email, Status: "invited"})
	if err != nil {
		return "", err
	}
	scope := authz.Ref{Type: "tenant", ID: tx.Tenant.String()}
	if err := s.Authz.Assign(ctx, tx, authz.Assignment{Role: authz.OwnerRole, Scope: scope, Subject: authz.Node{Ref: authz.Ref{Type: "user", ID: u.ID.String()}}}); err != nil {
		return "", err
	}
	return s.Authn.Invite(ctx, tx, at.Site, u)
}

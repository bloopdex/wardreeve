package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/google/uuid"
)

// SignedBundle is a bundle with the tenant's word for it.
type SignedBundle struct {
	Manifest string          `json:"manifest"` // a JWS of type authz-bundle+jwt for this client, with the SHA-256 of the data
	Data     json.RawMessage `json:"data"`
}

// BundleManifest are the claims of the manifest.
type BundleManifest struct {
	Issuer   string `json:"iss"`
	Audience string `json:"aud"`
	Issued   int64  `json:"iat"`
	Expires  int64  `json:"exp"`
	Revision string `json:"revision"`
	SHA256   string `json:"sha256"`
}

// BundleType is the type of the manifest.
const BundleType = "authz-bundle+jwt"

// MadeDecision is what an agent reports about a decision that it made.
type MadeDecision struct {
	At        time.Time `json:"at"`
	Principal string    `json:"principal"`
	Action    string    `json:"action"`
	Object    string    `json:"object"`
	Result    string    `json:"result"`
	Reason    string    `json:"reason"`
	Version   int       `json:"policy_version"`
	Revision  string    `json:"revision"`
}

const maxWait = 25 // seconds; the server ends every answer after 60

// agent checks that the caller is an agent of the application: a program, not a person.
func (c *Call) agent() error {
	who := c.Caller
	if who.Client == "" || who.Auth.Present || !slices.Contains(who.Scopes, oauth.ScopeSync) || who.App != c.App.Slug {
		return problem(403, "forbidden", "Only a client of this application with the scope "+oauth.ScopeSync+", acting for itself, may do this.")
	}
	return nil
}

func (s *Server) agents() []Route {
	return []Route{
		route("GET", "/api/v1/applications/{app}/bundle", "body", "What an agent needs to decide on its own, or what has changed since. Waits for a change if there is none", func(c *Call, in struct {
			App      string `path:"app"`
			After    string `query:"after"`
			Wait     int    `query:"wait"`     // seconds, up to 25
			Instance string `query:"instance"` // tells several agents of one client apart, for the status
			Version  string `query:"version"`
			Sessions bool   `query:"sessions"` // the agent wants to know which sessions ended
		}) (out SignedBundle, err error) {
			if err := c.agent(); err != nil {
				return out, err
			}
			if len(in.Instance) > 100 || len(in.Version) > 100 || len(in.After) > 100 {
				return out, bad("instance, version and after have at most 100 characters")
			}
			d, t := s.OAuth.DB, c.Site.Tenant.ID
			if in.Instance != "" {
				if err := d.InTenant(c, t, func(tx *db.Tx) error {
					_, err := tx.Exec(c, `INSERT INTO agents (tenant_id, client_id, instance, version, revision) SELECT $1,$2,$3,$4,$5
						WHERE (SELECT count(*) FROM agents WHERE tenant_id = $1 AND client_id = $2 AND instance <> $3) < 1000
						ON CONFLICT (tenant_id, client_id, instance) DO UPDATE SET version = excluded.version, revision = excluded.revision, seen_at = now()`, tx.Tenant, c.Caller.Client, in.Instance, in.Version, in.After)
					return err
				}); err != nil {
					return out, err
				}
			}
			end := time.Now().Add(time.Duration(min(max(in.Wait, 0), maxWait)) * time.Second)
			for stopping := false; ; {
				var now string
				if err := d.InTenant(c, t, func(tx *db.Tx) (err error) { now, err = authz.Revisions(c, tx); return err }); err != nil {
					return out, err
				}
				if now != in.After || stopping || time.Now().After(end) {
					break
				}
				// shortcut: every waiting agent asks the database twice a second, which is one lookup by
				// primary key; with thousands of agents, wake them by LISTEN and NOTIFY instead.
				select {
				case <-c.Done():
					return out, context.Cause(c)
				case <-s.Stopping:
					stopping = true
				case <-time.After(500 * time.Millisecond):
				}
			}
			return out, d.Consistent(c, t, func(tx *db.Tx) error {
				app, err := authz.GetApp(c, tx, c.App.ID)
				if err != nil {
					return err
				}
				b, err := authz.MakeBundle(c, tx, app, in.After, in.Sessions)
				if err != nil {
					return err
				}
				if out.Data, err = json.Marshal(b); err != nil {
					return err
				}
				sum := sha256.Sum256(out.Data)
				at := time.Now()
				out.Manifest, err = s.OAuth.Keys.Sign(c, tx, "ES256", BundleType, BundleManifest{Issuer: c.Site.Issuer(), Audience: c.Caller.Client, Issued: at.Unix(), Expires: at.Add(5 * time.Minute).Unix(),
					Revision: b.Revision, SHA256: hex.EncodeToString(sum[:])})
				return err
			})
		}, scope(oauth.ScopeSync), noTx),
		route("POST", "/api/v1/applications/{app}/decisions", "body", "For agents: report decisions made beside the application, for the decision log and the analysis of unused access", func(c *Call, in struct {
			App       string         `path:"app"`
			Decisions []MadeDecision `json:"decisions"`
		}) (none, error) {
			if err := c.agent(); err != nil {
				return none{}, err
			}
			if len(in.Decisions) > 1000 {
				return none{}, bad("report at most 1000 decisions at a time")
			}
			set := c.Site.Tenant.Settings.Decisions
			for i, x := range in.Decisions {
				o, err := authz.ParseRef(x.Object)
				if err == nil && x.Result == authz.Allow {
					_, err = uuid.Parse(x.Principal) // nobody else is ever permitted anything
				}
				if age := time.Since(x.At); err != nil || !strings.HasPrefix(o.Type, c.App.Slug+".") || !slices.Contains([]string{authz.Allow, authz.Deny, authz.Indeterminate}, x.Result) ||
					age > 24*time.Hour || age < -5*time.Minute || len(x.Principal) > 100 || len(x.Action) > 100 || len(x.Reason) > 100 || len(x.Revision) > 100 {
					return none{}, bad("decision %d is not about this application, or not of today", i)
				}
			}
			for _, x := range in.Decisions {
				o, _ := authz.ParseRef(x.Object)
				s.OAuth.Authz.LogAt(c.Tx.Tenant, x.At, authz.Request{Principal: x.Principal, Action: x.Action, Resource: authz.Resource{Ref: o}, Session: authz.Session{Client: c.Caller.Client}},
					authz.Decision{Allowed: x.Result == authz.Allow, Result: x.Result, Reason: x.Reason, Version: x.Version, Revision: x.Revision}, set.LogPermits, false)
			}
			return none{}, nil
		}, scope(oauth.ScopeSync)),
	}
}

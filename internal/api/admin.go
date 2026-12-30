package api

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/ops"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/google/uuid"
)

// TenantChange is what administrators can change about their tenant.
type TenantChange struct {
	Name     string          `json:"name"`
	Settings tenant.Settings `json:"settings"`
}

// ConnectionInput is an identity provider with its secret, which can be written but not read.
type ConnectionInput struct {
	Slug     string              `json:"slug"`
	Kind     string              `json:"kind"`
	Name     string              `json:"name"`
	Settings federation.Settings `json:"settings"`
	Secret   *string             `json:"secret,omitempty"`
	Enabled  bool                `json:"enabled"`
}

type connectionPatch struct {
	ID uuid.UUID `path:"id"`
	Merge[ConnectionInput]
}

type ConnectionInfo struct {
	federation.Connection
	Callback string `json:"callback_url,omitempty"` // to register at the provider
}

func (c *Call) connection(x federation.Connection) ConnectionInfo {
	out := ConnectionInfo{Connection: x}
	if x.Kind != "ldap" {
		out.Callback = federation.CallbackURL(c.Site.Site, x.Slug)
	}
	return out
}

// Webhook is an address that gets events. The secret signs them.
type Webhook struct {
	ID        uuid.UUID `json:"id"`
	URL       string    `json:"url"`
	Events    []string  `json:"events"` // prefixes of event types; "*" for all
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	Failing   int       `json:"failing"` // deliveries still being retried
	Secret    string    `json:"secret,omitempty" db:"-"`
}

type WebhookChange struct {
	URL     string   `json:"url"`
	Events  []string `json:"events"`
	Enabled bool     `json:"enabled"`
}

const webhookSQL = `SELECT w.id, w.url, w.events, w.enabled, w.created_at,
	(SELECT count(*) FROM outbox o WHERE o.tenant_id = w.tenant_id AND o.kind = 'webhook' AND o.target = w.id::text AND o.done_at IS NULL AND o.attempts > 0)::int AS failing
	FROM webhooks w WHERE w.tenant_id = $1 `

func (c *Call) checkWebhook(w WebhookChange) error {
	if err := c.Net.CheckURL(w.URL); err != nil {
		return bad("%v", err)
	}
	if len(w.Events) == 0 || slices.ContainsFunc(w.Events, func(e string) bool { return e == "" || e != "*" && strings.Contains(e, "*") }) {
		return bad("name the events, as prefixes such as user. or *")
	}
	return nil
}

// checkLogin looks at the settings that depend on more than themselves.
func (c *Call) checkLogin(old, set tenant.Settings) error {
	if id := set.Login.Application; id != "" && id != old.Login.Application {
		if cl, err := oauth.GetClient(c, c.Tx, id); err == db.ErrNotFound || err == nil && (!cl.Enabled || cl.Settings.LoginURI == "" && cl.Settings.URI == "") {
			return bad("login.application must be an enabled client with client_uri or initiate_login_uri")
		} else if err != nil {
			return err
		}
	}
	d := set.Login.PasskeyDomain
	if d == old.Login.PasskeyDomain {
		return nil
	}
	if d != "" && !strings.HasSuffix(c.Site.Host, "."+d) {
		return bad("login.passkey_domain must be a parent of %s", c.Site.Host)
	}
	var some bool
	if err := c.Tx.QueryRow(c, `SELECT EXISTS (SELECT 1 FROM passkeys WHERE tenant_id = $1)`, c.Tx.Tenant).Scan(&some); err != nil {
		return err
	}
	if some {
		return problem(409, "passkeys_exist", "People already have passkeys, which belong to the present domain and would stop working. This can only be changed while there are none.")
	}
	return nil
}

func (s *Server) administration() []Route {
	k := s.OAuth.Keys
	return []Route{
		route("GET", "/api/v1/tenant", "tenant:read", "The tenant and its settings", func(c *Call, _ none) (tenant.Tenant, error) {
			return tenant.Get(c, c.Tx)
		}),
		route("PATCH", "/api/v1/tenant", "tenant:settings.write", "Change name and settings", func(c *Call, in Merge[TenantChange]) (tenant.Tenant, error) {
			t, err := tenant.Get(c, c.Tx)
			if err != nil {
				return t, err
			}
			n, err := in.Into(TenantChange{t.Name, t.Settings})
			if err != nil {
				return t, err
			}
			if err := c.checkLogin(t.Settings, n.Settings); err != nil {
				return t, err
			}
			if err := tenant.Update(c, c.Tx, n.Name, n.Settings); err != nil {
				return t, err
			}
			return tenant.Get(c, c.Tx)
		}, fresh),
		route("PUT", "/api/v1/tenant/logo", "tenant:settings.write", "Upload the logo of the sign-in pages: a PNG or JPEG picture in base64", func(c *Call, in struct {
			Image []byte `json:"image"`
		}) (none, error) {
			if len(in.Image) == 0 {
				return none{}, bad("image is missing")
			}
			return none{}, tenant.SetLogo(c, c.Tx, in.Image)
		}, fresh),
		route("DELETE", "/api/v1/tenant/logo", "tenant:settings.write", "Remove the logo", func(c *Call, _ none) (none, error) {
			return none{}, tenant.SetLogo(c, c.Tx, nil)
		}, fresh),
		route("GET", "/api/v1/domains", "tenant:read", "Host names of the tenant", func(c *Call, _ none) (Page[tenant.Domain], error) {
			return all(tenant.Domains(c, c.Tx))
		}),
		route("POST", "/api/v1/domains", "tenant:settings.write", "Add a host name; publish the token in DNS, then verify", func(c *Call, in struct {
			Host string `json:"host"`
		}) (tenant.Domain, error) {
			return tenant.AddDomain(c, c.Tx, in.Host)
		}, fresh, created),
		route("POST", "/api/v1/domains/{host}/verify", "tenant:settings.write", "Look for the token in DNS", func(c *Call, in host) (none, error) {
			records, lookupErr := s.LookupTXT(c, "_wardreeve-challenge."+in.Host) // before the transaction: DNS can be slow
			return none{}, s.OAuth.DB.InTenant(c, c.Site.Tenant.ID, func(tx *db.Tx) error {
				return tenant.VerifyDomain(c, tx, in.Host, records, lookupErr)
			})
		}, noTx),
		route("DELETE", "/api/v1/domains/{host}", "tenant:settings.write", "Remove a host name; passkeys made there stop working", func(c *Call, in host) (none, error) {
			return none{}, tenant.RemoveDomain(c, c.Tx, in.Host)
		}, fresh),

		route("GET", "/api/v1/connections", "tenant:connections.read", "Identity providers", func(c *Call, _ none) (Page[ConnectionInfo], error) {
			cs, err := federation.List(c, c.Tx)
			out := make([]ConnectionInfo, len(cs))
			for i, x := range cs {
				out[i] = c.connection(x)
			}
			return all(out, err)
		}),
		route("POST", "/api/v1/connections", "tenant:connections.write", "Add an identity provider", func(c *Call, in ConnectionInput) (ConnectionInfo, error) {
			x, err := s.Fed.Save(c, c.Tx, federation.Connection{Slug: in.Slug, Kind: in.Kind, Name: in.Name, Settings: in.Settings, Enabled: in.Enabled}, in.Secret)
			return c.connection(x), err
		}, fresh, created),
		route("GET", "/api/v1/connections/{id}", "tenant:connections.read", "Read an identity provider", func(c *Call, in byID) (ConnectionInfo, error) {
			x, err := federation.Get(c, c.Tx, in.ID)
			return c.connection(x), err
		}),
		route("PATCH", "/api/v1/connections/{id}", "tenant:connections.write", "Change an identity provider", func(c *Call, in connectionPatch) (ConnectionInfo, error) {
			x, err := federation.Get(c, c.Tx, in.ID)
			if err != nil {
				return ConnectionInfo{}, err
			}
			n, err := in.Into(ConnectionInput{Slug: x.Slug, Kind: x.Kind, Name: x.Name, Settings: x.Settings, Enabled: x.Enabled})
			if err != nil {
				return ConnectionInfo{}, err
			}
			x, err = s.Fed.Save(c, c.Tx, federation.Connection{ID: in.ID, Slug: n.Slug, Kind: n.Kind, Name: n.Name, Settings: n.Settings, Enabled: n.Enabled}, n.Secret)
			return c.connection(x), err
		}, fresh),
		route("DELETE", "/api/v1/connections/{id}", "tenant:connections.write", "Remove an identity provider; accounts stay", func(c *Call, in byID) (none, error) {
			return none{}, federation.Delete(c, c.Tx, in.ID)
		}, fresh),
		route("POST", "/api/v1/connections/{id}/test", "tenant:connections.write", "Look a person up in an LDAP directory, without a password", func(c *Call, in struct {
			ID    uuid.UUID `path:"id"`
			Login string    `json:"login"`
		}) (*federation.Identity, error) {
			return s.Fed.Test(c, c.Site.Tenant.ID, in.ID, in.Login)
		}, noTx),

		route("GET", "/api/v1/keys", "tenant:keys.read", "Signing keys", func(c *Call, _ none) (Page[keys.Info], error) {
			return all(k.List(c, c.Tx))
		}),
		route("POST", "/api/v1/keys/rotate", "tenant:keys.write", "Switch to the next key of an algorithm; the old one still verifies", func(c *Call, in struct {
			Alg string `json:"alg"`
		}) (none, error) {
			if !slices.Contains(keys.Algorithms, in.Alg) {
				return none{}, bad("alg is one of %s", strings.Join(keys.Algorithms, ", "))
			}
			return none{}, k.Rotate(c, c.Tx, in.Alg)
		}, fresh),
		route("DELETE", "/api/v1/keys/{id}", "tenant:keys.write", "Withdraw a leaked key at once; tokens signed with it stop working", func(c *Call, in struct {
			ID string `path:"id"`
		}) (none, error) {
			return none{}, k.Revoke(c, c.Tx, in.ID)
		}, fresh),

		route("GET", "/api/v1/audit", "tenant:audit.read", "Audit events, newest first", func(c *Call, in struct {
			Type    string    `query:"type"` // prefix
			Actor   string    `query:"actor"`
			Target  string    `query:"target"`
			Since   time.Time `query:"since"`
			Until   time.Time `query:"until"`
			Request string    `query:"request"` // ID of a request, as in X-Request-Id and the server's log
			After   uuid.UUID `query:"after"`
			Limit   int       `query:"limit"`
		}) (AuditPage, error) {
			n := limited(in.Limit)
			rows, err := audit.List(c, c.Tx, audit.Filter{Type: in.Type, Actor: in.Actor, Target: in.Target, Since: in.Since, Until: in.Until, Request: in.Request, Before: in.After, Limit: n, Personal: true})
			if err != nil {
				return AuditPage{}, err
			}
			var refs []authz.Ref
			for _, r := range rows {
				for _, s := range []string{r.Actor, r.Target} {
					if typ, id, ok := strings.Cut(s, ":"); ok {
						refs = append(refs, authz.Ref{Type: typ, ID: id})
					}
				}
			}
			out := AuditPage{Page: page(rows, n, func(r audit.Row) string { return r.ID.String() })}
			out.Names, err = c.names(refs)
			return out, err
		}),
		route("GET", "/api/v1/audit/checkpoint", "tenant:audit.read", "The end of the sealed chain; keep it outside Wardreeve", func(c *Call, _ none) (audit.Checkpoint, error) {
			return audit.Head(c, c.Tx)
		}),
		route("POST", "/api/v1/audit/verify", "tenant:audit.read", "Check the whole chain, against an outside checkpoint if one is given", func(c *Call, in struct {
			Checkpoint *audit.Checkpoint `json:"checkpoint,omitempty"`
		}) (audit.Report, error) {
			return audit.Verify(c, c.Tx, in.Checkpoint)
		}),

		route("GET", "/api/v1/webhooks", "tenant:webhooks.write", "Webhooks", func(c *Call, _ none) (Page[Webhook], error) {
			return all(db.All[Webhook](c, c.Tx, webhookSQL+`ORDER BY w.created_at`, c.Tx.Tenant))
		}),
		route("POST", "/api/v1/webhooks", "tenant:webhooks.write", "Add a webhook; the secret is shown once", func(c *Call, in WebhookChange) (Webhook, error) {
			if err := c.checkWebhook(in); err != nil {
				return Webhook{}, err
			}
			id, plain := uuid.Must(uuid.NewV7()), secret.Token()
			sealed, err := s.Box.Seal(c, "webhook", c.Tx.Tenant, id.String(), []byte(plain))
			if err != nil {
				return Webhook{}, err
			}
			if _, err := c.Tx.Exec(c, `INSERT INTO webhooks (tenant_id, id, url, events, secret, enabled) VALUES ($1,$2,$3,$4,$5,$6)`, c.Tx.Tenant, id, in.URL, in.Events, sealed, in.Enabled); err != nil {
				return Webhook{}, err
			}
			w, err := db.One[Webhook](c, c.Tx, webhookSQL+`AND w.id = $2`, c.Tx.Tenant, id)
			w.Secret = ops.WebhookSecret(plain)
			if err != nil {
				return w, err
			}
			return w, audit.Record(c, c.Tx, audit.Event{Type: "webhook.created", Target: "webhook:" + id.String(), Data: map[string]any{"url": in.URL, "events": in.Events}})
		}, fresh, created),
		route("PUT", "/api/v1/webhooks/{id}", "tenant:webhooks.write", "Change a webhook", func(c *Call, in struct {
			ID uuid.UUID `path:"id"`
			WebhookChange
		}) (Webhook, error) {
			if err := c.checkWebhook(in.WebhookChange); err != nil {
				return Webhook{}, err
			}
			if _, err := c.Tx.Exec(c, `UPDATE webhooks SET url = $3, events = $4, enabled = $5 WHERE tenant_id = $1 AND id = $2`, c.Tx.Tenant, in.ID, in.URL, in.Events, in.Enabled); err != nil {
				return Webhook{}, err
			}
			w, err := db.One[Webhook](c, c.Tx, webhookSQL+`AND w.id = $2`, c.Tx.Tenant, in.ID)
			if err != nil {
				return w, err
			}
			return w, audit.Record(c, c.Tx, audit.Event{Type: "webhook.updated", Target: "webhook:" + in.ID.String(), Data: map[string]any{"url": in.URL, "events": in.Events, "enabled": in.Enabled}})
		}, fresh),
		route("DELETE", "/api/v1/webhooks/{id}", "tenant:webhooks.write", "Remove a webhook and what it has not received yet", func(c *Call, in byID) (none, error) {
			n, err := c.Tx.Exec(c, `DELETE FROM webhooks WHERE tenant_id = $1 AND id = $2`, c.Tx.Tenant, in.ID)
			if err != nil {
				return none{}, err
			}
			if n.RowsAffected() == 0 {
				return none{}, db.ErrNotFound
			}
			if _, err := c.Tx.Exec(c, `DELETE FROM outbox WHERE tenant_id = $1 AND kind = 'webhook' AND target = $2 AND done_at IS NULL`, c.Tx.Tenant, in.ID.String()); err != nil {
				return none{}, err
			}
			return none{}, audit.Record(c, c.Tx, audit.Event{Type: "webhook.deleted", Target: "webhook:" + in.ID.String()})
		}),
		route("GET", "/api/v1/deliveries", "tenant:webhooks.write", "Messages that were not delivered yet, or never", func(c *Call, _ none) (Page[Delivery], error) {
			return all(db.All[Delivery](c, c.Tx, `SELECT id, kind, target, attempts, next_at, error, created_at, done_at IS NOT NULL AS given_up FROM outbox
				WHERE tenant_id = $1 AND (done_at IS NULL OR error <> '') ORDER BY created_at DESC LIMIT 200`, c.Tx.Tenant))
		}),

		route("GET", "/api/v1/export", "tenant:export", "Everything about the tenant except secrets, one JSON object per line", func(c *Call, _ none) (stream, error) {
			if err := audit.Record(c, c.Tx, audit.Event{Type: "tenant.exported", Target: c.tenant().String()}); err != nil {
				return nil, err
			}
			ctx, id := c.Context, c.Site.Tenant.ID
			return func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/x-ndjson")
				w.Header().Set("Content-Disposition", `attachment; filename="tenant.ndjson"`)
				if err := ops.Export(ctx, s.OAuth.DB, id, w, false); err != nil {
					panic(http.ErrAbortHandler) // the reader sees a broken transfer, not a short file
				}
			}, nil
		}, fresh),

		route("GET", "/api/v1/tenants", "tenant:read", "All tenants, for the platform's administrators", func(c *Call, _ none) (Page[tenant.Tenant], error) {
			if err := c.systemTenant(); err != nil {
				return Page[tenant.Tenant]{}, err
			}
			return all(tenant.List(c, s.OAuth.DB))
		}, noTx),
		route("POST", "/api/v1/tenants", "tenant:settings.write", "Create a tenant and invite its owner", func(c *Call, in ops.NewTenant) (ops.CreatedTenant, error) {
			if err := c.systemTenant(); err != nil {
				return ops.CreatedTenant{}, err
			}
			return ops.CreateTenant(c, s.OAuth, s.SiteOf, in)
		}, noTx, fresh, created),
		route("PUT", "/api/v1/tenants/{id}/status", "tenant:settings.write", "Suspend or resume a tenant", func(c *Call, in struct {
			ID     uuid.UUID `path:"id"`
			Status string    `json:"status"`
		}) (none, error) {
			if err := c.systemTenant(); err != nil {
				return none{}, err
			}
			return none{}, tenant.SetStatus(c, s.OAuth.DB, in.ID, in.Status)
		}, noTx, fresh),
		route("PUT", "/api/v1/tenants/{id}/limits", "tenant:settings.write", "Limit what a tenant may use; 0 or absent means no limit", func(c *Call, in struct {
			ID uuid.UUID `path:"id"`
			tenant.Limits
		}) (none, error) {
			if err := c.systemTenant(); err != nil {
				return none{}, err
			}
			return none{}, tenant.SetLimits(c, s.OAuth.DB, in.ID, in.Limits)
		}, noTx, fresh),
	}
}

type host struct {
	Host string `path:"host"`
}

// Delivery is a message that has not arrived.
type Delivery struct {
	ID        uuid.UUID `json:"id"`
	Kind      string    `json:"kind"`
	Target    string    `json:"target"`
	Attempts  int       `json:"attempts"`
	NextAt    time.Time `json:"next_at"`
	Error     string    `json:"error"`
	CreatedAt time.Time `json:"created_at"`
	GivenUp   bool      `json:"given_up"`
}

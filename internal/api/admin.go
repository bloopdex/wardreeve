package api

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/mail"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/ops"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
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
	Logout   string `json:"logout_url,omitempty"`   // to register for messages that somebody signed out there (back-channel logout)
	Keys     string `json:"jwks_uri,omitempty"`     // to register at the provider if Wardreeve proves itself with a key
	Provider string `json:"provider"`               // its entry in the catalog
}

// Catalog lists the providers. Callback is the redirect address of a connection, for its short name.
type Catalog struct {
	Items    []federation.Offer `json:"items"`
	Callback string             `json:"callback_url"`
}

func (c *Call) connection(x federation.Connection) ConnectionInfo {
	out := ConnectionInfo{Connection: x, Provider: x.Provider()}
	if x.Kind != "ldap" {
		out.Callback = federation.CallbackURL(c.Site.Site, x.Slug)
	}
	if x.Kind == "oidc" {
		out.Logout = federation.LogoutURL(c.Site.Site, x.Slug)
		if x.Settings.Auth != "" {
			out.Keys = federation.KeysURL(c.Site.Site, x.Slug)
		}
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
		if cl, err := oauth.GetClient(c, c.Tx, id); errors.Is(err, db.ErrNotFound) || err == nil && (!cl.Enabled || cl.Settings.LoginURI == "" && cl.Settings.URI == "") {
			return bad("login.application must be an enabled client with client_uri or initiate_login_uri")
		} else if err != nil {
			return err
		}
	}
	if n := set.Administration.Networks; !slices.Equal(n, old.Administration.Networks) && !tenant.Inside(n, audit.Peer(c)) {
		return bad("administration.networks must contain your own address, %s: otherwise you would lock yourself out", audit.Peer(c))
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
			if err := c.Tx.BumpRevision(c); err != nil { // a new logo changes the settings as well
				return tenant.Tenant{}, err
			}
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
		route("GET", "/api/v1/mail-texts", "tenant:settings.write", "What the mails of the organization say, and what can stand in them. With language, what somebody who reads it gets", func(c *Call, in struct {
			Language string `query:"language"`
		}) (Page[mail.MailText], error) {
			return all(mail.Texts(c, c.Tx, in.Language))
		}),
		route("PUT", "/api/v1/mail-texts/{name}", "tenant:settings.write", "Write a mail in your own words", func(c *Call, in struct {
			Name     string `path:"name"`
			Language string `query:"language"`
			Subject  string `json:"subject"`
			Body     string `json:"body"`
		}) (none, error) {
			if in.Body == "" {
				return none{}, bad("body is missing; DELETE brings the usual text back")
			}
			return none{}, mail.SetText(c, c.Tx, in.Name, in.Language, in.Subject, in.Body)
		}, fresh),
		route("DELETE", "/api/v1/mail-texts/{name}", "tenant:settings.write", "Go back to the usual text of a mail", func(c *Call, in struct {
			Name     string `path:"name"`
			Language string `query:"language"`
		}) (none, error) {
			return none{}, mail.SetText(c, c.Tx, in.Name, in.Language, "", "")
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
		route("GET", "/api/v1/connections/catalog", "tenant:connections.read", "The providers that can be connected, what each needs, and how far it was tried", func(c *Call, _ none) (Catalog, error) {
			return Catalog{Items: federation.Offers, Callback: federation.CallbackURL(c.Site.Site, "{slug}")}, nil
		}),
		route("POST", "/api/v1/connections/check", "tenant:connections.write", "Try settings with the provider before they are saved. With id, the saved secret is used if none is given and the address is the same", func(c *Call, in struct {
			ID uuid.UUID `json:"id,omitempty"`
			ConnectionInput
		}) (Page[federation.Trial], error) {
			ts, err := s.Fed.Try(c, c.Site.Tenant.ID, federation.Connection{ID: in.ID, Slug: in.Slug, Kind: in.Kind, Name: in.Name, Settings: in.Settings}, in.Secret, federation.CallbackURL(c.Site.Site, in.Slug))
			return Page[federation.Trial]{Items: ts}, err
		}, noTx, fresh),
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
		route("DELETE", "/api/v1/connections/{id}/sessions", "tenant:settings.write", "Sign out everybody who came through a provider, and end the tokens from it. Switch the provider off first", func(c *Call, in byID) (none, error) {
			if _, err := federation.Get(c, c.Tx, in.ID); err != nil {
				return none{}, err
			}
			_, err := session.EndThrough(c, c.Tx, in.ID, c.keep())
			return none{}, err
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
			Type    string    `query:"type"`  // prefix
			Actor   string    `query:"actor"` // also api_token:ID or client:ID: what was done with it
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
				refs = append(refs, refsOf(r.Actor, r.Target)...)
			}
			out := AuditPage{Page: page(rows, n, func(r audit.Row) string { return r.ID.String() })}
			out.Names, err = c.names(refs, false)
			return out, err
		}),
		route("GET", "/api/v1/audit/checkpoint", "tenant:audit.read", "The end of the sealed chain; keep it outside Wardreeve", func(c *Call, _ none) (audit.Checkpoint, error) {
			return audit.Head(c, c.Tx)
		}),
		route("POST", "/api/v1/audit/verify", "tenant:audit.read", "Check the whole chain, against an outside checkpoint if one is given", func(c *Call, in struct {
			Checkpoint *audit.Checkpoint `json:"checkpoint,omitempty"`
		}) (audit.Report, error) {
			return audit.Verify(c, c.Tx, in.Checkpoint)
		}, snap), // what is sealed or removed meanwhile must not look like a gap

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
		route("GET", "/api/v1/webhooks/{id}", "tenant:webhooks.write", "Read a webhook, without its secret", func(c *Call, in byID) (Webhook, error) {
			return db.One[Webhook](c, c.Tx, webhookSQL+`AND w.id = $2`, c.Tx.Tenant, in.ID)
		}),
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
		route("DELETE", "/api/v1/webhooks/{id}", "tenant:webhooks.write", "Remove a webhook with its history and what it has not received yet", func(c *Call, in byID) (none, error) {
			n, err := c.Tx.Exec(c, `DELETE FROM webhooks WHERE tenant_id = $1 AND id = $2`, c.Tx.Tenant, in.ID)
			if err != nil {
				return none{}, err
			}
			if n.RowsAffected() == 0 {
				return none{}, db.ErrNotFound
			}
			if _, err := c.Tx.Exec(c, `DELETE FROM outbox WHERE tenant_id = $1 AND kind = 'webhook' AND target = $2`, c.Tx.Tenant, in.ID.String()); err != nil {
				return none{}, err
			}
			return none{}, audit.Record(c, c.Tx, audit.Event{Type: "webhook.deleted", Target: "webhook:" + in.ID.String()})
		}),
		route("GET", "/api/v1/events", "tenant:read", "Every type of event there is, with what a webhook gets for it", func(c *Call, _ none) (Page[audit.Kind], error) {
			return Page[audit.Kind]{Items: audit.Catalog()}, nil
		}),
		route("POST", "/api/v1/webhooks/{id}/secret", "tenant:webhooks.write", "Give a webhook a new secret, which is shown once. With overlap_minutes, messages are signed with the old one too for so long", func(c *Call, in struct {
			ID      uuid.UUID `path:"id"`
			Overlap int       `json:"overlap_minutes,omitempty"`
		}) (Webhook, error) {
			if in.Overlap < 0 || in.Overlap > 7*24*60 {
				return Webhook{}, bad("overlap_minutes is at most a week")
			}
			var kept []byte
			err := c.Tx.QueryRow(c, `SELECT secret FROM webhooks WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, c.Tx.Tenant, in.ID).Scan(&kept)
			if errors.Is(err, pgx.ErrNoRows) {
				return Webhook{}, db.ErrNotFound
			} else if err != nil {
				return Webhook{}, err
			}
			if kept, err = s.Box.Open(c, "webhook", c.Tx.Tenant, in.ID.String(), kept); err != nil {
				return Webhook{}, err
			}
			plain := secret.Token()
			sealed, err := s.Box.Seal(c, "webhook", c.Tx.Tenant, in.ID.String(), ops.NextWebhookSecret(kept, plain, time.Duration(in.Overlap)*time.Minute))
			if err != nil {
				return Webhook{}, err
			}
			if _, err := c.Tx.Exec(c, `UPDATE webhooks SET secret = $3 WHERE tenant_id = $1 AND id = $2`, c.Tx.Tenant, in.ID, sealed); err != nil {
				return Webhook{}, err
			}
			w, err := db.One[Webhook](c, c.Tx, webhookSQL+`AND w.id = $2`, c.Tx.Tenant, in.ID)
			if err != nil {
				return w, err
			}
			w.Secret = ops.WebhookSecret(plain)
			return w, audit.Record(c, c.Tx, audit.Event{Type: "webhook.secret_rotated", Target: "webhook:" + in.ID.String(), Data: map[string]any{"overlap_minutes": in.Overlap}})
		}, fresh),
		route("POST", "/api/v1/webhooks/{id}/test", "tenant:webhooks.write", "Send a message of the type webhook.test. The history of the webhook shows whether it arrived", func(c *Call, in byID) (Delivery, error) {
			w, err := db.One[Webhook](c, c.Tx, webhookSQL+`AND w.id = $2`, c.Tx.Tenant, in.ID)
			if err != nil {
				return Delivery{}, err
			}
			if !w.Enabled {
				return Delivery{}, bad("the webhook is switched off")
			}
			id := uuid.Must(uuid.NewV7())
			return db.One[Delivery](c, c.Tx, `INSERT INTO outbox (tenant_id, id, kind, target, payload) VALUES ($1,$2,'webhook',$3,
				jsonb_build_object('id', $2::uuid, 'type', 'webhook.test', 'actor', $4::text, 'target', 'webhook:' || $3::text, 'outcome', 'ok', 'data', '{}'::jsonb, 'at', now())) RETURNING `+deliveryColumns,
				c.Tx.Tenant, id, in.ID.String(), audit.Actor(c))
		}, created),
		route("GET", "/api/v1/webhooks/{id}/deliveries", "tenant:webhooks.write", "What a webhook was sent in the last 30 days, and what waits, newest first", func(c *Call, in struct {
			ID    uuid.UUID `path:"id"`
			State string    `query:"state"` // waiting, delivered or failed; empty: all
			Type  string    `query:"type"`  // of the event, a prefix
			After uuid.UUID `query:"after"`
			Limit int       `query:"limit"`
		}) (Page[Delivery], error) {
			n := limited(in.Limit)
			if in.After == uuid.Nil {
				in.After = uuid.Max
			}
			if _, err := db.One[Webhook](c, c.Tx, webhookSQL+`AND w.id = $2`, c.Tx.Tenant, in.ID); err != nil {
				return Page[Delivery]{}, err
			}
			if !slices.Contains([]string{"", "waiting", "delivered", "failed"}, in.State) {
				return Page[Delivery]{}, bad("state is waiting, delivered or failed")
			}
			rows, err := db.All[Delivery](c, c.Tx, `SELECT `+deliveryColumns+` FROM outbox WHERE tenant_id = $1 AND kind = 'webhook' AND target = $2 AND id < $3 AND starts_with(coalesce(payload->>'type', ''), $5)
				AND ($4 = '' OR $4 = CASE WHEN done_at IS NULL THEN 'waiting' WHEN error = '' THEN 'delivered' ELSE 'failed' END) ORDER BY id DESC LIMIT $6`, c.Tx.Tenant, in.ID.String(), in.After, in.State, in.Type, n)
			if rows == nil {
				rows = []Delivery{}
			}
			return page(rows, n, func(d Delivery) string { return d.ID.String() }), err
		}),
		route("POST", "/api/v1/deliveries/{id}/retry", "tenant:webhooks.write", "Send a message again, or now instead of later. Receivers see the same ID", func(c *Call, in byID) (Delivery, error) {
			return db.One[Delivery](c, c.Tx, `UPDATE outbox SET next_at = now(), attempts = CASE WHEN done_at IS NULL THEN attempts ELSE 0 END, done_at = NULL
				WHERE tenant_id = $1 AND id = $2 AND (done_at IS NULL OR kind = 'webhook' AND payload <> '{}') RETURNING `+deliveryColumns, c.Tx.Tenant, in.ID)
		}),
		route("GET", "/api/v1/deliveries", "tenant:webhooks.write", "Messages that were not delivered yet, or never, newest first", func(c *Call, in struct {
			After uuid.UUID `query:"after"`
			Limit int       `query:"limit"`
		}) (Page[Delivery], error) {
			n := limited(cmp.Or(in.Limit, 200))
			if in.After == uuid.Nil {
				in.After = uuid.Max
			}
			rows, err := db.All[Delivery](c, c.Tx, `SELECT `+deliveryColumns+` FROM outbox
				WHERE tenant_id = $1 AND (done_at IS NULL OR error <> '') AND id < $2 ORDER BY id DESC LIMIT $3`, c.Tx.Tenant, in.After, n)
			if rows == nil {
				rows = []Delivery{}
			}
			return page(rows, n, func(d Delivery) string { return d.ID.String() }), err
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
		route("PUT", "/api/v1/tenants/{id}/deletion", "tenant:settings.write", "Suspend a tenant now and delete it for good after some days. Send its short name as slug; days is 30 unless given, and at least 1", func(c *Call, in struct {
			ID   uuid.UUID `path:"id"`
			Slug string    `json:"slug"`
			Days *int      `json:"days,omitempty"`
		}) (tenant.Tenant, error) {
			if err := c.systemTenant(); err != nil {
				return tenant.Tenant{}, err
			}
			days := 30
			if in.Days != nil {
				days = *in.Days
			}
			if days < 1 || days > 365 {
				return tenant.Tenant{}, bad("days is between 1 and 365")
			}
			at := time.Now().AddDate(0, 0, days)
			return tenant.Delete(c, s.OAuth.DB, in.ID, in.Slug, &at)
		}, noTx, fresh),
		route("DELETE", "/api/v1/tenants/{id}/deletion", "tenant:settings.write", "Keep a tenant that was going to be deleted. It stays suspended until it is resumed", func(c *Call, in byID) (tenant.Tenant, error) {
			if err := c.systemTenant(); err != nil {
				return tenant.Tenant{}, err
			}
			return tenant.Delete(c, s.OAuth.DB, in.ID, "", nil)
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

// Delivery is a message to an address outside. What letters say is not in it.
type Delivery struct {
	ID        uuid.UUID       `json:"id"`
	Kind      string          `json:"kind"`
	Target    string          `json:"target"`
	Attempts  int             `json:"attempts"`
	NextAt    time.Time       `json:"next_at"`
	Error     string          `json:"error"` // of the last attempt
	CreatedAt time.Time       `json:"created_at"`
	DoneAt    *time.Time      `json:"done_at,omitempty"` // when it arrived or was given up
	GivenUp   bool            `json:"given_up"`
	Type      string          `json:"type,omitempty"`    // of the event, for webhooks
	Payload   json.RawMessage `json:"payload,omitempty"` // what a webhook gets
}

const deliveryColumns = `id, kind, target, attempts, next_at, error, created_at, done_at, done_at IS NOT NULL AND error <> '' AS given_up,
	CASE WHEN kind = 'webhook' THEN coalesce(payload->>'type', '') ELSE '' END AS type, CASE WHEN kind = 'webhook' AND payload <> '{}' THEN payload END AS payload`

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
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/ops"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/google/uuid"
)

// Overview is what an administrator sees first. Parts that need a permission the caller does not
// have are absent.
type Overview struct {
	People       *PeopleCount      `json:"people,omitempty"`
	Applications ApplicationsCount `json:"applications"`
	SignIns      []SignInDay       `json:"sign_ins,omitempty"`  // the last 14 days unless days says otherwise, in UTC, without gaps
	Methods      []Count           `json:"methods,omitempty"`   // how the sessions of the last 30 days, or of days, began
	Decisions    []DecisionDay     `json:"decisions,omitempty"` // as many days as sign_ins, from the decision log
	LogsPermits  bool              `json:"logs_permits"`        // otherwise Decisions holds refusals only
	Attention    []Notice          `json:"attention"`
}

type PeopleCount struct {
	Active    int `json:"active"`
	Invited   int `json:"invited"`
	Suspended int `json:"suspended"`
	Services  int `json:"services"`
	Groups    int `json:"groups"`
	Strong    int `json:"strong"` // active people with a passkey or an authenticator app
	Sessions  int `json:"sessions"`
}

type ApplicationsCount struct {
	Applications int `json:"applications"`
	Clients      int `json:"clients"`
	WithPolicy   int `json:"with_policy"`
	Builtin      int `json:"builtin"` // the application and client for the command line, which every tenant begins with
}

type SignInDay struct {
	Day       time.Time `json:"day"`
	Succeeded int       `json:"succeeded"`
	Failed    int       `json:"failed"`
}

type DecisionDay struct {
	Day           time.Time `json:"day"`
	Allow         int       `json:"allow"`
	Deny          int       `json:"deny"`
	Indeterminate int       `json:"indeterminate"`
}

type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Notice is something that needs a person.
type Notice struct {
	Kind  string `json:"kind"`
	Count int    `json:"count"`
}

// Status says how a tenant, and for the platform's administrators the server, is running.
type Status struct {
	Version    string        `json:"version"`
	Now        time.Time     `json:"now"`
	Revision   string        `json:"revision"` // of the authorization data
	Jobs       *time.Time    `json:"jobs_at"`  // when the background work was last done
	Backup     *Backup       `json:"backup"`   // the last one made with wardreeve backup
	Restored   *Restored     `json:"restored"` // until somebody confirms that it was gone through
	Queue      Queue         `json:"queue"`
	Audit      AuditStatus   `json:"audit"`
	Agents     []AgentStatus `json:"agents"`
	Deliveries []Count       `json:"deliveries"` // by kind, still to be sent
	Platform   *Platform     `json:"platform,omitempty"`
}

// AuditPage also names whom and what the events are about, as far as it still exists.
type AuditPage struct {
	Page[audit.Row]
	Names map[string]string `json:"names"` // of users and groups by ID, of everything else by "type:id"
}

type Backup struct {
	At    time.Time `json:"at"`
	Bytes int64     `json:"bytes"`
}

// Restored says that this installation comes from a backup, and what that brought back.
type Restored struct {
	At time.Time `json:"at"`
	ops.Comeback
}

type Queue struct {
	Waiting int        `json:"waiting"`
	Failing int        `json:"failing"`
	GivenUp int        `json:"given_up"`
	Oldest  *time.Time `json:"oldest"`
}

type AuditStatus struct {
	Events   int        `json:"unsealed"`
	Late     int        `json:"late"` // of these, the ones that have waited more than 15 minutes
	SealedAt *time.Time `json:"sealed_at"`
	Seals    int64      `json:"seals"`
}

type AgentStatus struct {
	Application string    `json:"application"`
	ClientID    string    `json:"client_id"`
	Instance    string    `json:"instance"`
	Version     string    `json:"version"`
	StartedAt   time.Time `json:"started_at"`
	SeenAt      time.Time `json:"seen_at"`
	Revision    string    `json:"revision"`
	State       string    `json:"state"` // current, behind or silent
}

// Platform is what one instance of the server knows about itself. Nothing in it is a secret.
type Platform struct {
	StartedAt    time.Time       `json:"started_at"`
	Go           string          `json:"go"`
	PostgreSQL   string          `json:"postgresql"`
	Schema       int             `json:"schema"`
	DatabaseMS   float64         `json:"database_ms"` // time for one question to the database
	DatabaseSize int64           `json:"database_bytes"`
	Connections  Connections     `json:"connections"`
	Tenants      int             `json:"tenants"`
	Dropped      int64           `json:"decisions_dropped"`
	Requests     []RequestStatus `json:"requests"`
	Configured   []Configured    `json:"configured"`
}

type Connections struct {
	Open int32 `json:"open"`
	Busy int32 `json:"busy"`
	Max  int32 `json:"max"`
}

// RequestStatus counts since the instance started.
type RequestStatus struct {
	Area   string  `json:"area"`
	Count  uint64  `json:"count"`
	Failed uint64  `json:"failed"` // answered with 500 or more
	MeanMS float64 `json:"mean_ms"`
	P95MS  float64 `json:"p95_ms"` // the upper end of the bucket it falls into
}

// Configured says whether something was set up, never to what.
type Configured struct {
	Name string `json:"name"`
	On   bool   `json:"on"`
}

// Simulation compares answers with those there would be.
type Simulation struct {
	Before []authz.Decision     `json:"before"`
	After  []authz.Decision     `json:"after"`
	Lost   []authz.SubjectEntry `json:"lost"`   // who could no longer do what "who" asks about; conditional: could only in some cases
	Gained []authz.SubjectEntry `json:"gained"` // and who could then; conditional: in some cases
	Whole  bool                 `json:"complete"`
}

type who struct {
	Action   string         `json:"action"`
	Resource authz.Resource `json:"resource"`
}

// SessionRow is a session with the name of its owner.
type SessionRow struct {
	session.Session
	Username string `json:"username"`
}

// TokenReport is what the server knows about a token. The token itself is not in it.
type TokenReport struct {
	Active bool          `json:"active"`
	Kind   string        `json:"kind"` // access_token or api_token
	Claims *oauth.Claims `json:"claims,omitempty"`
	Name   string        `json:"name,omitempty"`
	User   string        `json:"user_id,omitempty"`
	Scopes []string      `json:"scopes,omitempty"`
	Until  *time.Time    `json:"expires_at,omitempty"`
}

// has is can for parts of an answer: a permission that is missing hides the part.
func (c *Call) has(permission string) (bool, error) { return c.can(permission, c.tenant()) }

// overview counts over days, up to today. 0 keeps to what each number covers when nobody says: 14 days, and 30 for methods.
func (c *Call) overview(days int) (out Overview, err error) {
	if days < 0 || days > 90 {
		return out, bad("days has to be between 1 and 90")
	}
	t, sessions := c.Tx.Tenant, cmp.Or(days, 30)
	days = cmp.Or(days, 14)
	out.Attention = []Notice{}
	out.LogsPermits = c.Site.Tenant.Settings.Decisions.LogPermits
	rights := map[string]bool{}
	for _, p := range []string{"tenant:users.read", "tenant:audit.read", "tenant:access.read", "tenant:webhooks.write", "tenant:connections.read"} {
		if rights[p], err = c.has(p); err != nil {
			return out, err
		}
	}
	if out.Applications, err = db.One[ApplicationsCount](c, c.Tx, `SELECT (SELECT count(*) FROM applications WHERE tenant_id = $1)::int AS applications,
		(SELECT count(*) FROM clients WHERE tenant_id = $1 AND enabled)::int AS clients,
		(SELECT count(*) FROM applications WHERE tenant_id = $1 AND active_version IS NOT NULL)::int AS with_policy,
		(SELECT count(*) FROM clients WHERE tenant_id = $1 AND id = $2)::int AS builtin`, t, ops.CLIClient); err != nil {
		return out, err
	}
	notices := []string{}
	if rights["tenant:users.read"] {
		p, err := db.One[PeopleCount](c, c.Tx, `SELECT count(*) FILTER (WHERE kind = 'human' AND `+db.Live+`)::int AS active,
			count(*) FILTER (WHERE kind = 'human' AND status = 'invited')::int AS invited, count(*) FILTER (WHERE kind = 'human' AND status = 'suspended')::int AS suspended,
			count(*) FILTER (WHERE kind = 'service')::int AS services, (SELECT count(*) FROM groups WHERE tenant_id = $1)::int AS groups,
			count(*) FILTER (WHERE kind = 'human' AND `+db.Live+` AND (EXISTS (SELECT 1 FROM passkeys k WHERE k.tenant_id = u.tenant_id AND k.user_id = u.id)
				OR EXISTS (SELECT 1 FROM totps o WHERE o.tenant_id = u.tenant_id AND o.user_id = u.id AND o.confirmed_at IS NOT NULL)))::int AS strong,
			`+session.Count+`::int AS sessions
			FROM users u WHERE tenant_id = $1`, t)
		if err != nil {
			return out, err
		}
		out.People = &p
		notices = append(notices, `SELECT 'single_owner' AS kind, 1 AS count WHERE (SELECT count(*) FROM tuples x JOIN users u ON u.tenant_id = x.tenant_id AND u.id::text = x.subject_id
				WHERE x.tenant_id = $1 AND x.object_type = 'tenant' AND x.relation = 'role.owner' AND x.subject_type = 'user' AND u.status = 'active' AND u.valid_until IS NULL) = 1
				AND NOT EXISTS (SELECT 1 FROM tuples WHERE tenant_id = $1 AND object_type = 'tenant' AND relation = 'role.owner' AND subject_type = 'group')`,
			`SELECT 'tokens_expiring', count(*)::int FROM api_tokens WHERE tenant_id = $1 AND revoked_at IS NULL AND expires_at BETWEEN now() AND now() + interval '14 days'`)
	}
	if rights["tenant:audit.read"] {
		if out.SignIns, err = db.All[SignInDay](c, c.Tx, `WITH e AS (SELECT date_trunc('day', at, 'UTC') AS day, count(*) FILTER (WHERE type = 'login.succeeded')::int AS succeeded, count(*) FILTER (WHERE type = 'login.failed')::int AS failed
				FROM audit_events WHERE tenant_id = $1 AND type IN ('login.succeeded', 'login.failed') AND at >= date_trunc('day', now(), 'UTC') - make_interval(days => $2 - 1) GROUP BY 1)
			SELECT d AS day, coalesce(succeeded, 0) AS succeeded, coalesce(failed, 0) AS failed
			FROM generate_series(date_trunc('day', now(), 'UTC') - make_interval(days => $2 - 1), now(), interval '1 day') d LEFT JOIN e ON e.day = d ORDER BY d`, t, days); err != nil {
			return out, err
		}
		if out.Methods, err = db.All[Count](c, c.Tx, `SELECT m AS name, sum(n)::int AS count FROM (SELECT amr, count(*) AS n FROM sessions
			WHERE tenant_id = $1 AND created_at > now() - make_interval(days => $2) GROUP BY amr) x, unnest(amr) m GROUP BY m ORDER BY sum(n) DESC, m`, t, sessions); err != nil {
			return out, err
		}
		notices = append(notices, `SELECT 'audit_unsealed', count(*)::int FROM audit_events WHERE tenant_id = $1 AND seal IS NULL AND at < now() - interval '15 minutes'`,
			`SELECT 'clone_warning', count(*)::int FROM audit_events WHERE tenant_id = $1 AND type = 'credential.passkey_clone_warning' AND at > now() - interval '7 days'`)
	}
	if rights["tenant:access.read"] {
		if out.Decisions, err = db.All[DecisionDay](c, c.Tx, `WITH l AS (SELECT date_trunc('day', at, 'UTC') AS day, count(*) FILTER (WHERE result = 'allow')::int AS allow, count(*) FILTER (WHERE result = 'deny')::int AS deny,
				count(*) FILTER (WHERE result = 'indeterminate')::int AS indeterminate
				FROM decision_log WHERE tenant_id = $1 AND strpos(split_part(object, ':', 1), '.') > 0 AND at >= date_trunc('day', now(), 'UTC') - make_interval(days => $2 - 1) GROUP BY 1)
			SELECT d AS day, coalesce(allow, 0) AS allow, coalesce(deny, 0) AS deny, coalesce(indeterminate, 0) AS indeterminate
			FROM generate_series(date_trunc('day', now(), 'UTC') - make_interval(days => $2 - 1), now(), interval '1 day') d LEFT JOIN l ON l.day = d ORDER BY d`, t, days); err != nil {
			return out, err
		}
		notices = append(notices, `SELECT 'requests_pending', count(*)::int FROM access_requests WHERE tenant_id = $1 AND state = 'pending' AND expires_at > now()`,
			`SELECT 'emergencies_unchecked', count(*)::int FROM access_requests WHERE tenant_id = $1 AND kind = 'emergency' AND reviewed_at IS NULL`,
			`SELECT 'reviews_overdue', count(*)::int FROM reviews WHERE tenant_id = $1 AND closed_at IS NULL AND due_at < now()`)
	}
	if rights["tenant:connections.read"] {
		notices = append(notices, `SELECT 'secrets_expiring', count(*)::int FROM connections WHERE tenant_id = $1 AND enabled AND secret IS NOT NULL AND (settings->>'secret_expires_on')::date <= current_date + 30`)
	}
	if rights["tenant:webhooks.write"] {
		notices = append(notices, `SELECT 'deliveries_failing', count(*)::int FROM outbox WHERE tenant_id = $1 AND error <> '' AND (done_at IS NULL AND attempts > 1 OR done_at > now() - interval '7 days')`)
	}
	notices = append(notices, `SELECT 'agents_silent' AS kind, count(*)::int AS count FROM agents WHERE tenant_id = $1 AND seen_at < now() - interval '2 minutes'`,
		`SELECT 'applications_without_policy', count(*)::int FROM applications a WHERE tenant_id = $1 AND active_version IS NULL AND EXISTS (SELECT FROM clients c WHERE c.tenant_id = a.tenant_id AND c.app_id = a.id AND c.settings->'scopes' ? 'authz.check')`,
		`SELECT 'restored', count(*)::int FROM marks WHERE tenant_id = $1 AND name = 'restored'`,
		`SELECT 'policies_in_review', count(*)::int FROM policy_versions WHERE tenant_id = $1 AND state = 'review'`,
		`SELECT 'domains_unverified', count(*)::int FROM tenant_domains WHERE tenant_id = $1 AND verified_at IS NULL`)
	out.Attention, err = db.All[Notice](c, c.Tx, `SELECT kind, count FROM (`+strings.Join(notices, " UNION ALL ")+`) x WHERE count > 0`, t)
	if out.Attention == nil {
		out.Attention = []Notice{}
	}
	return out, err
}

func (c *Call) status() (out Status, err error) {
	t := c.Tx.Tenant
	out.Version, out.Now, out.Agents, out.Deliveries = c.Version, time.Now().UTC(), []AgentStatus{}, []Count{}
	if out.Revision, err = authz.Revisions(c, c.Tx); err != nil {
		return out, err
	}
	marks, err := db.All[struct {
		Name string
		At   time.Time
		Data json.RawMessage
	}](c, c.Tx, `SELECT name, at, data FROM marks WHERE tenant_id = $1 AND name NOT LIKE 'expiring:%'`, t)
	if err != nil {
		return out, err
	}
	for _, m := range marks {
		switch m.Name {
		case "jobs":
			out.Jobs = &m.At
		case "backup":
			var d struct{ Bytes int64 }
			err = json.Unmarshal(m.Data, &d)
			out.Backup = &Backup{m.At, d.Bytes}
		case "restored":
			out.Restored = &Restored{At: m.At}
			err = json.Unmarshal(m.Data, &out.Restored.Comeback)
		}
		if err != nil {
			return out, err
		}
	}
	if out.Queue, err = db.One[Queue](c, c.Tx, `SELECT count(*) FILTER (WHERE done_at IS NULL)::int AS waiting, count(*) FILTER (WHERE done_at IS NULL AND attempts > 1)::int AS failing,
		count(*) FILTER (WHERE done_at IS NOT NULL AND error <> '')::int AS given_up, min(created_at) FILTER (WHERE done_at IS NULL) AS oldest FROM outbox WHERE tenant_id = $1 AND (done_at IS NULL OR error <> '')`, t); err != nil {
		return out, err
	}
	if out.Deliveries, err = db.All[Count](c, c.Tx, `SELECT kind AS name, count(*)::int AS count FROM outbox WHERE tenant_id = $1 AND done_at IS NULL GROUP BY kind ORDER BY kind`, t); err != nil {
		return out, err
	}
	if out.Audit, err = db.One[AuditStatus](c, c.Tx, `SELECT (SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND seal IS NULL)::int AS events, (SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND seal IS NULL AND at < now() - interval '15 minutes')::int AS late, max(at) AS sealed_at, coalesce(max(n), 0) AS seals FROM audit_seals WHERE tenant_id = $1`, t); err != nil {
		return out, err
	}
	if out.Agents, err = db.All[AgentStatus](c, c.Tx, `SELECT a.slug AS application, g.client_id, g.instance, g.version, g.started_at, g.seen_at, g.revision,
		CASE WHEN g.seen_at < now() - interval '2 minutes' THEN 'silent' WHEN g.revision = $2 THEN 'current' ELSE 'behind' END AS state
		FROM agents g JOIN clients k ON k.tenant_id = g.tenant_id AND k.id = g.client_id JOIN applications a ON a.tenant_id = k.tenant_id AND a.id = k.app_id
		WHERE g.tenant_id = $1 ORDER BY g.seen_at DESC LIMIT 200`, t, out.Revision); err != nil {
		return out, err
	}
	if c.Site.Tenant.Slug == tenant.System && c.Platform != nil {
		p, err := c.Platform(c)
		if err != nil {
			return out, err
		}
		out.Platform = &p
	}
	return out, nil
}

// mayKnow checks that the caller may see the relationships that a simulation changes.
func (c *Call) mayKnow(ts []authz.Tuple) error {
	seen := map[string]bool{}
	for _, t := range ts {
		slug, _, owned := strings.Cut(t.Object.Type, ".")
		if seen[slug] {
			continue
		}
		seen[slug] = true
		if !owned {
			if err := c.may("tenant:access.read", c.tenant()); err != nil {
				return err
			}
			continue
		}
		app, err := findApp(c, c.Tx, slug)
		if errors.Is(err, db.ErrNotFound) {
			return errType{t.Object.Type}
		} else if err != nil {
			return err
		}
		if err := c.may("application:relations.read", authz.Ref{Type: "application", ID: app.ID.String()}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) insight() []Route {
	return []Route{
		route("GET", "/api/v1/overview", "tenant:read", "What an administrator should know at a glance. Parts that need another permission are absent", func(c *Call, in struct {
			Days int `query:"days"` // how far sign-ins, methods and decisions go back
		}) (Overview, error) {
			return c.overview(in.Days)
		}),
		route("GET", "/api/v1/status", "tenant:read", "Background work, deliveries, audit seals and agents; for the platform's administrators the server too", func(c *Call, _ none) (Status, error) {
			return c.status()
		}),
		route("DELETE", "/api/v1/status/restored", "tenant:settings.write", "Confirm that what a restored backup brought back was gone through", func(c *Call, _ none) (none, error) {
			n, err := c.Tx.Exec(c, `DELETE FROM marks WHERE tenant_id = $1 AND name = 'restored'`, c.Tx.Tenant)
			if err != nil {
				return none{}, err
			}
			if n.RowsAffected() == 0 {
				return none{}, db.ErrNotFound
			}
			return none{}, audit.Record(c, c.Tx, audit.Event{Type: "tenant.restore_checked", Target: c.tenant().String()})
		}, fresh),
		route("GET", "/api/v1/sessions", "tenant:users.read", "Everybody's current sessions, those used last first", func(c *Call, in struct {
			After string `query:"after"`
			Limit int    `query:"limit"`
		}) (Page[SessionRow], error) {
			n := limited(in.Limit)
			before, err := time.Parse(time.RFC3339Nano, in.After)
			if in.After == "" {
				before = time.Now().Add(time.Hour)
			} else if err != nil {
				return Page[SessionRow]{}, bad("after must be the value of next")
			}
			rows, err := db.All[SessionRow](c, c.Tx, `SELECT `+session.Columns+`, u.username FROM sessions s JOIN users u ON u.tenant_id = s.tenant_id AND u.id = s.user_id
				WHERE s.tenant_id = $1 AND s.last_seen_at < $2 AND `+session.Valid+` ORDER BY s.last_seen_at DESC LIMIT $3`, c.Tx.Tenant, before, n)
			if rows == nil {
				rows = []SessionRow{}
			}
			return page(rows, n, func(r SessionRow) string { return r.LastSeenAt.UTC().Format(time.RFC3339Nano) }), err
		}),
		route("DELETE", "/api/v1/sessions", "tenant:settings.write", "Sign out everybody except yourself, here and in applications, and end their tokens", func(c *Call, in struct {
			APITokens bool `query:"api_tokens"` // also every API token, those of service accounts and your own too
		}) (none, error) {
			_, err := session.EndEverybody(c, c.Tx, c.keep(), in.APITokens)
			return none{}, err
		}, fresh),
		route("POST", "/api/v1/tokens/inspect", "tenant:users.read", "What a token of this tenant is good for, and whether it still counts. The token is not logged", func(c *Call, in struct {
			Token string `json:"token"`
		}) (TokenReport, error) {
			if strings.HasPrefix(in.Token, "agt_") {
				ts, err := db.All[struct {
					Name      string
					UserID    uuid.UUID
					Scopes    []string
					ExpiresAt time.Time
					Live      bool
				}](c, c.Tx, `SELECT t.name, t.user_id, t.scopes, t.expires_at, t.revoked_at IS NULL AND t.expires_at > now() AND `+db.Live+` AS live
					FROM api_tokens t JOIN users u ON u.tenant_id = t.tenant_id AND u.id = t.user_id WHERE t.tenant_id = $1 AND t.hash = $2`, c.Tx.Tenant, secret.Hash(in.Token))
				if err != nil || len(ts) == 0 {
					return TokenReport{Kind: "api_token"}, err
				}
				return TokenReport{Active: ts[0].Live, Kind: "api_token", Name: ts[0].Name, User: ts[0].UserID.String(), Scopes: ts[0].Scopes, Until: &ts[0].ExpiresAt}, nil
			}
			out := TokenReport{Kind: "access_token"}
			claims, err := s.OAuth.Inspect(c, c.Tx, c.Site, in.Token)
			if errors.Is(err, oauth.ErrToken) {
				return out, nil
			} else if err != nil {
				return out, err
			}
			until := time.Unix(claims.Expires, 0).UTC()
			out.Active, out.Claims, out.User, out.Scopes, out.Until = true, &claims, claims.Subject, strings.Fields(claims.Scope), &until
			return out, nil
		}),
		route("GET", "/api/v1/audit/export", "tenant:audit.read", "Matching audit events, oldest last, one JSON object per line", func(c *Call, in struct {
			Type    string    `query:"type"`
			Actor   string    `query:"actor"`
			Target  string    `query:"target"`
			Since   time.Time `query:"since"`
			Until   time.Time `query:"until"`
			Request string    `query:"request"`
		}) (stream, error) {
			if err := audit.Record(c, c.Tx, audit.Event{Type: "audit.exported", Target: c.tenant().String(), Data: map[string]any{"type": in.Type, "actor": in.Actor, "target": in.Target, "request": in.Request}}); err != nil {
				return nil, err
			}
			ctx, id := c.Context, c.Site.Tenant.ID
			return func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/x-ndjson")
				w.Header().Set("Content-Disposition", `attachment; filename="audit.ndjson"`)
				enc := json.NewEncoder(w)
				enc.SetEscapeHTML(false)
				f := audit.Filter{Type: in.Type, Actor: in.Actor, Target: in.Target, Since: in.Since, Until: in.Until, Request: in.Request, Limit: 1000, Personal: true}
				for {
					var rows []audit.Row
					if err := s.OAuth.DB.InTenant(ctx, id, func(tx *db.Tx) (err error) { rows, err = audit.List(ctx, tx, f); return err }); err != nil {
						panic(http.ErrAbortHandler) // the reader sees a broken transfer, not a short file
					}
					for _, r := range rows {
						if enc.Encode(r) != nil {
							return // the reader went away
						}
					}
					if len(rows) < f.Limit {
						return
					}
					f.Before = rows[len(rows)-1].ID
				}
			}, nil
		}, fresh),
		route("POST", "/api/v1/simulate", "body", "How answers would change if relationships, roles, attributes or the policies were different. Nothing is changed and nothing is logged", func(c *Call, in struct {
			Requests []Question `json:"requests"`
			Instead  []Question `json:"instead,omitempty"` // the same questions with other attributes or context, for the answers afterwards
			authz.Supposed
			Versions map[string]int `json:"versions,omitempty"` // by short name of the application
			Who      *who           `json:"who,omitempty"`      // also compare who may do this to an object
		}) (out Simulation, err error) {
			out = Simulation{Before: []authz.Decision{}, After: []authz.Decision{}, Lost: []authz.SubjectEntry{}, Gained: []authz.SubjectEntry{}, Whole: true}
			if len(in.Requests) > maxQuestions || len(in.Remove)+len(in.Add)+len(in.Roles)+len(in.People) > 100 || len(in.Instead) > 0 && len(in.Instead) != len(in.Requests) || len(in.Requests) == 0 && in.Who == nil {
				return out, bad("ask between 1 and %d questions, about at most 100 changes", maxQuestions)
			}
			if in.Who != nil && len(in.Versions) > 0 {
				return out, bad("who can be asked about relationships, not about versions")
			}
			apps := map[string]authz.App{}
			read := func(qs []Question) ([]authz.Request, error) {
				reqs := make([]authz.Request, len(qs))
				for i, q := range qs {
					q.Explain = true // which also asks for the right to see explanations
					var err error
					if reqs[i], err = c.ask(q, apps); err != nil {
						return nil, err
					}
				}
				return reqs, nil
			}
			reqs, err := read(in.Requests)
			if err != nil {
				return out, err
			}
			then := reqs
			if len(in.Instead) > 0 {
				if then, err = read(in.Instead); err != nil {
					return out, err
				}
			}
			if len(in.Roles) > 0 {
				if err := c.may("tenant:read", c.tenant()); err != nil {
					return out, err
				}
			}
			if len(in.People) > 0 {
				if err := c.may("tenant:users.read", c.tenant()); err != nil {
					return out, err
				}
			}
			if err := c.mayKnow(append(append([]authz.Tuple{}, in.Remove...), in.Add...)); err != nil {
				return out, err
			}
			sets := map[string]*authz.Set{}
			for slug, n := range in.Versions {
				if c.App, err = findApp(c, c.Tx, slug); err != nil {
					return out, err
				}
				if err := c.may("application:read", authz.Ref{Type: "application", ID: c.App.ID.String()}); err != nil {
					return out, err
				}
				if sets[slug], err = c.compiled(n); err != nil {
					return out, err
				}
			}
			e := s.OAuth.Authz
			look := func(tx *db.Tx, reqs []authz.Request, opt authz.Options) (ds []authz.Decision, users map[string]authz.SubjectEntry, whole bool, err error) {
				if len(reqs) > 0 {
					if ds, err = e.CheckTx(c, tx, reqs, opt); err != nil {
						return nil, nil, false, err
					}
				}
				if in.Who == nil {
					return ds, nil, true, nil
				}
				l, err := e.ListSubjects(c, tx, authz.Request{Principal: "*", Action: in.Who.Action, Resource: in.Who.Resource}, 500, true)
				users = map[string]authz.SubjectEntry{}
				for _, u := range l.Users {
					users[u.ID] = u
				}
				return ds, users, l.Complete, err
			}
			if in.Who != nil {
				if _, err := c.ask(Question{Principal: "*", Action: in.Who.Action, Resource: in.Who.Resource, Explain: true}, apps); err != nil {
					return out, err
				}
			}
			before, had, whole, err := look(c.Tx, reqs, authz.Options{})
			if err != nil {
				return out, err
			}
			out.Before = append(out.Before, before...)
			err = e.Suppose(c, c.Tx, in.Supposed, func(tx *db.Tx) error {
				after, have, w, err := look(tx, then, authz.Options{Sets: sets})
				if err != nil {
					return err
				}
				out.After, out.Whole = append(out.After, after...), whole && w
				for id, u := range had {
					if now, ok := have[id]; !ok || now.Conditional && !u.Conditional {
						u.Conditional = ok
						out.Lost = append(out.Lost, u)
					}
				}
				for id, u := range have {
					if then, ok := had[id]; !ok || then.Conditional && !u.Conditional {
						out.Gained = append(out.Gained, u)
					}
				}
				return nil
			})
			byName := func(a, b authz.SubjectEntry) int { return strings.Compare(a.Username, b.Username) }
			slices.SortFunc(out.Lost, byName)
			slices.SortFunc(out.Gained, byName)
			return out, err
		}, snap),
	}
}

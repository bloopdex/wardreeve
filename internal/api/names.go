package api

import (
	"errors"
	"slices"
	"strings"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/oauth"
)

// Object is something of an application that people can pick by its name.
type Object struct {
	Type string `json:"type"` // without the application's short name
	ID   string `json:"id"`
	Name string `json:"name"` // empty: the application did not say
}

// Names are readable names. Those of people and groups are under their ID, everything else under
// "type:id". What was deleted, or what the caller may not see, is absent.
type Names struct {
	Names map[string]string `json:"names"`
}

// named says where names are, and which permission lets somebody see them.
var named = map[string]struct{ need, sql string }{
	"user":        {"tenant:users.read", `SELECT id::text, CASE WHEN kind = 'service' AND name <> '' THEN name ELSE username END FROM users WHERE tenant_id = $1 AND id = ANY($2::uuid[])`},
	"group":       {"tenant:groups.read", `SELECT id::text, name FROM groups WHERE tenant_id = $1 AND id = ANY($2::uuid[])`},
	"tenant":      {"tenant:read", `SELECT id::text, name FROM tenants WHERE id = $1 AND id = ANY($2::uuid[])`},
	"application": {"tenant:read", `SELECT id::text, name FROM applications WHERE tenant_id = $1 AND id = ANY($2::uuid[])`},
	"client":      {"tenant:read", `SELECT id, settings->>'client_name' FROM clients WHERE tenant_id = $1 AND id = ANY($2)`},
	"role":        {"tenant:read", `SELECT name, coalesce(nullif(settings->>'title', ''), name) FROM roles WHERE tenant_id = $1 AND name = ANY($2)`},
	"connection":  {"tenant:connections.read", `SELECT id::text, name FROM connections WHERE tenant_id = $1 AND id = ANY($2::uuid[])`},
	"api_token":   {"tenant:users.read", `SELECT id::text, name FROM api_tokens WHERE tenant_id = $1 AND id = ANY($2::uuid[])`},
	"webhook":     {"tenant:webhooks.write", `SELECT id::text, url FROM webhooks WHERE tenant_id = $1 AND id = ANY($2::uuid[])`},
	"review":      {"tenant:access.read", `SELECT id::text, name FROM reviews WHERE tenant_id = $1 AND id = ANY($2::uuid[])`},
	"sod_rule":    {"tenant:access.read", `SELECT id::text, name FROM sod_rules WHERE tenant_id = $1 AND id = ANY($2::uuid[])`},
}

// names finds readable names. With known, the caller has already been found to be allowed to see
// what they are about.
func (c *Call) names(refs []authz.Ref, known bool) (map[string]string, error) {
	ids := map[string][]string{}
	for _, r := range refs {
		if !slices.Contains(ids[r.Type], r.ID) {
			ids[r.Type] = append(ids[r.Type], r.ID)
		}
	}
	out, allowed := map[string]string{}, map[string]bool{}
	may := func(need string, on authz.Ref) (bool, error) {
		if known {
			return true, nil
		}
		key := need + on.String()
		if _, asked := allowed[key]; !asked {
			ok, err := c.can(need, on)
			if err != nil && !errors.As(err, new(Problem)) { // a second factor is missing: not yet
				return false, err
			}
			allowed[key] = ok
		}
		return allowed[key], nil
	}
	for typ, list := range ids {
		sql, prefix := "", typ+":"
		if slug, _, owned := strings.Cut(typ, "."); owned {
			app, err := findApp(c, c.Tx, slug)
			if errors.Is(err, db.ErrNotFound) {
				continue
			} else if err != nil {
				return nil, err
			}
			if ok, err := may("application:relations.read", authz.Ref{Type: "application", ID: app.ID.String()}); err != nil {
				return nil, err
			} else if ok {
				sql = `SELECT object_id, name FROM object_names WHERE tenant_id = $1 AND object_id = ANY($2) AND object_type = $3`
			}
		} else if n, is := named[typ]; is {
			if typ == "user" || typ == "group" {
				prefix = ""
			}
			ok, err := may(n.need, c.tenant())
			if err != nil {
				return nil, err
			}
			if !ok && typ == "user" && slices.Contains(list, c.Caller.User.String()) {
				list, ok = []string{c.Caller.User.String()}, true
			}
			if ok {
				sql = n.sql
			}
		}
		if sql == "" {
			continue
		}
		args := []any{c.Tx.Tenant, list}
		if strings.Contains(sql, "::uuid[]") {
			args[1] = db.UUIDs(list)
		}
		if prefix != "" && strings.Contains(typ, ".") {
			args = append(args, typ)
		}
		rows, err := c.Tx.Query(c, sql, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			var name *string
			if err := rows.Scan(&id, &name); err != nil {
				rows.Close()
				return nil, err
			}
			if name != nil && *name != "" {
				out[prefix+id] = *name
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Server) naming() []Route {
	return []Route{
		route("POST", "/api/v1/names", "", "Readable names of people, groups, applications, clients, objects of applications and so on. What you may not see is absent", func(c *Call, in struct {
			Refs []authz.Ref `json:"refs"`
		}) (Names, error) {
			if len(in.Refs) > 1000 {
				return Names{}, bad("at most 1000 names at a time")
			}
			n, err := c.names(in.Refs, false)
			return Names{n}, err
		}),
		route("GET", "/api/v1/applications/{app}/objects", "body", "Search the objects of an application by name", func(c *Call, in struct {
			App   string `path:"app"`
			Q     string `query:"q"`     // part of the name, or the beginning of the ID
			Type  string `query:"type"`  // without the application's name; empty: all
			After string `query:"after"` // next, for objects that have a name
			Limit int    `query:"limit"`
		}) (Page[Object], error) {
			if err := c.appRight(oauth.ScopeWrite, "application:relations.read", c.App); err != nil {
				return Page[Object]{}, err
			}
			n := limited(in.Limit)
			rows, err := db.All[struct{ Type, ID, Name, Key string }](c, c.Tx, `SELECT * FROM (SELECT split_part(object_type, '.', 2) AS type, object_id AS id, name, lower(name) || chr(1) || object_type || chr(1) || object_id AS key
				FROM object_names WHERE tenant_id = $1 AND split_part(object_type, '.', 1) = $2 AND ($3 = '' OR object_type = $2 || '.' || $3) AND ($4 = '' OR strpos(lower(name), lower($4)) > 0 OR starts_with(object_id, $4))) x
				WHERE key COLLATE "C" > $5 ORDER BY key COLLATE "C" LIMIT $6`, c.Tx.Tenant, c.App.Slug, in.Type, in.Q, in.After, n)
			if err != nil {
				return Page[Object]{}, err
			}
			out := Page[Object]{Items: []Object{}}
			for _, r := range rows {
				out.Items = append(out.Items, Object{r.Type, r.ID, r.Name})
			}
			if len(rows) == n {
				out.Next = rows[n-1].Key
				return out, nil
			}
			// Then those that are only known from relationships. shortcut: no further pages of these; an
			// application with many objects says their names.
			more, err := db.All[Object](c, c.Tx, `SELECT DISTINCT split_part(object_type, '.', 2) AS type, object_id AS id, '' AS name FROM tuples t
				WHERE tenant_id = $1 AND starts_with(object_type, $2 || '.') AND ($3 = '' OR object_type = $2 || '.' || $3) AND starts_with(object_id, $4)
				AND NOT EXISTS (SELECT 1 FROM object_names o WHERE o.tenant_id = t.tenant_id AND o.object_type = t.object_type AND o.object_id = t.object_id) ORDER BY 1, 2 LIMIT $5`,
				c.Tx.Tenant, c.App.Slug, in.Type, in.Q, n-len(rows))
			out.Items = append(out.Items, more...)
			return out, err
		}, scope(oauth.ScopeWrite)),
		route("PUT", "/api/v1/applications/{app}/objects", "body", "Say what objects are called, so that people can find and recognize them. An empty name forgets it", func(c *Call, in struct {
			App     string   `path:"app"`
			Objects []Object `json:"objects"`
		}) (none, error) {
			if err := c.appRight(oauth.ScopeWrite, "application:relations.write", c.App); err != nil {
				return none{}, err
			}
			if len(in.Objects) == 0 || len(in.Objects) > 1000 {
				return none{}, bad("name between 1 and 1000 objects at a time")
			}
			for _, o := range in.Objects {
				ref, err := authz.ParseRef(c.App.Slug + "." + o.Type + ":" + o.ID)
				if err != nil {
					return none{}, bad("%v", err)
				}
				if o.Name = strings.TrimSpace(o.Name); len(o.Name) > 200 || strings.ContainsFunc(o.Name, func(r rune) bool { return r < ' ' || r == 0x7f }) {
					return none{}, bad("a name has at most 200 bytes and no control characters")
				}
				sql, args := `DELETE FROM object_names WHERE tenant_id = $1 AND object_type = $2 AND object_id = $3`, []any{c.Tx.Tenant, ref.Type, ref.ID}
				if o.Name != "" {
					sql, args = `INSERT INTO object_names (tenant_id, object_type, object_id, name) VALUES ($1,$2,$3,$4) ON CONFLICT (tenant_id, object_type, object_id) DO UPDATE SET name = $4, updated_at = now()`, append(args, o.Name)
				}
				if _, err := c.Tx.Exec(c, sql, args...); err != nil {
					return none{}, err
				}
			}
			return none{}, c.Tx.Room(c, "names of objects")
		}, scope(oauth.ScopeWrite)),
	}
}

// refsOf reads "type:id" as it is written in the log.
func refsOf(texts ...string) (out []authz.Ref) {
	for _, s := range texts {
		if typ, id, ok := strings.Cut(s, ":"); ok {
			out = append(out, authz.Ref{Type: typ, ID: id})
		}
	}
	return out
}

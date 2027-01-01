package api

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/governance"
	"github.com/google/uuid"
)

// RoleRow also says how often the role was given, to those who may know.
type RoleRow struct {
	authz.Role
	Assignments *int `json:"assignments,omitempty"`
}

// AssignmentRow is a stored role assignment with a readable name.
type AssignmentRow struct {
	authz.Assignment
	Name string `json:"name"` // of the user or group
}

type decision struct {
	ID      uuid.UUID `path:"id"`
	Approve bool      `json:"approve"`
	Comment string    `json:"comment,omitempty"`
}

// scopeNeed names the permission for assigning roles on a scope.
func (c *Call) mayAssign(scope authz.Ref) error {
	if on, _, owned := strings.Cut(scope.Type, "."); owned {
		app, err := findApp(c, c.Tx, on)
		if err != nil {
			return err
		}
		scope = authz.Ref{Type: "application", ID: app.ID.String()}
	}
	if authz.Management[scope.Type] == nil {
		return bad("roles are assigned on a tenant, an application, a group or an object of an application")
	}
	if scope.Type == "tenant" && scope.ID != c.Tx.Tenant.String() {
		return db.ErrNotFound
	}
	return c.may(scope.Type+":access.write", scope)
}

type roleName struct {
	Name string `path:"name"`
}

func (c *Call) role(name string) (authz.Role, error) {
	rs, err := authz.Roles(c, c.Tx)
	if err != nil {
		return authz.Role{}, err
	}
	for _, r := range rs {
		if r.Name == name {
			return r, nil
		}
	}
	return authz.Role{}, db.ErrNotFound
}

func (s *Server) access() []Route {
	return []Route{
		route("GET", "/api/v1/roles", "tenant:read", "List roles", func(c *Call, _ none) (Page[RoleRow], error) {
			rs, err := authz.Roles(c, c.Tx)
			if err != nil {
				return Page[RoleRow]{}, err
			}
			held := map[string]int{}
			see, err := c.can("tenant:access.read", c.tenant())
			if err != nil {
				return Page[RoleRow]{}, err
			}
			if see {
				counts, err := db.All[Count](c, c.Tx, `SELECT substr(relation, 6) AS name, count(*)::int AS count FROM tuples WHERE tenant_id = $1 AND starts_with(relation, 'role.') AND (expires_at IS NULL OR expires_at > now()) GROUP BY 1`, c.Tx.Tenant)
				if err != nil {
					return Page[RoleRow]{}, err
				}
				for _, n := range counts {
					held[n.Name] = n.Count
				}
			}
			out := Page[RoleRow]{Items: make([]RoleRow, len(rs))}
			for i, r := range rs {
				out.Items[i].Role = r
				if see {
					n := held[r.Name]
					out.Items[i].Assignments = &n
				}
			}
			return out, nil
		}),
		route("GET", "/api/v1/roles/{name}", "tenant:read", "Read a role", func(c *Call, in roleName) (authz.Role, error) {
			return c.role(in.Name)
		}),
		route("GET", "/api/v1/permissions/catalog", "tenant:read", "Every permission in words: Wardreeve's own, and those of the active models of applications", func(c *Call, _ none) (Page[authz.Permission], error) {
			out := Page[authz.Permission]{Items: authz.Permissions()}
			apps, err := authz.Apps(c, c.Tx)
			if err != nil {
				return out, err
			}
			for _, a := range apps {
				if a.ActiveVersion == nil {
					continue
				}
				v, err := authz.GetVersion(c, c.Tx, a.ID, *a.ActiveVersion)
				if err != nil {
					return out, err
				}
				m, err := authz.UnmarshalModel(v.Model)
				if err != nil {
					return out, err
				}
				out.Items = append(out.Items, m.Permissions(a.Slug, a.Name)...)
			}
			return out, nil
		}),
		route("GET", "/api/v1/permissions", "", "The permissions over Wardreeve's own objects", func(c *Call, _ none) (map[string]map[string]string, error) {
			return authz.Management, nil
		}),
		route("PUT", "/api/v1/roles/{name}", "tenant:roles.write", "Create or replace a role", func(c *Call, in struct {
			Name        string             `path:"name"`
			Description string             `json:"description"`
			Permissions []string           `json:"permissions"`
			Includes    []string           `json:"includes"`
			Settings    authz.RoleSettings `json:"settings"`
		}) (authz.Role, error) {
			if err := c.OAuth.Authz.PutRole(c, c.Tx, authz.Role{Name: in.Name, Description: in.Description, Permissions: in.Permissions, Includes: in.Includes, Settings: in.Settings}); err != nil {
				return authz.Role{}, err
			}
			return c.role(in.Name)
		}, fresh),
		route("DELETE", "/api/v1/roles/{name}", "tenant:roles.write", "Delete a role nobody holds", func(c *Call, in roleName) (none, error) {
			return none{}, c.OAuth.Authz.DeleteRole(c, c.Tx, in.Name)
		}, fresh),

		route("GET", "/api/v1/assignments", "tenant:access.read", "List role assignments", func(c *Call, in struct {
			Role        string `query:"role"`
			ScopeType   string `query:"scope_type"`
			ScopeID     string `query:"scope_id"`
			SubjectType string `query:"subject_type"`
			SubjectID   string `query:"subject_id"`
			After       string `query:"after"`
			Limit       int    `query:"limit"`
		}) (Page[AssignmentRow], error) {
			n := limited(in.Limit)
			rel := "role.*"
			if in.Role != "" {
				rel = "role." + in.Role
			}
			ts, err := authz.Find(c, c.Tx, authz.Filter{Object: authz.Ref{Type: in.ScopeType, ID: in.ScopeID}, Relation: rel, Subject: authz.Ref{Type: in.SubjectType, ID: in.SubjectID}, After: in.After, Limit: n})
			if err != nil {
				return Page[AssignmentRow]{}, err
			}
			names, err := c.names(ends(ts), false)
			if err != nil {
				return Page[AssignmentRow]{}, err
			}
			out := page(make([]AssignmentRow, len(ts)), n, func(AssignmentRow) string { return ts[len(ts)-1].Cursor() })
			for i, t := range ts {
				out.Items[i] = AssignmentRow{authz.Assignment{Role: strings.TrimPrefix(t.Relation, "role."), Scope: t.Object, Subject: t.Subject, ExpiresAt: t.ExpiresAt, Source: t.Source}, names[t.Subject.ID]}
			}
			return out, nil
		}),
		route("POST", "/api/v1/assignments", "body", "Assign a role to a user or group", func(c *Call, in authz.Assignment) (none, error) {
			if err := c.mayAssign(in.Scope); err != nil {
				return none{}, err
			}
			in.Source = ""
			return none{}, c.OAuth.Authz.Assign(c, c.Tx, in)
		}, fresh),
		route("POST", "/api/v1/assignments/remove", "body", "Take a role away", func(c *Call, in authz.Assignment) (none, error) {
			if err := c.mayAssign(in.Scope); err != nil {
				return none{}, err
			}
			found, err := authz.Find(c, c.Tx, authz.Filter{Object: in.Scope, Relation: "role." + in.Role, Subject: in.Subject.Ref})
			if err != nil {
				return none{}, err
			}
			if !slices.ContainsFunc(found, func(t authz.Tuple) bool { // exactly this one, or the log would say that something ended
				return t.Object == in.Scope && t.Relation == "role."+in.Role && t.Subject == in.Subject
			}) {
				return none{}, db.ErrNotFound
			}
			return none{}, c.OAuth.Authz.Unassign(c, c.Tx, in)
		}, fresh),

		route("GET", "/api/v1/sod-rules", "tenant:access.read", "Separation-of-duties rules", func(c *Call, _ none) (Page[authz.SoDRule], error) {
			return all(authz.SoDRules(c, c.Tx))
		}),
		route("POST", "/api/v1/sod-rules", "tenant:roles.write", "Limit how many of these roles one person may hold", func(c *Call, in authz.SoDRule) (authz.SoDRule, error) {
			var err error
			in.ID, err = c.OAuth.Authz.AddSoDRule(c, c.Tx, in)
			return in, err
		}, created),
		route("DELETE", "/api/v1/sod-rules/{id}", "tenant:roles.write", "Remove a rule", func(c *Call, in byID) (none, error) {
			return none{}, c.OAuth.Authz.DeleteSoDRule(c, c.Tx, in.ID)
		}),

		route("GET", "/api/v1/graph", "tenant:access.read", "Relationships around an object or subject", func(c *Call, in struct {
			Type string `query:"type"`
			ID   string `query:"id"`
			Up   bool   `query:"up"` // what it reaches; otherwise who reaches it
		}) (out Graph, err error) {
			ref, err := authz.ParseRef(in.Type + ":" + in.ID)
			if err != nil {
				return out, bad("%v", err)
			}
			edges, more, err := governance.Graph(c, c.Tx, ref, in.Up, 500)
			if err != nil {
				return out, err
			}
			ts := make([]authz.Tuple, len(edges))
			for i, e := range edges {
				ts[i] = e.Tuple
			}
			out.Edges, out.Complete = edges, !more
			out.Names, err = c.names(ends(ts), false)
			return out, err
		}),
		route("GET", "/api/v1/analysis", "tenant:access.read", "Unused, redundant, conflicting and risky access", func(c *Call, _ none) (Page[governance.Finding], error) {
			days := c.Site.Tenant.Settings.Governance.StaleDays
			if days == 0 {
				days = 90
			}
			return all(s.Gov.Analyze(c, c.Tx, days))
		}),

		route("GET", "/api/v1/requests", "", "Requests for access that you may decide about, or all if you may see who has what", func(c *Call, in struct {
			State     string    `query:"state"`
			Mine      bool      `query:"mine"`      // only those that you may decide about
			Unchecked bool      `query:"unchecked"` // emergency access nobody has looked at
			After     uuid.UUID `query:"after"`
			Limit     int       `query:"limit"`
		}) (out RequestPage, err error) {
			seeAll, err := c.can("tenant:access.read", c.tenant())
			if err != nil {
				return out, err
			}
			seeAll = seeAll && !in.Mine
			out.Items = []governance.Request{}
			var about []authz.Ref
			// Those that are not for the caller are passed over, and do not take the place of others. One answer looks at
			// 5000 at most, so it can be short, or empty, and still have a next.
			n := limited(cmp.Or(in.Limit, 200))
			for more, seen := true, 0; more && out.Next == ""; {
				rs, err := governance.Requests(c, c.Tx, governance.RequestFilter{State: in.State, Unchecked: in.Unchecked, Before: in.After, Limit: max(n, 100)})
				if err != nil {
					return out, err
				}
				more, seen = len(rs) == max(n, 100), seen+len(rs)
				may := map[uuid.UUID]bool{}
				if !seeAll {
					if may, err = s.Gov.MayDecide(c, c.Tx, rs, c.Caller.User); err != nil {
						return out, err
					}
				}
				for _, r := range rs {
					in.After = r.ID
					if seeAll || may[r.ID] {
						out.Items = append(out.Items, r)
						about = append(about, authz.Ref{Type: r.ObjectType, ID: r.ObjectID})
						if len(out.Items) == n {
							break
						}
					}
				}
				if len(out.Items) == n || more && seen >= 5000 {
					out.Next = in.After.String()
				}
			}
			out.Names, err = c.names(about, true) // who decides must know about what
			return out, err
		}),
		route("POST", "/api/v1/requests/{id}/decide", "body", "Approve or refuse a request", func(c *Call, in decision) (governance.Request, error) {
			return s.Gov.Decide(c, c.Tx, in.ID, c.Caller.User, in.Approve, in.Comment)
		}, fresh),
		route("POST", "/api/v1/requests/{id}/end", "body", "Withdraw a request, or end approved access early", func(c *Call, in byID) (none, error) {
			return none{}, s.Gov.End(c, c.Tx, in.ID, c.Caller.User)
		}),
		route("POST", "/api/v1/requests/{id}/review", "body", "Close the look back at emergency access", func(c *Call, in struct {
			ID      uuid.UUID `path:"id"`
			Comment string    `json:"comment"`
		}) (none, error) {
			return none{}, s.Gov.Review(c, c.Tx, in.ID, c.Caller.User, in.Comment)
		}),

		route("GET", "/api/v1/reviews", "tenant:access.read|tenant:reviews.write", "Access reviews, newest first", func(c *Call, in struct {
			After uuid.UUID `query:"after"`
			Limit int       `query:"limit"`
		}) (Page[governance.Review], error) {
			n := limited(cmp.Or(in.Limit, 200))
			vs, err := governance.Reviews(c, c.Tx, in.After, n)
			return page(vs, n, func(v governance.Review) string { return v.ID.String() }), err
		}),
		route("POST", "/api/v1/reviews", "tenant:reviews.write", "Start a review of existing access", func(c *Call, in struct {
			Name   string                  `json:"name"`
			Filter governance.ReviewFilter `json:"filter"`
			DueAt  time.Time               `json:"due_at"`
		}) (governance.Review, error) {
			return s.Gov.StartReview(c, c.Tx, in.Name, in.Filter, in.DueAt)
		}, created),
		route("GET", "/api/v1/reviews/{id}", "tenant:access.read|tenant:reviews.write", "Read a review", func(c *Call, in byID) (governance.Review, error) {
			return governance.GetReview(c, c.Tx, in.ID)
		}),
		route("GET", "/api/v1/reviews/{id}/items", "tenant:access.read|tenant:reviews.write", "Entries of a review", func(c *Call, in struct {
			ID    uuid.UUID `path:"id"`
			After int       `query:"after"`
			Limit int       `query:"limit"`
		}) (Page[governance.ReviewItem], error) {
			if _, err := governance.GetReview(c, c.Tx, in.ID); err != nil {
				return Page[governance.ReviewItem]{}, err
			}
			n := limited(in.Limit)
			items, err := governance.ReviewItems(c, c.Tx, in.ID, in.After, n)
			return page(items, n, func(i governance.ReviewItem) string { return itoa(i.N) }), err
		}),
		route("PUT", "/api/v1/reviews/{id}/items/{n}", "tenant:reviews.write", "Keep or withdraw one entry", func(c *Call, in struct {
			ID   uuid.UUID `path:"id"`
			N    int       `path:"n"`
			Keep bool      `json:"keep"`
		}) (none, error) {
			return none{}, s.Gov.DecideItem(c, c.Tx, in.ID, in.N, in.Keep)
		}),
		route("POST", "/api/v1/reviews/{id}/close", "tenant:reviews.write", "End a review and remove what was withdrawn", func(c *Call, in byID) (out struct {
			Removed int `json:"removed"`
		}, err error) {
			out.Removed, err = s.Gov.CloseReview(c, c.Tx, in.ID)
			return out, err
		}, fresh),

		route("GET", "/api/v1/users/{user}/delegations", "tenant:access.read", "Delegations a user gave or received", func(c *Call, in userID) (Page[authz.Delegation], error) {
			return all(authz.Delegations(c, c.Tx, in.User))
		}),
		route("DELETE", "/api/v1/delegations/{id}", "tenant:access.write", "End any delegation", func(c *Call, in byID) (none, error) {
			return none{}, c.OAuth.Authz.RevokeDelegation(c, c.Tx, in.ID, uuid.Nil)
		}),
	}
}

// RequestPage also names what the requests are about.
type RequestPage struct {
	Page[governance.Request]
	Names map[string]string `json:"names"`
}

type Graph struct {
	Edges    []governance.Edge `json:"edges"`
	Names    map[string]string `json:"names"` // of users and groups by ID, of everything else by "type:id"
	Complete bool              `json:"complete"`
}

// ends are the objects and subjects of relationships.
func ends(ts []authz.Tuple) (out []authz.Ref) {
	for _, t := range ts {
		out = append(out, t.Object, t.Subject.Ref)
	}
	return out
}

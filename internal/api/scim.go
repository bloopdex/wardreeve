package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/google/uuid"
)

// SCIM 2.0 (RFC 7643, RFC 7644): another system creates, updates and removes people and groups.
//
// What SCIM created it manages: it may suspend and delete these people and change these groups
// whatever rights they carry, because an administrator who gives a role to such a group has handed
// membership to the other system. Everything else needs the ordinary authority of the caller.
const (
	scimUser    = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroup   = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimList    = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimError   = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimPatch   = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimManaged = "scim"
)

type obj = map[string]any

type scimFault struct {
	status       int
	kind, detail string
}

func (e scimFault) Error() string { return e.detail }

func scimBad(kind, f string, a ...any) error { return scimFault{400, kind, fmt.Sprintf(f, a...)} }

func (s *Server) scim() {
	rt := &Route{Need: "tenant:scim", Scope: scopeSCIM}
	handle := func(pattern string, fn func(c *Call, r *http.Request, body obj) (int, any, error)) {
		s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			var body obj
			if r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" {
				d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
				if err := d.Decode(&body); err != nil {
					scimFail(w, r, scimBad("invalidSyntax", "the body is not a JSON object"))
					return
				}
				if _, err := d.Token(); err != io.EOF {
					scimFail(w, r, scimBad("invalidSyntax", "the body has more than one value"))
					return
				}
			}
			var status int
			var out any
			err := s.do(s.OAuth.DB.InTenant, r, func(c *Call) (err error) {
				if err = c.allowed(rt); err != nil {
					return err
				}
				if r.Method != "GET" && r.Method != "POST" { // the console and the API change the same objects
					err = c.lock("/api/v1/" + strings.TrimPrefix(r.URL.Path, "/scim/v2/"))
				}
				if err == nil {
					status, out, err = fn(c, r, body)
				}
				if err == nil && r.Method != "GET" {
					err = c.hold()
				}
				return err
			}, nil)
			if err != nil {
				scimFail(w, r, err)
				return
			}
			if out == nil {
				w.WriteHeader(status)
				return
			}
			if m, ok := out.(obj)["meta"].(obj); ok && status == http.StatusCreated {
				w.Header().Set("Location", m["location"].(string))
			}
			reply(w, "application/scim+json", status, out)
		})
	}
	handle("GET /scim/v2/Users", listUsers)
	handle("POST /scim/v2/Users", func(c *Call, _ *http.Request, b obj) (int, any, error) {
		u := directory.User{Status: "active"}
		if err := fillUser(&u, b); err != nil {
			return 0, nil, err
		}
		d := c.OAuth.Authn.Dir
		u, err := d.CreateUser(c, c.Tx, u)
		if err != nil {
			return 0, nil, err
		}
		if _, err := c.Tx.Exec(c, `UPDATE users SET managed_by = $3 WHERE tenant_id = $1 AND id = $2`, c.Tx.Tenant, u.ID, scimManaged); err != nil {
			return 0, nil, err
		}
		return 201, c.user(u), nil
	})
	handle("GET /scim/v2/Users/{id}", func(c *Call, r *http.Request, _ obj) (int, any, error) {
		u, err := c.scimUser(r)
		return 200, c.user(u), err
	})
	handle("PUT /scim/v2/Users/{id}", func(c *Call, r *http.Request, b obj) (int, any, error) {
		u, err := c.scimUser(r)
		if err != nil {
			return 0, nil, err
		}
		n := u
		n.Name, n.Email, n.Phone, n.ExternalID = "", nil, nil, nil // not active: who was suspended stays so until the other system says otherwise
		if err := fillUser(&n, b); err != nil {
			return 0, nil, err
		}
		return c.updateUser(u, n)
	})
	handle("PATCH /scim/v2/Users/{id}", func(c *Call, r *http.Request, b obj) (int, any, error) {
		u, err := c.scimUser(r)
		if err != nil {
			return 0, nil, err
		}
		n := u
		if err := patches(b, func(op, path string, v any) error { return patchUser(&n, op, path, v) }); err != nil {
			return 0, nil, err
		}
		return c.updateUser(u, n)
	})
	handle("DELETE /scim/v2/Users/{id}", func(c *Call, r *http.Request, _ obj) (int, any, error) {
		u, err := c.scimUser(r)
		if err != nil {
			return 0, nil, err
		}
		ctx := c.Context
		if u.ManagedBy == scimManaged {
			ctx = authz.AsSystem(ctx)
		} else if err := c.scimForeign(); err != nil {
			return 0, nil, err
		}
		c.gone = u.ID == c.Caller.User
		return 204, nil, c.OAuth.Authn.Dir.DeleteUser(ctx, c.Tx, u.ID)
	})

	handle("GET /scim/v2/Groups", listGroups)
	handle("POST /scim/v2/Groups", func(c *Call, _ *http.Request, b obj) (int, any, error) {
		name, _ := b["displayName"].(string)
		g, err := c.OAuth.Authn.Dir.SaveGroup(c, c.Tx, directory.Group{Name: name, ExternalID: optional(b["externalId"])})
		if err != nil {
			return 0, nil, err
		}
		if _, err := c.Tx.Exec(c, `UPDATE groups SET managed_by = $3 WHERE tenant_id = $1 AND id = $2`, c.Tx.Tenant, g.ID, scimManaged); err != nil {
			return 0, nil, err
		}
		g.ManagedBy = scimManaged
		if err := c.setMembers(g, "replace", b["members"]); err != nil {
			return 0, nil, err
		}
		out, err := c.group(g, true)
		return 201, out, err
	})
	handle("GET /scim/v2/Groups/{id}", func(c *Call, r *http.Request, _ obj) (int, any, error) {
		g, err := c.scimGroup(r, false)
		if err != nil {
			return 0, nil, err
		}
		out, err := c.group(g, !strings.Contains(strings.ToLower(r.URL.Query().Get("excludedAttributes")), "members"))
		return 200, out, err
	})
	handle("PUT /scim/v2/Groups/{id}", func(c *Call, r *http.Request, b obj) (int, any, error) {
		g, err := c.scimGroup(r, true)
		if err != nil {
			return 0, nil, err
		}
		g.Name, _ = b["displayName"].(string)
		g.ExternalID = optional(b["externalId"])
		if g, err = c.OAuth.Authn.Dir.SaveGroup(c, c.Tx, g); err != nil {
			return 0, nil, err
		}
		if err := c.setMembers(g, "replace", b["members"]); err != nil {
			return 0, nil, err
		}
		out, err := c.group(g, true)
		return 200, out, err
	})
	handle("PATCH /scim/v2/Groups/{id}", func(c *Call, r *http.Request, b obj) (int, any, error) {
		g, err := c.scimGroup(r, true)
		if err != nil {
			return 0, nil, err
		}
		old := g
		if err := patches(b, func(op, path string, v any) error {
			if m := oneMember.FindStringSubmatch(path); m != nil && op == "remove" {
				return c.setMembers(g, "remove", []any{obj{"value": m[1]}})
			}
			switch strings.ToLower(path) {
			case "members":
				return c.setMembers(g, op, v)
			case "displayname":
				g.Name, _ = v.(string)
			case "externalid":
				g.ExternalID = optional(v)
			case "id":
			default:
				return scimBad("invalidPath", "the attribute %q of groups cannot be changed", path)
			}
			return nil
		}); err != nil {
			return 0, nil, err
		}
		if g.Name != old.Name || value(g.ExternalID) != value(old.ExternalID) {
			if g, err = c.OAuth.Authn.Dir.SaveGroup(c, c.Tx, g); err != nil {
				return 0, nil, err
			}
		}
		return 204, nil, nil
	})
	handle("DELETE /scim/v2/Groups/{id}", func(c *Call, r *http.Request, _ obj) (int, any, error) {
		g, err := c.scimGroup(r, true)
		if err != nil {
			return 0, nil, err
		}
		return 204, nil, c.OAuth.Authn.Dir.DeleteGroup(authz.AsSystem(c), c.Tx, g.ID)
	})

	handle("GET /scim/v2/ServiceProviderConfig", func(c *Call, _ *http.Request, _ obj) (int, any, error) {
		no := obj{"supported": false}
		return 200, obj{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"}, "patch": obj{"supported": true}, "filter": obj{"supported": true, "maxResults": 200},
			"bulk": obj{"supported": false, "maxOperations": 0, "maxPayloadSize": 0}, "changePassword": no, "sort": no, "etag": no,
			"authenticationSchemes": []any{obj{"type": "oauthbearertoken", "name": "Bearer token", "description": "An API token with the scope scim"}}}, nil
	})
	handle("GET /scim/v2/ResourceTypes", func(c *Call, _ *http.Request, _ obj) (int, any, error) {
		typ := func(name, schema string) any {
			return obj{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": name, "name": name, "endpoint": "/" + name + "s", "schema": schema}
		}
		return 200, listed([]any{typ("User", scimUser), typ("Group", scimGroup)}, 2, 1), nil
	})
	handle("GET /scim/v2/Schemas", func(c *Call, _ *http.Request, _ obj) (int, any, error) {
		attr := func(name, typ, uniq string, more ...any) any {
			o := obj{"name": name, "type": typ, "multiValued": false, "required": name == "userName" || name == "displayName" && uniq == "server", "caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": uniq}
			if len(more) > 0 {
				o["subAttributes"], o["multiValued"] = more, typ == "complex" && name != "name"
			}
			return o
		}
		return 200, listed([]any{
			obj{"id": scimUser, "name": "User", "attributes": []any{attr("userName", "string", "server"), attr("displayName", "string", "none"), attr("name", "complex", "none", attr("formatted", "string", "none"), attr("givenName", "string", "none"), attr("familyName", "string", "none")),
				attr("active", "boolean", "none"), attr("emails", "complex", "none", attr("value", "string", "none"), attr("primary", "boolean", "none")), attr("phoneNumbers", "complex", "none", attr("value", "string", "none"), attr("primary", "boolean", "none"))}},
			obj{"id": scimGroup, "name": "Group", "attributes": []any{attr("displayName", "string", "server"), attr("members", "complex", "none", attr("value", "string", "none"), attr("display", "string", "none"))}},
		}, 2, 1), nil
	})
	s.mux.HandleFunc("/scim/v2/", func(w http.ResponseWriter, r *http.Request) {
		scimFail(w, r, scimFault{404, "", "There is no such endpoint."})
	})
}

func scimFail(w http.ResponseWriter, r *http.Request, err error) {
	var f scimFault
	if !errors.As(err, &f) {
		p := problemOf(err)
		f = scimFault{p.Status, "", p.Detail}
		switch p.Code {
		case "taken":
			f.kind = "uniqueness"
		case "invalid":
			f.kind = "invalidValue"
		}
		if p.Status >= 500 {
			slog.Log(r.Context(), db.Severity(r.Context()), "scim request failed", "method", r.Method, "path", r.URL.Path, "error", err)
		}
	}
	out := obj{"schemas": []string{scimError}, "status": strconv.Itoa(f.status), "detail": f.detail}
	if f.kind != "" {
		out["scimType"] = f.kind
	}
	if f.status == 401 {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	reply(w, "application/scim+json", f.status, out)
}

func optional(v any) *string {
	if s, ok := v.(string); ok && s != "" {
		return &s
	}
	return nil
}

func listed(items []any, total, start int) obj {
	return obj{"schemas": []string{scimList}, "totalResults": total, "startIndex": start, "itemsPerPage": len(items), "Resources": items}
}

// ---------------------------------------------------------------- users

func (c *Call) meta(kind string, id uuid.UUID, created, changed time.Time) obj {
	return obj{"resourceType": kind, "created": created.UTC(), "lastModified": changed.UTC(), "location": c.Site.Base + "/scim/v2/" + kind + "s/" + id.String()}
}

func (c *Call) user(u directory.User) obj {
	o := obj{"schemas": []string{scimUser}, "id": u.ID, "userName": u.Username, "displayName": u.Name, "name": obj{"formatted": u.Name}, "active": u.Status != "suspended", "meta": c.meta("User", u.ID, u.CreatedAt, u.UpdatedAt)}
	if u.ExternalID != nil {
		o["externalId"] = *u.ExternalID
	}
	if u.Email != nil {
		o["emails"] = []any{obj{"value": *u.Email, "primary": true, "type": "work"}}
	}
	if u.Phone != nil {
		o["phoneNumbers"] = []any{obj{"value": *u.Phone, "primary": true, "type": "work"}}
	}
	if u.Language != "" {
		o["preferredLanguage"] = u.Language
	}
	return o
}

func (c *Call) scimUser(r *http.Request) (directory.User, error) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return directory.User{}, db.ErrNotFound
	}
	u, err := directory.GetUser(c, c.Tx, id)
	if err == nil && u.Kind != "human" {
		err = db.ErrNotFound // service accounts are nobody's employees
	}
	return u, err
}

// fillUser takes the attributes that Wardreeve has a place for. Others are ignored, as RFC 7644 §3.3
// allows; the answer shows what was stored.
func fillUser(u *directory.User, b obj) error {
	for _, k := range []string{"userName", "externalId", "name", "displayName", "active", "emails", "phoneNumbers", "locale", "preferredLanguage"} { // displayName after name: it wins
		if v, ok := b[k]; ok {
			if err := patchUser(u, "replace", k, v); err != nil {
				return err
			}
		}
	}
	if u.Username == "" {
		return scimBad("invalidValue", "userName is required")
	}
	return nil
}

// primary picks one value of a list of {value, primary}.
func primary(v any) *string {
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	var first *string
	for _, x := range list {
		o, ok := x.(obj)
		if !ok {
			continue
		}
		s := optional(o["value"])
		if p, _ := o["primary"].(bool); p && s != nil {
			return s
		}
		if first == nil {
			first = s
		}
	}
	return first
}

var phoneNoise = strings.NewReplacer(" ", "", "-", "", "(", "", ")", "", ".", "", "tel:", "")

func patchUser(u *directory.User, op, path string, v any) error {
	if op == "remove" {
		v = nil
	}
	low := strings.ToLower(path)
	if i := strings.IndexByte(low, '['); i > 0 { // emails[type eq "work"].value
		if strings.HasSuffix(low, "].value") {
			v = obj{"value": v}
		}
		low = low[:i]
	}
	switch low {
	case "username":
		s, _ := v.(string)
		if s == "" {
			return scimBad("mutability", "userName is required")
		}
		u.Username = s
	case "externalid":
		u.ExternalID = optional(v)
	case "displayname", "name.formatted":
		u.Name, _ = v.(string)
	case "name":
		n, _ := v.(obj)
		s, _ := n["formatted"].(string)
		if s == "" {
			a, _ := n["givenName"].(string)
			b, _ := n["familyName"].(string)
			s = strings.TrimSpace(a + " " + b)
		}
		u.Name = s
	case "name.givenname", "name.familyname": // only the whole name is kept
	case "active":
		on, ok := v.(bool)
		if s, text := v.(string); text { // Entra ID sends "True" and "False"
			var err error
			on, err = strconv.ParseBool(strings.ToLower(s))
			ok = err == nil
		}
		if !ok {
			return scimBad("invalidValue", "active is true or false")
		}
		if on && u.Status == "suspended" {
			u.Status = "active"
		} else if !on {
			u.Status = "suspended"
		}
	case "locale", "preferredlanguage": // one that is not spoken here is no reason to refuse somebody
		s, _ := v.(string)
		if l := i18n.Match(s, nil); l != "" || s == "" {
			u.Language = l
		}
	case "emails":
		u.Email = primary(v)
		u.EmailVerified = u.Email != nil // the other system speaks for its people
	case "phonenumbers":
		u.Phone = primary(v)
		if u.Phone != nil {
			p := phoneNoise.Replace(*u.Phone)
			u.Phone = &p
		}
		u.PhoneVerified = false // nobody proved that the person can receive messages there
	default:
		return nil // an attribute without a place here
	}
	return nil
}

// patches reads a PatchOp and calls fn for each single change.
func patches(b obj, fn func(op, path string, v any) error) error {
	list, _ := b["Operations"].([]any)
	if s, _ := b["schemas"].([]any); !slices.Contains(s, any(scimPatch)) || len(list) == 0 || len(list) > 1000 {
		return scimBad("invalidSyntax", "a PATCH needs the PatchOp schema and between 1 and 1000 operations")
	}
	for _, x := range list {
		o, _ := x.(obj)
		op, _ := o["op"].(string)
		op = strings.ToLower(op) // Entra ID writes "Replace"
		if op != "add" && op != "replace" && op != "remove" {
			return scimBad("invalidSyntax", "op is add, replace or remove")
		}
		path, _ := o["path"].(string)
		path = strings.TrimPrefix(strings.TrimPrefix(path, scimUser+":"), scimGroup+":")
		if path != "" {
			if err := fn(op, path, o["value"]); err != nil {
				return err
			}
			continue
		}
		m, ok := o["value"].(obj)
		if !ok || op == "remove" {
			return scimBad("noTarget", "an operation without a path needs an object as its value")
		}
		keys := slices.Sorted(maps.Keys(m))
		slices.Reverse(keys) // name before displayName, which wins
		for _, k := range keys {
			if err := fn(op, k, m[k]); err != nil {
				return err
			}
		}
	}
	return nil
}

// scimForeign refuses to change people whom SCIM did not create, unless the caller may change
// everybody. A new address is enough to take an account over.
func (c *Call) scimForeign() error {
	if c.may("tenant:users.write", c.tenant()) != nil {
		return scimFault{403, "mutability", "This person is managed in Wardreeve. SCIM can only change people it created."}
	}
	return nil
}

// updateUser stores the attributes with the caller's authority. The status of people whom SCIM
// manages changes whatever they hold.
func (c *Call) updateUser(old, n directory.User) (int, any, error) {
	d := c.OAuth.Authn.Dir
	if old.ManagedBy != scimManaged {
		if err := c.scimForeign(); err != nil {
			return 0, nil, err
		}
	}
	status := n.Status
	n.Status = old.Status
	var err error
	if !sameUser(old, n) {
		ctx := c.Context
		// A new address can take an account over. That is the other system's right for the people it
		// manages, except where the account administers Wardreeve itself.
		if old.ManagedBy == scimManaged && c.OAuth.Authz.MayStop(c, c.Tx, old.ID) == nil {
			ctx = authz.AsSystem(ctx)
		}
		if n, err = d.UpdateUser(ctx, c.Tx, n); err != nil {
			return 0, nil, err
		}
	}
	if status != n.Status {
		ctx := c.Context
		if old.ManagedBy == scimManaged {
			ctx = authz.AsSystem(ctx)
		}
		n.Status = status
		if n, err = d.UpdateUser(ctx, c.Tx, n); err != nil {
			return 0, nil, err
		}
	}
	return 200, c.user(n), nil
}

func sameUser(a, b directory.User) bool {
	return a.Username == b.Username && a.Name == b.Name && value(a.Email) == value(b.Email) && a.EmailVerified == b.EmailVerified && value(a.Phone) == value(b.Phone) && value(a.ExternalID) == value(b.ExternalID)
}

var (
	filterRE  = regexp.MustCompile(`(?i)^\s*(userName|externalId|displayName|id|emails(?:\.value)?|emails\[type eq "work"\]\.value)\s+eq\s+("(?:[^"\\]|\\.)*")\s*$`)
	oneMember = regexp.MustCompile(`(?i)^members\[value eq "([^"]+)"\]$`)
)

// filter reads the comparison that provisioning systems use to find an entry.
func filter(r *http.Request) (attr, val string, err error) {
	f := r.URL.Query().Get("filter")
	if f == "" {
		return "", "", nil
	}
	m := filterRE.FindStringSubmatch(f)
	if m == nil || json.Unmarshal([]byte(m[2]), &val) != nil {
		return "", "", scimBad("invalidFilter", `only filters of the form attribute eq "value" are supported, for userName, externalId, displayName, id and emails`)
	}
	attr = strings.ToLower(m[1])
	if strings.HasPrefix(attr, "emails") {
		attr = "emails"
	}
	return attr, val, nil
}

func window(r *http.Request) (start, count int) {
	q := r.URL.Query()
	start, _ = strconv.Atoi(q.Get("startIndex"))
	count, err := strconv.Atoi(q.Get("count"))
	if err != nil || count > 200 {
		count = 200
	}
	return max(start, 1), max(count, 0)
}

func listUsers(c *Call, r *http.Request, _ obj) (int, any, error) {
	attr, val, err := filter(r)
	if err != nil {
		return 0, nil, err
	}
	where, arg := `$2 = ''`, val
	switch attr {
	case "username":
		where = `u.username_key = $2`
		if arg, err = directory.Key(val); err != nil {
			return 200, listed([]any{}, 0, 1), nil // no such name can exist
		}
	case "externalid":
		where = `u.external_id = $2`
	case "id":
		where = `u.id::text = $2`
	case "displayname":
		where = `lower(u.name) = lower($2)`
	case "emails":
		where = `u.email_key = lower($2)`
	}
	start, count := window(r)
	var total int
	if err := c.Tx.QueryRow(c, `SELECT count(*) FROM users u WHERE u.tenant_id = $1 AND u.kind = 'human' AND `+where, c.Tx.Tenant, arg).Scan(&total); err != nil {
		return 0, nil, err
	}
	ids, err := db.Column[uuid.UUID](c, c.Tx, `SELECT u.id FROM users u WHERE u.tenant_id = $1 AND u.kind = 'human' AND `+where+` ORDER BY u.id LIMIT $3 OFFSET $4`, c.Tx.Tenant, arg, count, start-1)
	if err != nil {
		return 0, nil, err
	}
	out := []any{}
	for _, id := range ids {
		u, err := directory.GetUser(c, c.Tx, id)
		if err != nil {
			return 0, nil, err
		}
		out = append(out, c.user(u))
	}
	return 200, listed(out, total, start), nil
}

// ---------------------------------------------------------------- groups

func (c *Call) scimGroup(r *http.Request, change bool) (directory.Group, error) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return directory.Group{}, db.ErrNotFound
	}
	g, err := directory.GetGroup(c, c.Tx, id)
	if err == nil && change && g.ManagedBy != scimManaged {
		err = scimFault{403, "mutability", "This group is managed in Wardreeve. SCIM can only change groups it created."}
	}
	return g, err
}

func (c *Call) group(g directory.Group, members bool) (obj, error) {
	o := obj{"schemas": []string{scimGroup}, "id": g.ID, "displayName": g.Name, "meta": c.meta("Group", g.ID, g.CreatedAt, g.UpdatedAt)}
	if g.ExternalID != nil {
		o["externalId"] = *g.ExternalID
	}
	if !members {
		return o, nil
	}
	ms, err := directory.Members(c, c.Tx, g.ID, "", 100000)
	if err != nil {
		return nil, err
	}
	list := []any{}
	for _, m := range ms {
		if m.Relation == "member" {
			kind := strings.ToUpper(m.Type[:1]) + m.Type[1:]
			list = append(list, obj{"value": m.ID, "display": m.Name, "type": kind, "$ref": c.Site.Base + "/scim/v2/" + kind + "s/" + m.ID})
		}
	}
	o["members"] = list
	return o, nil
}

// setMembers changes the direct members of a group. Managers are not SCIM's business.
func (c *Call) setMembers(g directory.Group, op string, v any) error {
	have := map[string]authz.Tuple{}
	ms, err := directory.Members(c, c.Tx, g.ID, "", 100000)
	if err != nil {
		return err
	}
	for _, m := range ms {
		if m.Relation == "member" {
			if have[m.ID], err = directory.MemberTuple(g.ID, "member", m.Type, m.ID); err != nil {
				return err
			}
		}
	}
	if v == nil && op == "remove" { // without a value: all
		op = "replace"
	}
	list, ok := v.([]any)
	if !ok && v != nil {
		list = []any{v}
	}
	var want, gone []authz.Tuple
	named := map[string]bool{}
	for _, x := range list {
		m, _ := x.(obj)
		s, _ := m["value"].(string)
		id, err := uuid.Parse(s)
		if err != nil {
			return scimBad("invalidValue", "a member is named by its id")
		}
		s = id.String()
		if named[s] {
			continue
		}
		named[s] = true
		old, is := have[s]
		switch {
		case op == "remove" && is:
			gone = append(gone, old)
		case op != "remove" && !is:
			kind := "user"
			var isGroup bool
			if err := c.Tx.QueryRow(c, `SELECT EXISTS (SELECT 1 FROM groups WHERE tenant_id = $1 AND id = $2)`, c.Tx.Tenant, id).Scan(&isGroup); err != nil {
				return err
			}
			if isGroup {
				kind = "group"
			}
			t, err := directory.MemberTuple(g.ID, "member", kind, s)
			if err != nil {
				return err
			}
			t.Source = "scim"
			want = append(want, t)
		}
	}
	if op == "replace" {
		for id, t := range have {
			if !named[id] {
				gone = append(gone, t)
			}
		}
	}
	if len(want)+len(gone) == 0 {
		return nil
	}
	return c.OAuth.Authz.Write(authz.AsSystem(c), c.Tx, "", want, gone)
}

func listGroups(c *Call, r *http.Request, _ obj) (int, any, error) {
	attr, val, err := filter(r)
	if err != nil {
		return 0, nil, err
	}
	where := `$2 = ''`
	switch attr {
	case "displayname":
		where = `g.name_key = lower($2)`
	case "externalid":
		where = `g.external_id = $2`
	case "id":
		where = `g.id::text = $2`
	case "":
	default:
		return 0, nil, scimBad("invalidFilter", "groups are found by displayName, externalId or id")
	}
	start, count := window(r)
	var total int
	if err := c.Tx.QueryRow(c, `SELECT count(*) FROM groups g WHERE g.tenant_id = $1 AND `+where, c.Tx.Tenant, val).Scan(&total); err != nil {
		return 0, nil, err
	}
	ids, err := db.Column[uuid.UUID](c, c.Tx, `SELECT g.id FROM groups g WHERE g.tenant_id = $1 AND `+where+` ORDER BY g.id LIMIT $3 OFFSET $4`, c.Tx.Tenant, val, count, start-1)
	if err != nil {
		return 0, nil, err
	}
	members := !strings.Contains(strings.ToLower(r.URL.Query().Get("excludedAttributes")), "members")
	out := []any{}
	for _, id := range ids {
		g, err := directory.GetGroup(c, c.Tx, id)
		if err != nil {
			return 0, nil, err
		}
		o, err := c.group(g, members)
		if err != nil {
			return 0, nil, err
		}
		out = append(out, o)
	}
	return 200, listed(out, total, start), nil
}

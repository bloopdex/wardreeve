package api

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

// openapi describes the routes (API-01). It is made from the same table and types that serve them.
func (s *Server) openapi() map[string]any {
	g := &schemas{defs: map[string]any{}, names: map[reflect.Type]string{}}
	g.define(reflect.TypeFor[Problem]()) // first, so that it gets the name
	paths := map[string]any{}
	for i := range s.routes {
		rt := &s.routes[i]
		op := map[string]any{"summary": rt.Summary, "operationId": operationID(rt), "tags": []string{tag(rt.Path)}, "responses": g.responses(rt)}
		need := rt.Need
		if need == "body" {
			need = "depends on the objects named in the request"
		}
		if need != "" {
			op["x-permission"] = need
		}
		scope := rt.Scope
		if scope == "" {
			scope = "admin"
		}
		op["security"] = []any{map[string]any{"token": []string{scope}}, map[string]any{"session": []string{}}}
		if rt.Browser && rt.Scope == "" {
			op["security"] = []any{map[string]any{"session": []string{}}}
		}
		var params []any
		for j := range rt.in.NumField() {
			f := rt.in.Field(j)
			for _, in := range []string{"path", "query"} {
				if n := f.Tag.Get(in); n != "" {
					params = append(params, map[string]any{"name": n, "in": in, "required": in == "path", "schema": g.of(f.Type)})
				}
			}
		}
		if s.sibling(rt) != nil && !rt.NoTx {
			params = append(params, map[string]any{"name": "If-Match", "in": "header", "required": false, "description": "The ETag of what you read. The change is refused with 412 if it is another one now.", "schema": map[string]any{"type": "string"}})
		}
		if params != nil {
			op["parameters"] = params
		}
		if hasBody(rt.in) {
			typ, body := "application/json", g.body(rt.in)
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{typ: map[string]any{"schema": body}}}
		}
		item, _ := paths[rt.Path].(map[string]any)
		if item == nil {
			item = map[string]any{}
			paths[rt.Path] = item
		}
		item[strings.ToLower(rt.Method)] = op
	}
	g.of(reflect.TypeFor[Problem]())
	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{"title": "Identity and access API", "version": "1", "description": "Management and decision API of one tenant. Paths start at the tenant's address, which is also its issuer. " +
			"Within version 1, fields and endpoints are only added."},
		"paths": paths,
		"components": map[string]any{"schemas": g.defs, "securitySchemes": map[string]any{
			"token":   map[string]any{"type": "http", "scheme": "bearer", "description": "An access token for the audience <issuer>/api, or an API token."},
			"session": map[string]any{"type": "apiKey", "in": "header", "name": "X-Requested-With", "description": "A browser session: the session cookie together with this header."},
		}},
	}
}

func tag(path string) string {
	p := strings.Split(strings.TrimPrefix(strings.TrimPrefix(path, "/api/v1/"), "/access/v1/"), "/")
	if strings.HasPrefix(path, "/access/") {
		return "authzen"
	}
	return p[0]
}

var notWord = regexp.MustCompile(`[^A-Za-z0-9]+`)

func operationID(rt *Route) string {
	p := strings.TrimPrefix(rt.Path, "/api/v1/")
	return strings.ToLower(rt.Method) + "_" + strings.Trim(notWord.ReplaceAllString(p, "_"), "_")
}

type schemas struct {
	defs  map[string]any
	names map[reflect.Type]string
}

func (g *schemas) responses(rt *Route) map[string]any {
	problem := map[string]any{"description": "Refused or failed", "content": map[string]any{"application/problem+json": map[string]any{"schema": g.of(reflect.TypeFor[Problem]())}}}
	status := "200"
	if rt.Created {
		status = "201"
	}
	switch rt.out {
	case reflect.TypeFor[none]():
		return map[string]any{"204": map[string]any{"description": "Done"}, "default": problem}
	case reflect.TypeFor[stream]():
		return map[string]any{"200": map[string]any{"description": "One JSON object per line", "content": map[string]any{"application/x-ndjson": map[string]any{}}}, "default": problem}
	}
	return map[string]any{status: map[string]any{"description": "The result", "content": map[string]any{"application/json": map[string]any{"schema": g.of(rt.out)}}}, "default": problem}
}

type patch interface{ of() reflect.Type }

// body is the schema of a request body: the fields that are not in the address.
// Request bodies name no required fields: absent ones have their zero value, and the operation says
// what is missing.
func (g *schemas) body(t reflect.Type) map[string]any {
	var o map[string]any
	if p, ok := reflect.Zero(t).Interface().(patch); ok {
		o = g.object(p.of())
		o["description"] = "JSON Merge Patch (RFC 7396): fields that are absent stay as they are, null removes."
	} else if o = g.of(t); o["$ref"] != nil {
		o = g.object(t)
	}
	delete(o, "required")
	return o
}

func (g *schemas) of(t reflect.Type) map[string]any {
	switch t {
	case reflect.TypeFor[uuid.UUID]():
		return map[string]any{"type": "string", "format": "uuid"}
	case reflect.TypeFor[time.Time]():
		return map[string]any{"type": "string", "format": "date-time"}
	case reflect.TypeFor[jose.JSONWebKeySet]():
		return map[string]any{"type": "object", "description": "JSON Web Key Set (RFC 7517)", "properties": map[string]any{"keys": map[string]any{"type": "array", "items": map[string]any{"type": "object"}}}}
	case reflect.TypeFor[json.RawMessage]():
		return map[string]any{}
	case reflect.TypeFor[authn.KeyID]():
		return map[string]any{"type": "string", "description": "base64url"}
	}
	switch t.Kind() {
	case reflect.Pointer:
		return g.of(t.Elem())
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int32, reflect.Int64, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return map[string]any{"type": "string", "contentEncoding": "base64"}
		}
		return map[string]any{"type": "array", "items": g.of(t.Elem())}
	case reflect.Array:
		return map[string]any{"type": "array", "items": g.of(t.Elem())}
	case reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": g.of(t.Elem())}
	case reflect.Struct:
		if t.Name() == "" {
			return g.object(t)
		}
		return map[string]any{"$ref": "#/components/schemas/" + g.define(t)}
	}
	return map[string]any{}
}

// define registers a named type. Two types of the same name in different packages get their
// package in front.
func (g *schemas) define(t reflect.Type) string {
	if n, ok := g.names[t]; ok {
		return n
	}
	n := t.Name()
	if i := strings.IndexByte(n, '['); i >= 0 { // Page[pkg/path.User] -> UserPage
		arg := n[i+1 : len(n)-1]
		n = arg[strings.LastIndexByte(arg, '.')+1:] + n[:i]
	}
	n = strings.ToUpper(n[:1]) + n[1:]
	if _, taken := g.defs[n]; taken {
		pkg := t.PkgPath()[strings.LastIndexByte(t.PkgPath(), '/')+1:]
		n = strings.ToUpper(pkg[:1]) + pkg[1:] + n
	}
	g.names[t], g.defs[n] = n, nil // recursion ends here
	g.defs[n] = g.object(t)
	return n
}

func (g *schemas) object(t reflect.Type) map[string]any {
	props, required := map[string]any{}, []string{}
	g.fields(t, props, &required)
	o := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		o["required"] = required
	}
	return o
}

func (g *schemas) fields(t reflect.Type, props map[string]any, required *[]string) {
	for i := range t.NumField() {
		f := t.Field(i)
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if f.Anonymous && name == "" {
			g.fields(f.Type, props, required)
			continue
		}
		if !f.IsExported() || name == "-" || inAddress(f) {
			continue
		}
		if name == "" {
			name = f.Name
		}
		props[name] = g.of(f.Type)
		if !strings.Contains(opts, "omit") {
			if f.Type.Kind() == reflect.Pointer {
				props[name] = map[string]any{"anyOf": []any{props[name], map[string]any{"type": "null"}}}
			}
			*required = append(*required, name)
		}
	}
}

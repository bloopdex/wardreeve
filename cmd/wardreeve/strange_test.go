package main

import (
	"bytes"
	"encoding/json"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// strange makes values of the shapes that the OpenAPI document describes, with contents that nobody expects.
type strange struct {
	*rand.Rand
	schemas map[string]any
	known   []string // names and IDs that exist
	flow    string   // a sign-in on an application's own pages
}

func (s *strange) pick(all ...any) any { return all[s.IntN(len(all))] }

func (s *strange) text() string {
	if s.IntN(2) == 0 {
		return s.known[s.IntN(len(s.known))]
	}
	return s.pick("", " ", "\x00", "a\x00b", "\n", "../../x", "%00%2f", `'"\`, "*", "a:b#c@d", "docs.document:1", "-1", "null", "true", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "2026-12-31T00:00:00+14:00",
		"00000000-0000-0000-0000-000000000000", "ﬁ＠example.com", "\u202egnp.exe", "👩\u200d👩\u200d👧", "é", "İ", "http://[::1", "https://a.test/\u0000", "javascript:alert(1)", "https://user:pw@a.test#x", "0.0.0.0/0", "10.0.0.0/99",
		"permit (principal, action, resource);", "{{.Tenant}}", "{{", strings.Repeat("ü", 300), strings.Repeat("x", 70_000), "("+strings.Repeat("!", 900_000)).(string)
}

// likely is a value that the field with this name takes, so that some requests get past the first check.
func (s *strange) likely(field string) any {
	n := strconv.Itoa(s.IntN(1000))
	return map[string]any{
		"username": "u" + n, "email": "u" + n + "@example.com", "phone": "+4930" + n, "name": "Name " + n, "slug": "s" + n, "url": "https://hooks.test/" + n, "audience": "https://a" + n + ".test", "kind": "human",
		"status": s.pick("active", "suspended", "invited"), "client_name": "Client " + n, "grant_types": []any{s.pick("client_credentials", "authorization_code", "refresh_token")}, "redirect_uris": []any{"https://a.test/" + n},
		"scopes": []any{s.pick("openid", "authz.check", "docs.read", "profile")}, "events": []any{"user."}, "relation": s.pick("viewer", "owner", "member", "manager", "parent"), "role": s.pick("admin", "owner", "user_admin"),
		"permissions": []any{s.pick("tenant:users.read", "docs:document.read", "*:*")}, "object_type": "docs.document", "type": s.pick("docs.document", "user", "group", "tenant"), "action": s.pick("read", "write"), "subject_type": "user",
		"principal": s.known[len(s.known)-4], "subject_id": s.known[len(s.known)-4], "user": s.known[len(s.known)-4], "app": "docs", "reason": "because", "days": 1, "max": 1, "roles": []any{"admin", "user_admin"}, "host": "id" + n + ".test",
		"expires_at": "2099-01-01T00:00:00Z", "until": "2099-01-01T00:00:00Z", "ends_at": "2099-01-01T00:00:00Z", "issuer": "https://idp.test", "client_id": s.known[len(s.known)-2], "policies": docsPolicies, "model": json.RawMessage(docsModel),
		"client_auth": s.pick("key", "secret_post", "secret_basic"), "secret_expires_on": s.pick("2030-01-31", "0000-01-01", "9999-12-31", "2030-02-30"), "language": s.pick("ar", "ja", "tlh"), "keep_days": s.pick(0, 364, 365, 36500), "offered": []any{"en", s.pick("ar", "xx")},
		"flow": s.flow, "method": s.pick("password", "passkey", "totp", "recovery", "email", "sms", "new_password", "enroll_passkey", "enroll_totp", "provider"), "login": s.pick("olga", "ulf"), "password": "not what it is", "redirect_uri": "https://a.test/cb", "return_to": "https://a.test/cb",
		"code_challenge": strings.Repeat("x", 43), "code_challenge_method": "S256", "scope": "openid", "ip": s.pick("192.0.2.9", "2001:db8::1", "::ffff:10.0.0.1", "fe80::1%eth0"), "device": strings.Repeat("d", 30),
	}[field]
}

func (s *strange) number() any {
	return s.pick(0, 1, -1, 2, 7, 100, 1000, 1<<31, -1<<31, int64(1)<<62, json.Number("9223372036854775808"), json.Number("1e400"), 0.5)
}

func (s *strange) value(schema map[string]any, depth int) any {
	if s.IntN(25) == 0 {
		return s.pick(nil, "x", 1, true, []any{}, m{}, []any{nil}, m{"": nil})
	}
	if ref, ok := schema["$ref"].(string); ok {
		named, _ := s.schemas[ref[strings.LastIndex(ref, "/")+1:]].(map[string]any)
		return s.value(named, depth+1)
	}
	if e, ok := schema["enum"].([]any); ok {
		return s.pick(e...)
	}
	kind, _ := schema["type"].(string)
	if ks, ok := schema["type"].([]any); ok {
		kind, _ = ks[0].(string)
	}
	switch kind {
	case "boolean":
		return s.IntN(2) == 0
	case "integer", "number":
		return s.number()
	case "array":
		items, _ := schema["items"].(map[string]any)
		out := []any{}
		for range s.IntN(4) {
			out = append(out, s.value(items, depth+1))
		}
		return out
	case "object":
		out := m{}
		ps, _ := schema["properties"].(map[string]any)
		for _, name := range slices.Sorted(keys(ps)) {
			if depth < 6 && s.IntN(3) > 0 {
				if v := s.likely(name); v != nil && s.IntN(4) > 0 {
					out[name] = v
				} else {
					out[name] = s.value(ps[name].(map[string]any), depth+1)
				}
			}
		}
		if more, ok := schema["additionalProperties"].(map[string]any); ok && depth < 6 {
			for range s.IntN(3) {
				out[s.text()] = s.value(more, depth+1)
			}
		}
		return out
	case "string":
		return s.text()
	}
	return s.pick(s.text(), s.number(), nil, []any{s.text()}, m{s.text(): s.text()})
}

func keys(all map[string]any) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range all {
			if !yield(k) {
				return
			}
		}
	}
}

// Whatever is sent to a route of the API, the answer says what is wrong with it. 503 would mean that the server did
// not expect it: a caller cannot tell that from a database that is away, and tries again without end.
func TestStrangeInput(t *testing.T) {
	raw, err := os.ReadFile("../../docs/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths      map[string]map[string]any
		Components struct{ Schemas map[string]any }
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	rounds, seed := 6, uint64(1)
	if v, err := strconv.Atoi(os.Getenv("WARDREEVE_TEST_STRANGE")); err == nil { // more of them, each time others
		rounds, seed = v, rand.Uint64()
	}
	t.Logf("seed %d", seed)
	i, olga := started(t)
	olga.do("acme", "POST", "/api/v1/applications", m{"slug": "docs", "name": "Documents", "audience": "https://docs.test"}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions", m{"policies": docsPolicies, "model": json.RawMessage(docsModel)}, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/submit", nil, nil)
	olga.do("acme", "POST", "/api/v1/applications/docs/versions/1/activate", nil, nil)
	made := func(path string, in m, key string) string {
		var out map[string]any
		olga.do("acme", "POST", path, in, &out)
		id, _ := out[key].(string)
		return id
	}
	known := []string{"docs", "docs.document", "document", "olga", "acme", "read", "viewer", "owner", "admin", "user", "group", "tenant", "invite", "1", "active", "human",
		made("/api/v1/users", m{"username": "ulf", "email": "ulf@example.com"}, "id"), made("/api/v1/groups", m{"name": "Staff"}, "id"),
		made("/api/v1/applications/docs/clients", m{"client_name": "Load", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.check"}}, "client_id"),
		made("/api/v1/webhooks", m{"url": "https://hooks.test/x", "events": []string{"user."}}, "id")}
	s := &strange{rand.New(rand.NewPCG(seed, 0)), doc.Components.Schemas, known, ""}

	// An application with sign-in pages of its own asks for itself, and so does its server here.
	var own struct{ ClientID, ClientSecret string }
	{
		var c map[string]any
		olga.do("acme", "POST", "/api/v1/applications/docs/clients", m{"client_name": "Own pages", "token_endpoint_auth_method": "client_secret_post", "trusted": true, "grant_types": []string{"authorization_code", "client_credentials"}, "redirect_uris": []string{"https://a.test/cb"}, "login_origins": []string{"https://a.test"}, "scopes": []string{"openid", "login"}}, &c)
		own.ClientID, own.ClientSecret = c["client_id"].(string), c["client_secret"].(string)
	}
	got, err := http.PostForm(i.origin+"/t/acme/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"login"}, "client_id": {own.ClientID}, "client_secret": {own.ClientSecret}})
	if err != nil {
		t.Fatal(err)
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(got.Body).Decode(&token); err != nil || token.AccessToken == "" {
		t.Fatal(got.StatusCode, err)
	}
	got.Body.Close()

	// These would end the session that the test works with, or the tenant.
	skip := []string{"DELETE /api/v1/me", "DELETE /api/v1/me/sessions", "PUT /api/v1/tenants/{id}/deletion", "PATCH /api/v1/tenants/{id}", "PATCH /api/v1/users/{user}", "DELETE /api/v1/users/{user}", "DELETE /api/v1/users/{user}/sessions",
		"DELETE /api/v1/applications/{app}", "DELETE /api/v1/groups/{group}", "DELETE /api/v1/applications/{app}/clients/{client}"} // and these what others need
	found := map[string][]string{"app": {"docs"}, "n": {"1", "2", "3"}, "user": {known[16]}, "group": {known[17]}, "client": {known[18]}, "type": {"docs.document", "document", "user", "group"}, "name": {"admin", "invite", "viewer"}, "relation": {"viewer"}, "factor": {"totp"}}
	answers := map[int]int{}
	for range rounds {
		for _, path := range slices.Sorted(func(yield func(string) bool) {
			for p := range doc.Paths {
				if !yield(p) {
					return
				}
			}
		}) {
			for _, method := range slices.Sorted(keys(doc.Paths[path])) {
				op, ok := doc.Paths[path][method].(map[string]any)
				name := strings.ToUpper(method) + " " + path
				if !ok || !strings.HasPrefix(path, "/api/") || slices.Contains(skip, name) {
					continue
				}
				to, q := path, url.Values{}
				ps, _ := op["parameters"].([]any)
				for _, x := range ps {
					p := x.(map[string]any)
					n := p["name"].(string)
					switch p["in"] {
					case "path":
						v := s.text()
						if there := found[n]; len(there) > 0 && s.IntN(5) > 0 {
							v = there[s.IntN(len(there))]
						}
						to = strings.ReplaceAll(to, "{"+n+"}", url.PathEscape(v))
					case "query":
						if s.IntN(3) == 0 {
							q.Set(n, s.text())
						}
					}
				}
				if len(to) > 4000 || len(q.Encode()) > 8000 {
					continue
				}
				if len(q) > 0 {
					to += "?" + q.Encode()
				}
				var body []byte
				if b, ok := op["requestBody"].(map[string]any); ok {
					c, _ := b["content"].(map[string]any)["application/json"].(map[string]any)
					schema, _ := c["schema"].(map[string]any)
					body, _ = json.Marshal(s.value(schema, 0))
				}
				r, err := http.NewRequest(strings.ToUpper(method), i.origin+"/t/acme"+to, bytes.NewReader(body))
				if err != nil {
					continue
				}
				r.Header.Set("X-Requested-With", "fetch")
				r.Header.Set("Content-Type", "application/json")
				as, its := olga.http, strings.HasPrefix(path, "/api/v1/login")
				if its {
					as = http.DefaultClient
					r.Header.Set("Authorization", "Bearer "+token.AccessToken)
				}
				a, err := as.Do(r)
				if err != nil {
					t.Fatal(name, err)
				}
				said, _ := io.ReadAll(a.Body)
				a.Body.Close()
				var out struct {
					ID   string `json:"id"`
					Flow string `json:"flow"`
				}
				if json.Unmarshal(said, &out) == nil && out.ID != "" && a.StatusCode == 201 {
					found["id"] = append(found["id"], out.ID)
				}
				if its && out.Flow != "" {
					s.flow = out.Flow
				}
				if answers[a.StatusCode]++; a.StatusCode >= 500 {
					t.Errorf("%s: %d %s\nfor %.300s\nwith %.600s", name, a.StatusCode, said, to, body)
				}
			}
		}
	}
	t.Log(answers)
	if answers[401] > 0 || answers[200] < 100 || answers[400] < 100 {
		t.Error("the test does not reach what it should")
	}
}

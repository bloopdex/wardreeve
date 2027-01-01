package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/bloopdex/wardreeve/client"
	"github.com/google/uuid"
)

// The commands here do with the API what the console does. Without --json they print for people:
// tables for lists, JSON for one thing. With it, they print what the API answered.

// session is a signed-in client and how to print.
type remote struct {
	*client.Client
	json bool
}

func connect(asJSON bool) (remote, error) {
	c, err := signedIn()
	return remote{c, asJSON}, err
}

type obj = map[string]any

func (r remote) call(ctx context.Context, method, path string, in any) (obj, error) {
	var out obj
	_, err := r.Do(ctx, method, "/api/v1/"+path, in, &out)
	if e := new(client.Error); errors.As(err, &e) && len(e.Findings) > 0 {
		show(e.Findings)
	}
	return out, err
}

func (r remote) get(ctx context.Context, path string) (obj, error) {
	return r.call(ctx, http.MethodGet, path, nil)
}

// list prints all pages, or the first limit items: the named fields of each, where a.b is b within a.
func (r remote) list(ctx context.Context, path string, q url.Values, limit int, fields ...string) error {
	items := []any{}
	for {
		p, err := r.get(ctx, path+"?"+q.Encode())
		if err != nil {
			return err
		}
		page, _ := p["items"].([]any)
		items = append(items, page...)
		next, _ := p["next"].(string)
		if next == "" || limit > 0 && len(items) >= limit {
			break
		}
		if q == nil {
			q = url.Values{}
		}
		q.Set("after", next)
	}
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	if r.json {
		return show(items)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, strings.ToUpper(strings.Join(fields, "\t")))
	for _, x := range items {
		for i, f := range fields {
			if i > 0 {
				fmt.Fprint(w, "\t")
			}
			fmt.Fprint(w, field(x, f))
		}
		fmt.Fprintln(w)
	}
	return w.Flush()
}

func field(x any, path string) string {
	for k := range strings.SplitSeq(path, ".") {
		m, _ := x.(obj)
		x = m[k]
	}
	switch x := x.(type) {
	case nil:
		return "-"
	case []any:
		var out []string
		for _, v := range x {
			out = append(out, fmt.Sprint(v))
		}
		return strings.Join(out, " ")
	default:
		// A line break or a terminal's control character in a name must not forge a line.
		return strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f {
				return ' '
			}
			return r
		}, fmt.Sprint(x))
	}
}

// user finds a person by ID, name or address.
func (r remote) user(ctx context.Context, s string) (string, error) {
	s = strings.TrimPrefix(s, "user:")
	if uuid.Validate(s) == nil {
		return s, nil
	}
	for q := (url.Values{"limit": {"200"}, "search": {s}}); ; {
		p, err := r.get(ctx, "users?"+q.Encode())
		if err != nil {
			return "", err
		}
		items, _ := p["items"].([]any)
		for _, x := range items {
			if strings.EqualFold(field(x, "username"), s) || strings.EqualFold(field(x, "email"), s) {
				return field(x, "id"), nil
			}
		}
		next, _ := p["next"].(string)
		if next == "" {
			return "", fmt.Errorf("there is no user %q", s)
		}
		q.Set("after", next)
	}
}

// scope reads TYPE:ID; tenant alone is the whole organization.
func (r remote) scope(ctx context.Context, s string) (obj, error) {
	if s == "" || s == "tenant" {
		me, err := r.get(ctx, "me")
		return obj{"type": "tenant", "id": field(me, "tenant.id")}, err
	}
	typ, id, ok := strings.Cut(s, ":")
	if !ok {
		return nil, errUsage
	}
	if typ == "application" && uuid.Validate(id) != nil {
		a, err := r.get(ctx, "applications/"+url.PathEscape(id))
		return obj{"type": typ, "id": field(a, "id")}, err
	}
	return obj{"type": typ, "id": id}, nil
}

func app(ctx context.Context, args []string) error {
	var name string
	var asJSON bool
	a, err := parse(args, 1, 2, func(f *flag.FlagSet) { f.StringVar(&name, "name", "", ""); f.BoolVar(&asJSON, "json", false, "") })
	if err != nil || (a[0] == "list") != (len(a) == 1) || !slices.Contains([]string{"list", "show", "create"}, a[0]) {
		return errUsage
	}
	r, err := connect(asJSON)
	if err != nil {
		return err
	}
	if a[0] == "list" {
		return r.list(ctx, "applications", nil, 0, "slug", "name", "active_version", "audience")
	}
	if a[0] == "show" {
		x, err := r.get(ctx, "applications/"+url.PathEscape(a[1]))
		return printed(x, err)
	}
	x, err := r.call(ctx, http.MethodPost, "applications", obj{"slug": a[1], "name": or(name, a[1])})
	return printed(x, err)
}

func or(s, other string) string {
	if s == "" {
		return other
	}
	return s
}

func printed(x any, err error) error {
	if err != nil {
		return err
	}
	return show(x)
}

// kinds of clients, as the console offers them.
var clientKinds = map[string]obj{
	"web": {"token_endpoint_auth_method": "client_secret_basic", "grant_types": []string{"authorization_code", "refresh_token", "client_credentials"}, "scopes": []string{"openid", "profile", "email", "offline_access", "authz.check", "authz.write"}},
	// With sign-in and account pages of its own.
	"own":     {"token_endpoint_auth_method": "client_secret_basic", "grant_types": []string{"authorization_code", "refresh_token", "client_credentials"}, "scopes": []string{"openid", "profile", "email", "offline_access", "account", "account.manage", "login", "authz.check", "authz.write"}, "trusted": true},
	"spa":     {"token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}, "scopes": []string{"openid", "profile", "email", "offline_access"}},
	"device":  {"token_endpoint_auth_method": "none", "grant_types": []string{"urn:ietf:params:oauth:grant-type:device_code", "refresh_token"}, "scopes": []string{"openid", "profile", "offline_access"}},
	"service": {"token_endpoint_auth_method": "client_secret_basic", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.check", "authz.write"}},
	"agent":   {"token_endpoint_auth_method": "client_secret_basic", "grant_types": []string{"client_credentials"}, "scopes": []string{"authz.check", "authz.sync"}},
}

func clients(ctx context.Context, args []string) error {
	kind, env, asJSON, back := "web", false, false, []string{}
	a, err := parse(args, 2, 3, func(f *flag.FlagSet) {
		f.StringVar(&kind, "kind", kind, "")
		f.BoolVar(&env, "env", false, "")
		f.BoolVar(&asJSON, "json", false, "")
		f.Func("return-to", "", func(s string) error { back = append(back, s); return nil })
	})
	if err != nil || (a[0] == "list") != (len(a) == 2) || !slices.Contains([]string{"list", "show", "create", "secret", "env"}, a[0]) || clientKinds[kind] == nil {
		return errUsage
	}
	r, err := connect(asJSON)
	if err != nil {
		return err
	}
	path := "applications/" + url.PathEscape(a[1]) + "/clients"
	switch a[0] {
	case "list":
		return r.list(ctx, path, nil, 0, "client_id", "settings.client_name", "enabled", "settings.grant_types")
	case "create":
		in := maps.Clone(clientKinds[kind])
		in["client_name"], in["redirect_uris"] = a[2], back
		if kind == "own" { // its pages are where people come back to, unless its settings say otherwise
			var origins []string
			for _, b := range back {
				if u, err := url.Parse(b); err == nil && u.Host != "" && !slices.Contains(origins, u.Scheme+"://"+u.Host) {
					origins = append(origins, u.Scheme+"://"+u.Host)
				}
			}
			in["login_origins"] = origins
		}
		x, err := r.call(ctx, http.MethodPost, path, in)
		if err != nil || !env {
			return printed(x, err)
		}
		return r.environment(ctx, a[1], field(x, "client_id"), x["client_secret"], os.Stdout)
	case "secret":
		x, err := r.call(ctx, http.MethodPost, path+"/"+url.PathEscape(a[2])+"/secret", obj{})
		return printed(x, err)
	case "env":
		return r.environment(ctx, a[1], a[2], nil, os.Stdout)
	}
	x, err := r.get(ctx, path+"/"+url.PathEscape(a[2]))
	return printed(x, err)
}

// environment prints the settings that the client libraries' examples read.
func (r remote) environment(ctx context.Context, app, id string, secret any, w io.Writer) error {
	x, err := r.get(ctx, "applications/"+url.PathEscape(app)+"/clients/"+url.PathEscape(id))
	if err != nil {
		return err
	}
	issuer, err := issuer()
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "WARDREEVE_ISSUER=%s\nWARDREEVE_CLIENT_ID=%s\nWARDREEVE_AUDIENCE=%s\n", issuer, id, field(x, "audience"))
	if s, ok := secret.(string); ok && s != "" {
		fmt.Fprintf(w, "WARDREEVE_CLIENT_SECRET=%s\n", s)
	} else if field(x, "settings.token_endpoint_auth_method") != "none" {
		fmt.Fprintln(w, "# WARDREEVE_CLIENT_SECRET is shown only once, when it is made: wardreeve client secret", app, id)
	}
	return nil
}

// issuer is the address of the tenant that the commands talk to.
func issuer() (string, error) {
	if at := os.Getenv("WARDREEVE_ISSUER"); at != "" && os.Getenv("WARDREEVE_API_TOKEN") != "" {
		return strings.TrimRight(at, "/"), nil
	}
	a, err := loadAccount()
	return a.Address, err
}

func users(ctx context.Context, args []string) error {
	var name, email string
	var asJSON, dry bool
	a, err := parse(args, 1, 3, func(f *flag.FlagSet) {
		f.BoolVar(&dry, "dry-run", false, "")
		f.StringVar(&name, "name", "", "")
		f.StringVar(&email, "email", "", "")
		f.BoolVar(&asJSON, "json", false, "")
	})
	if err != nil || (a[0] == "until") != (len(a) == 3) || a[0] != "list" && len(a) == 1 || !slices.Contains([]string{"list", "show", "create", "invite", "suspend", "activate", "until", "import"}, a[0]) || dry && a[0] != "import" {
		return errUsage
	}
	r, err := connect(asJSON)
	if err != nil {
		return err
	}
	switch a[0] {
	case "list":
		q := url.Values{"limit": {"200"}}
		if len(a) == 2 {
			q.Set("search", a[1])
		}
		return r.list(ctx, "users", q, 0, "id", "username", "status", "email", "name")
	case "create":
		in := obj{"username": a[1], "name": name}
		if email != "" {
			in["email"] = email
		}
		x, err := r.call(ctx, http.MethodPost, "users", in)
		return printed(x, err)
	case "import":
		return r.importUsers(ctx, a[1], dry)
	}
	id, err := r.user(ctx, a[1])
	if err != nil {
		return err
	}
	path := "users/" + id
	switch a[0] {
	case "invite":
		x, err := r.call(ctx, http.MethodPost, path+"/invite", nil)
		if err == nil && x["link"] == nil {
			fmt.Println("The invitation goes out by mail.")
			return nil
		}
		return printed(x, err)
	case "until":
		var end any
		if a[2] != "never" {
			t, err := when(a[2])
			if err != nil {
				return err
			}
			end = t
		}
		x, err := r.call(ctx, http.MethodPatch, path, obj{"valid_until": end})
		return printed(x, err)
	case "suspend", "activate":
		x, err := r.call(ctx, http.MethodPatch, path, obj{"status": map[string]string{"suspend": "suspended", "activate": "active"}[a[0]]})
		return printed(x, err)
	}
	out := obj{}
	for k, p := range map[string]string{"user": path, "access": path + "/access", "sign_in": path + "/factors", "sessions": path + "/sessions"} {
		x, err := r.get(ctx, p)
		if e := new(client.Error); errors.As(err, &e) && e.Status == http.StatusForbidden && k != "user" {
			continue // this part is for others
		} else if err != nil {
			return err
		}
		if out[k] = x; k == "sessions" {
			out[k] = x["items"]
		}
	}
	return show(out)
}

func roles(ctx context.Context, args []string) error {
	var on string
	var limit time.Duration
	var asJSON bool
	a, err := parse(args, 1, 3, func(f *flag.FlagSet) {
		f.StringVar(&on, "on", "", "")
		f.DurationVar(&limit, "for", 0, "")
		f.BoolVar(&asJSON, "json", false, "")
	})
	if err != nil || len(a) != map[string]int{"list": 1, "show": 2, "assign": 3, "unassign": 3}[a[0]] || limit < 0 {
		return errUsage
	}
	r, err := connect(asJSON)
	if err != nil {
		return err
	}
	switch a[0] {
	case "list":
		return r.list(ctx, "roles", nil, 0, "name", "builtin", "effective")
	case "show":
		x, err := r.get(ctx, "roles")
		if err != nil {
			return err
		}
		items, _ := x["items"].([]any)
		i := slices.IndexFunc(items, func(x any) bool { return field(x, "name") == a[1] })
		if i < 0 {
			return fmt.Errorf("there is no role %q", a[1])
		}
		held, err := r.get(ctx, "assignments?limit=200&role="+url.QueryEscape(a[1]))
		return printed(obj{"role": items[i], "held_by": held["items"]}, err)
	}
	id, err := r.user(ctx, a[2])
	if err != nil {
		return err
	}
	where, err := r.scope(ctx, on)
	if err != nil {
		return err
	}
	in, path := obj{"role": a[1], "scope": where, "subject": obj{"type": "user", "id": id}}, "assignments"
	if a[0] == "unassign" {
		path += "/remove"
	} else if limit > 0 {
		in["expires_at"] = time.Now().Add(limit).UTC().Format(time.RFC3339)
	}
	_, err = r.call(ctx, http.MethodPost, path, in)
	return err
}

func permissions(ctx context.Context, args []string) error {
	var asJSON bool
	if a, err := parse(args, 1, 1, func(f *flag.FlagSet) { f.BoolVar(&asJSON, "json", false, "") }); err != nil || a[0] != "list" {
		return errUsage
	}
	r, err := connect(asJSON)
	if err != nil {
		return err
	}
	x, err := r.get(ctx, "permissions")
	if err != nil || asJSON {
		return printed(x, err)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, on := range slices.Sorted(maps.Keys(x)) {
		all, _ := x[on].(obj)
		for _, p := range slices.Sorted(maps.Keys(all)) {
			fmt.Fprintf(w, "%s:%s\t%v\n", on, p, all[p])
		}
	}
	return w.Flush()
}

func sessions(ctx context.Context, args []string) error {
	var asJSON, everybody, tokens bool
	a, err := parse(args, 1, 3, func(f *flag.FlagSet) {
		f.BoolVar(&asJSON, "json", false, "")
		f.BoolVar(&everybody, "everybody", false, "")
		f.BoolVar(&tokens, "api-tokens", false, "")
	})
	if err != nil || tokens && !everybody || everybody != (a[0] == "end" && len(a) == 1) || !everybody && !(a[0] == "list" && len(a) < 3 || a[0] == "end" && len(a) == 3) {
		return errUsage
	}
	r, err := connect(asJSON)
	if err != nil {
		return err
	}
	if everybody {
		_, err = r.call(ctx, http.MethodDelete, "sessions?api_tokens="+strconv.FormatBool(tokens), nil)
		return err
	}
	if len(a) == 1 {
		return r.list(ctx, "sessions", url.Values{"limit": {"200"}}, 0, "id", "username", "auth_time", "last_seen_at", "aal", "ip")
	}
	id, err := r.user(ctx, a[1])
	if err != nil {
		return err
	}
	path := "users/" + id + "/sessions"
	if a[0] == "list" {
		return r.list(ctx, path, nil, 0, "id", "auth_time", "last_seen_at", "aal", "ip")
	}
	if a[2] != "all" {
		path += "/" + url.PathEscape(a[2])
	}
	_, err = r.call(ctx, http.MethodDelete, path, nil)
	return err
}

// tokens never takes the token as an argument: it would stay in the shell's history and in the list of processes.
func tokens(ctx context.Context, args []string) error {
	if a, err := parse(args, 1, 1, nil); err != nil || a[0] != "inspect" {
		return errUsage
	}
	r, err := connect(false)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return errors.New("pipe the token into this command: wardreeve token inspect < FILE")
	}
	x, err := r.call(ctx, http.MethodPost, "tokens/inspect", obj{"token": strings.TrimSpace(string(raw))})
	if err := printed(x, err); err != nil {
		return err
	}
	if x["active"] != true {
		return errNo
	}
	return nil
}

func queryAudit(ctx context.Context, args []string) error {
	q, limit, asJSON := url.Values{}, 50, false
	if _, err := parse(args, 0, 0, func(f *flag.FlagSet) {
		for _, name := range []string{"type", "actor", "target", "since", "until", "request"} {
			f.Func(name, "", func(s string) error {
				if d, err := time.ParseDuration(s); err == nil && name == "since" {
					s = time.Now().Add(-d).UTC().Format(time.RFC3339)
				}
				q.Set(name, s)
				return nil
			})
		}
		f.IntVar(&limit, "limit", limit, "")
		f.BoolVar(&asJSON, "json", false, "")
	}); err != nil || limit < 1 {
		return errUsage
	}
	r, err := connect(asJSON)
	if err != nil {
		return err
	}
	for _, k := range []string{"actor", "target"} {
		if v := q.Get(k); v != "" && !strings.Contains(v, ":") {
			id, err := r.user(ctx, v)
			if err != nil {
				return err
			}
			q.Set(k, "user:"+id)
		}
	}
	q.Set("limit", strconv.Itoa(min(limit, 200)))
	return r.list(ctx, "audit", q, limit, "at", "type", "actor", "target", "outcome")
}

// simulatePolicy asks one version, beside the active one.
func simulatePolicy(ctx context.Context, app, version, who, action, object string) error {
	n, err := strconv.Atoi(version)
	typ, id, ok := strings.Cut(object, ":")
	if err != nil || !ok {
		return errUsage
	}
	r, err := connect(false)
	if err != nil {
		return err
	}
	if who, err = r.user(ctx, who); err != nil {
		return err
	}
	x, err := r.call(ctx, http.MethodPost, "simulate", obj{"versions": obj{app: n}, "requests": []obj{{"principal": who, "action": action, "resource": obj{"type": typ, "id": id}}}})
	if err != nil {
		return err
	}
	one := func(k string) any { l, _ := x[k].([]any); return l[0] }
	return show(obj{"active": one("before"), "version_" + version: one("after")})
}

// starter is a small model that works, as the console offers it.
func starter(app string) policyFiles {
	return policyFiles{
		Model: json.RawMessage(`{"types":{"document":{"relations":{"owner":{"subjects":["user"],"implies":["viewer"]},"viewer":{"subjects":["user","group#member"]}},"actions":{"read":["viewer"],"write":["owner"]},"attributes":{"confidential":"bool?"}}}}`),
		Policies: `// Relations in the model already allow read and write. Policies add or refuse.
@id("confidential-needs-second-factor")
@message("Confidential documents need a sign-in with two factors")
forbid (principal, action, resource is document)
when { resource has confidential && resource.confidential }
unless { context.sys.aal >= 2 };
`,
		Scenarios: json.RawMessage(strings.ReplaceAll(`{"users":{"ana":{},"ben":{}},"tuples":["APP.document:1#owner@user:ana"],"tests":[
			{"name":"the owner writes","principal":"ana","action":"write","resource":{"type":"APP.document","id":"1"},"expect":"allow"},
			{"name":"a stranger does not read","principal":"ben","action":"read","resource":{"type":"APP.document","id":"1"},"expect":"deny"},
			{"name":"confidential needs two factors","principal":"ana","action":"read","resource":{"type":"APP.document","id":"1","attributes":{"confidential":true}},"expect":"deny"}]}`, "APP", app)),
	}
}

var slug = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// initProject connects the code in a directory: an application, a client for it, a policy that
// works, and the settings in .env. What exists already is used, and no file is overwritten.
func initProject(ctx context.Context, args []string) error {
	name, back := "", "http://localhost:8081/callback"
	a, err := parse(args, 1, 2, func(f *flag.FlagSet) { f.StringVar(&name, "name", "", ""); f.StringVar(&back, "return-to", back, "") })
	if err != nil || !slug.MatchString(a[0]) {
		return errUsage
	}
	dir := "."
	if len(a) == 2 {
		dir = a[1]
	}
	env, policies := filepath.Join(dir, ".env"), filepath.Join(dir, "wardreeve")
	if _, err := os.Stat(env); err == nil {
		return fmt.Errorf("%s exists already; use wardreeve client create %s NAME --env and add the lines yourself", env, a[0])
	}
	r, err := connect(false)
	if err != nil {
		return err
	}
	path := "applications/" + url.PathEscape(a[0])
	x, err := r.get(ctx, path)
	if e := new(client.Error); errors.As(err, &e) && e.Status == http.StatusNotFound {
		if x, err = r.call(ctx, http.MethodPost, "applications", obj{"slug": a[0], "name": or(name, a[0])}); err == nil {
			fmt.Println("Made the application", a[0])
		}
	}
	if err != nil {
		return err
	}
	if _, err := os.Stat(policies); errors.Is(err, os.ErrNotExist) {
		p := starter(a[0])
		if n := x["active_version"]; n != nil {
			v, err := r.get(ctx, path+"/versions/"+fmt.Sprint(n))
			if err != nil {
				return err
			}
			raw, _ := json.Marshal(v)
			if err := json.Unmarshal(raw, &p); err != nil {
				return err
			}
		}
		if err := writePolicy(policies, p); err != nil {
			return err
		}
		fmt.Println("Wrote the model, policies and scenarios to", policies)
	}
	if x["active_version"] == nil {
		if err := policy(ctx, []string{"push", a[0], policies, "--activate", "--note", "From wardreeve init"}); err != nil {
			return err
		}
	}
	in := maps.Clone(clientKinds["web"])
	in["client_name"], in["redirect_uris"] = or(name, a[0]), []string{back}
	c, err := r.call(ctx, http.MethodPost, path+"/clients", in)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(env, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := r.environment(ctx, a[0], field(c, "client_id"), c["client_secret"], f); err != nil {
		return err
	}
	me, err := r.get(ctx, "me")
	if err != nil {
		return err
	}
	fmt.Fprintf(f, "WARDREEVE_PERSON=%s\n", field(me, "user.id"))
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Printf("Wrote the settings to %s. It holds a secret: keep it out of version control.\n\nNext: a client library and a first question, %s\nChange the policies in %s, then: wardreeve policy push %s %s --activate\n",
		env, "https://github.com/bloopdex/wardreeve/blob/main/docs/getting-started/README.md#ask-the-first-question", policies, a[0], policies)
	return nil
}

// when reads a time, or a day, which begins at midnight here.
func when(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	t, err := time.ParseInLocation(time.DateOnly, s, time.Local)
	if err != nil {
		return t, fmt.Errorf("%q is not a time; write 2027-06-30 or 2027-06-30T18:00:00Z", s)
	}
	return t, nil
}

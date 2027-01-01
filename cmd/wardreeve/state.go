package main

import (
	"bytes"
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
	"reflect"
	"slices"
	"strings"

	"github.com/bloopdex/wardreeve/internal/api"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/ops"
)

// desired is a file that says how an organization is set up. What it does not name stays as it is: each entry is
// a JSON Merge Patch (RFC 7396), as the API takes it. People are not part of it.
type desired struct {
	Settings     obj            `json:"settings,omitempty"`
	Applications map[string]obj `json:"applications,omitempty"` // by short name; with clients by name, and policy, a directory
	Roles        map[string]obj `json:"roles,omitempty"`
	Groups       map[string]obj `json:"groups,omitempty"`      // by name
	Connections  map[string]obj `json:"connections,omitempty"` // by short name; secret is {"env": "NAME"}
	Webhooks     map[string]obj `json:"webhooks,omitempty"`    // by address
	SoDRules     map[string]obj `json:"sod_rules,omitempty"`   // by name
	MailTexts    map[string]obj `json:"mail_texts,omitempty"`  // by name, or name/language; with subject and body
	Assignments  []assignment   `json:"assignments,omitempty"`
}

// assignment gives a role to a group, or to the service account of a client, written as application/name.
type assignment struct {
	Role   string `json:"role"`
	Group  string `json:"group,omitempty"`
	Client string `json:"client,omitempty"`
	On     string `json:"on,omitempty"` // application:docs, group:Staff or any type and ID; absent for the whole organization
}

func (a assignment) String() string {
	s := a.Role + " to group " + a.Group
	if a.Client != "" {
		s = a.Role + " to client " + a.Client
	}
	if a.On != "" {
		s += " on " + a.On
	}
	return s
}

// change is one step from what is to what is wanted.
type change struct {
	sign, what string // + new, ~ different, - gone
	lines      []string
	do         func(context.Context) error
}

func state(ctx context.Context, args []string) error {
	var gone bool
	a, err := parse(args, 2, 2, func(f *flag.FlagSet) { f.BoolVar(&gone, "delete", false, "") })
	if err != nil || !slices.Contains([]string{"pull", "plan", "apply"}, a[0]) || gone && a[0] == "pull" {
		return errUsage
	}
	dir := filepath.Dir(a[1])
	if a[0] == "pull" {
		r, err := connect(false)
		if err != nil {
			return err
		}
		now, err := r.look(ctx, nil)
		if err != nil {
			return err
		}
		return now.write(ctx, r, a[1])
	}
	raw, err := os.ReadFile(a[1])
	if err != nil {
		return err
	}
	want, err := readState(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", a[1], err)
	}
	r, err := connect(false)
	if err != nil {
		return err
	}
	now, err := r.look(ctx, &want)
	if err != nil {
		return err
	}
	todo, extra, err := r.changes(ctx, now, want, dir)
	if err != nil {
		return err
	}
	if gone {
		todo = append(todo, extra...)
	}
	for _, c := range todo {
		fmt.Println(c.sign, printable(c.what))
		for _, l := range c.lines {
			fmt.Println("    ", printable(l))
		}
		if a[0] == "apply" {
			if err := c.do(ctx); err != nil {
				return fmt.Errorf("%s: %w. What stands above it was done; run it again when this is put right", c.what, err)
			}
		}
	}
	if !gone {
		for _, c := range extra {
			fmt.Println("?", printable(c.what)+": not in the file; --delete removes it")
		}
	}
	verb := "to do"
	if a[0] == "apply" {
		verb = "done"
	}
	fmt.Printf("%d %s.\n", len(todo), verb)
	if a[0] == "plan" && len(todo) > 0 {
		return errNo
	}
	return nil
}

func printable(s string) string { return field(obj{"s": s}, "s") }

// readState refuses what the server would not understand, before anything is changed.
func readState(raw []byte) (d desired, err error) {
	if err := strictly(raw, &d); err != nil {
		return d, err
	}
	known := func(kind string, all map[string]obj, as func() any, ours ...string) error {
		for name, x := range all {
			if name == "" || x == nil {
				return fmt.Errorf("%s %q: an entry has a name and is an object", kind, name)
			}
			x = maps.Clone(x)
			for _, k := range ours {
				delete(x, k)
			}
			raw, _ := json.Marshal(x)
			if err := strictly(raw, as()); err != nil {
				return fmt.Errorf("%s %q: %w", kind, name, err)
			}
		}
		return nil
	}
	s, _ := json.Marshal(obj{"settings": d.Settings})
	if err := strictly(s, new(api.TenantChange)); err != nil {
		return d, err
	}
	for name, a := range d.Applications {
		if name == ops.CLIClient {
			return d, errors.New("the application of the command line is not yours to change")
		}
		cs, err := clientsOf(a)
		if err != nil {
			return d, fmt.Errorf("applications %q: %w", name, err)
		}
		if err := known("clients of "+name, cs, func() any { return new(oauth.Settings) }, "enabled"); err != nil {
			return d, err
		}
		if p, given := a["policy"]; given {
			if _, ok := p.(string); !ok {
				return d, fmt.Errorf("applications %q: policy is the name of a directory", name)
			}
		}
	}
	for name, c := range d.Connections {
		if s, given := c["secret"]; given {
			if m, _ := s.(obj); len(m) != 1 || field(m, "env") == "-" {
				return d, fmt.Errorf(`connections %q: secret is {"env": "NAME"}, the name of a variable. The secret itself does not belong into a file`, name)
			}
		}
	}
	for _, a := range d.Assignments {
		if a.Role == "" || (a.Group == "") == (a.Client == "") || a.Client != "" && !strings.Contains(a.Client, "/") {
			return d, errors.New("assignments: each has a role, and a group or a client, written as application/name")
		}
	}
	return d, errors.Join(
		known("applications", d.Applications, func() any { return new(authz.App) }, "clients", "policy"),
		known("roles", d.Roles, func() any { return new(authz.Role) }),
		known("groups", d.Groups, func() any { return new(directory.Group) }),
		known("connections", d.Connections, func() any { return new(api.ConnectionInput) }, "secret"),
		known("webhooks", d.Webhooks, func() any { return new(api.WebhookChange) }),
		known("mail_texts", d.MailTexts, func() any { return new(struct{ Subject, Body string }) }),
		known("sod_rules", d.SoDRules, func() any { return new(authz.SoDRule) }))
}

func strictly(raw []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("there is more than one JSON value")
	}
	return nil
}

// clientsOf returns the clients that an entry for an application names, or nil if it says nothing about them.
func clientsOf(app obj) (map[string]obj, error) {
	x, given := app["clients"]
	if !given {
		return nil, nil
	}
	all, ok := x.(obj)
	out := map[string]obj{}
	for name, c := range all {
		if out[name], _ = c.(obj); out[name] == nil {
			ok = false
		}
	}
	if !ok {
		return nil, errors.New("clients is an object with one object for each name")
	}
	return out, nil
}

// present is what the server has. Things are kept as it answers them, by the names that the file uses.
type present struct {
	settings                                        obj
	apps, roles, groups, conns, hooks, rules, texts map[string]obj
	clients                                         map[string]map[string]obj
	held                                            []obj // assignments to groups and service accounts
	heldAs                                          []assignment
}

// all reads every page of a list.
func (r remote) all(ctx context.Context, path string) (out []obj, err error) {
	for next := ""; ; {
		at := path
		if next != "" {
			at += "?after=" + url.QueryEscape(next)
		}
		p, err := r.get(ctx, at)
		if err != nil {
			return nil, err
		}
		items, _ := p["items"].([]any)
		for _, x := range items {
			if x, ok := x.(obj); ok {
				out = append(out, x)
			}
		}
		if next, _ = p["next"].(string); next == "" {
			return out, nil
		}
	}
}

// look reads the parts that the file is about, or everything.
func (r remote) look(ctx context.Context, want *desired) (now present, err error) {
	w := desired{Settings: obj{}, Applications: map[string]obj{}, Roles: map[string]obj{}, Groups: map[string]obj{}, Connections: map[string]obj{}, Webhooks: map[string]obj{}, SoDRules: map[string]obj{}, MailTexts: map[string]obj{}, Assignments: []assignment{}}
	if want != nil {
		w = *want
	}
	named := func(needed bool, path, key string) (map[string]obj, error) {
		out := map[string]obj{}
		if !needed {
			return out, nil
		}
		list, err := r.all(ctx, path)
		for _, x := range list {
			if strings.Contains(field(x, "client_id"), "/") { // it described itself, under any name it likes, and nobody set it up
				continue
			}
			name := field(x, key)
			if out[name] != nil {
				return nil, fmt.Errorf("two of the %s are called %q. Give one another name first", path, name)
			}
			out[name] = x
		}
		return out, err
	}
	if w.Settings != nil {
		t, err := r.get(ctx, "tenant")
		if err != nil {
			return now, err
		}
		now.settings, _ = t["settings"].(obj)
	}
	links := w.Assignments != nil
	for _, x := range []struct {
		into      *map[string]obj
		needed    bool
		path, key string
	}{
		{&now.apps, w.Applications != nil || links, "applications", "slug"},
		{&now.roles, w.Roles != nil, "roles", "name"},
		{&now.groups, w.Groups != nil || links, "groups", "name"},
		{&now.conns, w.Connections != nil, "connections", "slug"},
		{&now.hooks, w.Webhooks != nil, "webhooks", "url"},
		{&now.rules, w.SoDRules != nil, "sod-rules", "name"},
		{&now.texts, w.MailTexts != nil, "mail-texts", "name"},
	} {
		if *x.into, err = named(x.needed, x.path, x.key); err != nil {
			return now, err
		}
	}
	if w.MailTexts != nil {
		for _, l := range i18n.Languages {
			list, err := r.all(ctx, "mail-texts?language="+l.Code)
			if err != nil {
				return now, err
			}
			for _, x := range list {
				x["own"] = x["own"] == true && field(x, "language") == l.Code // and not only the one for all languages
				now.texts[field(x, "name")+"/"+l.Code] = x
			}
		}
	}
	delete(now.apps, ops.CLIClient)
	now.clients = map[string]map[string]obj{}
	for slug := range now.apps {
		_, about := w.Applications[slug]["clients"]
		if now.clients[slug], err = named(want == nil || about || links, "applications/"+url.PathEscape(slug)+"/clients", "settings.client_name"); err != nil {
			return now, err
		}
	}
	if !links {
		return now, nil
	}
	list, err := r.all(ctx, "assignments")
	if err != nil {
		return now, err
	}
	for _, x := range list {
		if x["source"] != nil || x["expires_at"] != nil {
			continue
		}
		if a, ok := now.assignment(x); ok {
			now.held, now.heldAs = append(now.held, x), append(now.heldAs, a)
		}
	}
	return now, nil
}

// assignment writes one with names. Those of people are left out.
func (now present) assignment(x obj) (a assignment, ok bool) {
	a.Role = field(x, "role")
	called := func(all map[string]obj, key, id string) (string, bool) {
		for name, x := range all {
			if field(x, key) == id {
				return name, true
			}
		}
		return "", false
	}
	id := field(x, "subject.id")
	if field(x, "subject.type") == "group" {
		a.Group, ok = called(now.groups, "id", id)
	} else {
		for slug, all := range now.clients {
			if name, found := called(all, "service_account_id", id); found {
				a.Client, ok = slug+"/"+name, true
			}
		}
	}
	id = field(x, "scope.id")
	switch typ := field(x, "scope.type"); typ {
	case "tenant":
	case "application":
		slug, _ := called(now.apps, "id", id)
		a.On = "application:" + slug
	case "group":
		name, _ := called(now.groups, "id", id)
		a.On = "group:" + name
	default:
		a.On = typ + ":" + id
	}
	return a, ok
}

// resolve is the reverse of assignment.
func (r remote) resolve(ctx context.Context, now present, a assignment) (obj, error) {
	var subject obj
	if a.Group != "" {
		g := now.groups[a.Group]
		if g == nil {
			return nil, fmt.Errorf("there is no group %q", a.Group)
		}
		subject = obj{"type": "group", "id": g["id"], "relation": "member"}
	} else {
		slug, name, _ := strings.Cut(a.Client, "/")
		c := now.clients[slug][name]
		if c["service_account_id"] == nil {
			return nil, fmt.Errorf("there is no client %q with an account of its own: its grant_types need client_credentials", a.Client)
		}
		subject = obj{"type": "user", "id": c["service_account_id"]}
	}
	on, err := r.scope(ctx, a.On)
	if name, ok := strings.CutPrefix(a.On, "group:"); ok && now.groups[name] != nil {
		on["id"] = now.groups[name]["id"]
	}
	return obj{"role": a.Role, "scope": on, "subject": subject}, err
}

// plan is what has to be done, in an order that works. extra is what the file does not name, within the parts that it has.
type plan struct {
	r           remote
	now         present
	todo, extra []change
}

func (p *plan) send(method, path string, in any) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := p.r.call(ctx, method, path, in)
		return err
	}
}

// create makes something and remembers it, because others may name it.
func (p *plan) create(path string, in obj, into map[string]obj, name string) func(context.Context) error {
	return func(ctx context.Context) error {
		x, err := p.r.call(ctx, http.MethodPost, path, in)
		into[name] = x
		return err
	}
}

func (p *plan) add(sign, what string, lines []string, do func(context.Context) error) {
	p.todo = append(p.todo, change{sign, what, lines, do})
}

func (p *plan) gone(what, path string) {
	p.extra = append(p.extra, change{"-", what, nil, p.send(http.MethodDelete, path, nil)})
}

// changes compares what there is with what is wanted.
func (r remote) changes(ctx context.Context, now present, want desired, dir string) (todo, extra []change, err error) {
	p := &plan{r: r, now: now}
	for _, slug := range slices.Sorted(maps.Keys(want.Applications)) {
		if err := p.application(ctx, slug, want.Applications[slug], dir); err != nil {
			return nil, nil, err
		}
	}
	for _, name := range byIncludes(want.Roles) {
		x, have, sign := want.Roles[name], p.now.roles[name], "~"
		if have == nil {
			sign = "+"
		}
		if d := differences(x, have, ""); len(d) > 0 || have == nil {
			p.add(sign, "role "+name, d, p.send(http.MethodPut, "roles/"+url.PathEscape(name), merged(only(have, "description", "permissions", "includes", "settings"), x)))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(want.Groups)) {
		x, have := want.Groups[name], p.now.groups[name]
		if have == nil {
			in := merged(obj{"kind": "group"}, x)
			in["name"] = name
			p.add("+", "group "+name, differences(x, nil, ""), p.create("groups", in, p.now.groups, name))
		} else if d := differences(x, have, ""); len(d) > 0 {
			p.add("~", "group "+name, d, p.send(http.MethodPatch, "groups/"+field(have, "id"), x))
		}
	}
	for _, slug := range slices.Sorted(maps.Keys(want.Connections)) {
		p.connection(slug, want.Connections[slug])
	}
	for _, at := range slices.Sorted(maps.Keys(want.Webhooks)) {
		x, have := want.Webhooks[at], p.now.hooks[at]
		if have == nil {
			in := merged(obj{"enabled": true}, x)
			in["url"] = at
			begin := p.create("webhooks", in, p.now.hooks, at)
			p.add("+", "webhook "+at, differences(x, nil, ""), func(ctx context.Context) error {
				err := begin(ctx)
				if err == nil {
					fmt.Println("     make its secret with: wardreeve api POST webhooks/" + field(p.now.hooks[at], "id") + "/secret {}")
				}
				return err
			})
		} else if d := differences(x, have, ""); len(d) > 0 {
			p.add("~", "webhook "+at, d, p.send(http.MethodPut, "webhooks/"+field(have, "id"), merged(only(have, "url", "events", "enabled"), x)))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(want.SoDRules)) {
		x, have := want.SoDRules[name], p.now.rules[name]
		in := merged(merged(obj{"max_held": 1.0}, only(have, "roles", "max_held")), x)
		in["name"] = name
		if have == nil {
			p.add("+", "separation of duties "+name, differences(x, nil, ""), p.send(http.MethodPost, "sod-rules", in))
		} else if d := differences(x, have, ""); len(d) > 0 {
			p.add("~", "separation of duties "+name, d, func(ctx context.Context) error { // the new one first, so that one always holds
				if err := p.send(http.MethodPost, "sod-rules", in)(ctx); err != nil {
					return err
				}
				return p.send(http.MethodDelete, "sod-rules/"+field(have, "id"), nil)(ctx)
			})
		}
	}
	for _, name := range slices.Sorted(maps.Keys(want.MailTexts)) {
		x, have := want.MailTexts[name], p.now.texts[name]
		if have == nil {
			return nil, nil, fmt.Errorf("mail_texts: there is no text %q", name)
		}
		if d := differences(x, have, ""); len(d) > 0 {
			p.add("~", "mail text "+name, d, p.send(http.MethodPut, textAt(name), merged(only(have, "subject", "body"), x)))
		}
	}
	for i, a := range want.Assignments {
		if a.On == "tenant" {
			a.On = ""
		}
		want.Assignments[i] = a
		if !slices.Contains(p.now.heldAs, a) && !slices.Contains(want.Assignments[:i], a) {
			p.add("+", "role "+a.String(), nil, func(ctx context.Context) error {
				in, err := p.r.resolve(ctx, p.now, a)
				if err != nil {
					return err
				}
				return p.send(http.MethodPost, "assignments", in)(ctx)
			})
		}
	}
	if d := differences(want.Settings, p.now.settings, ""); len(d) > 0 { // last: they can name an application
		p.add("~", "settings", d, p.send(http.MethodPatch, "tenant", obj{"settings": want.Settings}))
	}
	p.leftovers(want)
	return p.todo, p.extra, nil
}

// leftovers finds what the file does not name. Clients were found before, but whoever holds something goes after what is held.
func (p *plan) leftovers(want desired) {
	clients := p.extra
	p.extra = nil
	if want.Assignments != nil {
		for i, a := range p.now.heldAs {
			if !slices.Contains(want.Assignments, a) {
				p.extra = append(p.extra, change{"-", "role " + a.String(), nil, p.send(http.MethodPost, "assignments/remove", only(p.now.held[i], "role", "scope", "subject"))})
			}
		}
	}
	rest := func(want, now map[string]obj, what, path, key string, keep func(obj) bool) {
		if want == nil {
			return
		}
		for _, name := range slices.Sorted(maps.Keys(now)) {
			if x := now[name]; want[name] == nil && !keep(x) {
				p.gone(what+" "+name, path+"/"+url.PathEscape(field(x, key)))
			}
		}
	}
	none := func(obj) bool { return false }
	rest(want.SoDRules, p.now.rules, "separation of duties", "sod-rules", "id", none)
	rest(want.Webhooks, p.now.hooks, "webhook", "webhooks", "id", none)
	rest(want.Connections, p.now.conns, "connection", "connections", "id", none)
	if want.MailTexts != nil {
		for _, name := range slices.Sorted(maps.Keys(p.now.texts)) {
			if want.MailTexts[name] == nil && p.now.texts[name]["own"] == true {
				p.gone("mail text "+name, textAt(name))
			}
		}
	}
	rest(want.Groups, p.now.groups, "group", "groups", "id", managed)
	rest(want.Roles, p.now.roles, "role", "roles", "name", builtin)
	p.extra = append(p.extra, clients...)
	rest(want.Applications, p.now.apps, "application", "applications", "id", none)
}

func (p *plan) application(ctx context.Context, slug string, entry obj, dir string) error {
	x, path := maps.Clone(entry), "applications/"+url.PathEscape(slug)
	delete(x, "clients")
	delete(x, "policy")
	if have := p.now.apps[slug]; have == nil {
		in := merged(obj{"name": slug}, x)
		in["slug"] = slug
		p.add("+", "application "+slug, differences(x, nil, ""), p.create("applications", in, p.now.apps, slug))
	} else if d := differences(x, have, ""); len(d) > 0 {
		p.add("~", "application "+slug, d, p.send(http.MethodPatch, path, x))
	}
	if name, ok := entry["policy"].(string); ok {
		c, err := p.r.policyChange(ctx, p.now.apps[slug], slug, filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			return fmt.Errorf("policy of %s: %w", slug, err)
		}
		if c != nil {
			p.todo = append(p.todo, *c)
		}
	}
	if cs, _ := clientsOf(entry); cs != nil {
		p.clients(slug, path, cs)
	}
	return nil
}

// clients compares those of one application, whose address is path.
func (p *plan) clients(slug, path string, cs map[string]obj) {
	if p.now.clients[slug] == nil {
		p.now.clients[slug] = map[string]obj{}
	}
	all := p.now.clients[slug]
	for _, name := range slices.Sorted(maps.Keys(cs)) {
		set, what := maps.Clone(cs[name]), "client "+slug+"/"+name
		on, says := set["enabled"].(bool)
		delete(set, "enabled")
		patch := obj{"settings": set}
		if says {
			patch["enabled"] = on
		}
		have := all[name]
		if have == nil {
			in := merged(obj{}, set)
			in["client_name"] = name
			begin := p.create(path+"/clients", in, all, name)
			p.add("+", what, differences(set, nil, ""), func(ctx context.Context) error {
				if err := begin(ctx); err != nil {
					return err
				}
				id := field(all[name], "client_id")
				if field(all[name], "settings.token_endpoint_auth_method") != "none" && all[name]["client_secret"] != nil {
					fmt.Println("     its ID is", id+"; make a secret with: wardreeve client secret", slug, id)
					delete(all[name], "client_secret")
				}
				if says && !on {
					return p.send(http.MethodPatch, path+"/clients/"+url.PathEscape(id), obj{"enabled": false})(ctx)
				}
				return nil
			})
		} else if d := differences(patch, have, ""); len(d) > 0 {
			p.add("~", what, d, p.send(http.MethodPatch, path+"/clients/"+url.PathEscape(field(have, "client_id")), patch))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(all)) {
		if _, named := cs[name]; !named {
			p.gone("client "+slug+"/"+name, path+"/clients/"+url.PathEscape(field(all[name], "client_id")))
		}
	}
}

func (p *plan) connection(slug string, entry obj) {
	x, have, sign := maps.Clone(entry), p.now.conns[slug], "~"
	variable, secret := x["secret"].(obj)
	delete(x, "secret")
	d := differences(x, have, "")
	if secret && have["has_secret"] != true {
		d = append(d, "secret: from "+field(variable, "env"))
	}
	method, path := http.MethodPatch, "connections/"+field(have, "id")
	if have == nil {
		sign, method, path, x = "+", http.MethodPost, "connections", merged(obj{"name": slug, "enabled": true}, x)
		x["slug"] = slug
	} else if len(d) == 0 {
		return
	}
	p.add(sign, "connection "+slug, d, func(ctx context.Context) error {
		if secret { // the server wants it again when the address changes
			if x["secret"] = os.Getenv(field(variable, "env")); x["secret"] == "" {
				return fmt.Errorf("the variable %s is empty", field(variable, "env"))
			}
		}
		return p.send(method, path, x)(ctx)
	})
}

// textAt is where the API has a text: "invite" is for all languages, and "invite/fr" for one.
func textAt(name string) string {
	name, lang, one := strings.Cut(name, "/")
	at := "mail-texts/" + url.PathEscape(name)
	if one {
		at += "?language=" + url.QueryEscape(lang)
	}
	return at
}

func managed(group obj) bool { return !empty(group["managed_by"]) }
func builtin(role obj) bool  { return role["builtin"] == true }

// policyChange compares the files with the active version.
func (r remote) policyChange(ctx context.Context, app obj, slug, dir string) (*change, error) {
	p, err := readPolicy(dir)
	if err != nil {
		return nil, err
	}
	if _, outcomes, problems := authz.Inspect(slug, 0, p.Model, p.Policies, p.Scenarios); len(problems) > 0 {
		return nil, fmt.Errorf("%v; wardreeve policy test says more", problems[0])
	} else if i := slices.IndexFunc(outcomes, func(o authz.Outcome) bool { return !o.Passed }); i >= 0 {
		return nil, fmt.Errorf("the scenario %q fails; wardreeve policy test says more", outcomes[i].Name)
	}
	base, lines := "applications/"+url.PathEscape(slug)+"/versions", []string{"from " + dir}
	if n := app["active_version"]; n != nil {
		have, err := r.get(ctx, base+"/"+field(app, "active_version"))
		if err != nil {
			return nil, err
		}
		lines = nil
		text, _ := have["policies"].(string)
		var model, scenarios any
		json.Unmarshal(p.Model, &model)
		json.Unmarshal(p.Scenarios, &scenarios)
		for name, equal := range map[string]bool{modelFile: reflect.DeepEqual(model, have["model"]), policyFile: p.Policies == text, scenariosFile: reflect.DeepEqual(scenarios, have["scenarios"])} {
			if !equal {
				lines = append(lines, name+" is different")
			}
		}
		if slices.Sort(lines); len(lines) == 0 {
			return nil, nil
		}
	}
	return &change{"~", "policy of " + slug, lines, func(ctx context.Context) error {
		p.Note = "wardreeve state apply"
		v, err := r.call(ctx, http.MethodPost, base, p)
		for _, step := range []string{"submit", "activate"} {
			if err == nil {
				_, err = r.call(ctx, http.MethodPost, base+"/"+field(v, "version")+"/"+step, nil)
			}
		}
		return err
	}}, nil
}

// byIncludes orders roles so that those that others include come first.
func byIncludes(roles map[string]obj) (out []string) {
	seen := map[string]bool{}
	var visit func(string)
	visit = func(name string) {
		if x := roles[name]; x != nil && !seen[name] {
			seen[name] = true
			in, _ := x["includes"].([]any)
			for _, i := range in {
				visit(fmt.Sprint(i))
			}
			out = append(out, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(roles)) {
		visit(name)
	}
	return out
}

func only(x obj, keys ...string) obj {
	out := obj{}
	for _, k := range keys {
		if v, ok := x[k]; ok {
			out[k] = v
		}
	}
	return out
}

// merged is JSON Merge Patch. It leaves both as they are.
func merged(old, patch obj) obj {
	out := obj{}
	maps.Copy(out, old)
	for k, v := range patch {
		if v == nil {
			delete(out, k)
		} else if p, ok := v.(obj); ok {
			o, _ := out[k].(obj)
			out[k] = merged(o, p)
		} else {
			out[k] = v
		}
	}
	return out
}

// differences lists what a patch would change. Nothing, zero and false are the same: the API leaves them out.
func differences(want, have obj, at string) (out []string) {
	for _, k := range slices.Sorted(maps.Keys(want)) {
		w, h := want[k], have[k]
		if p, ok := w.(obj); ok {
			o, _ := h.(obj)
			out = append(out, differences(p, o, at+k+".")...)
		} else if !(empty(w) && empty(h)) && !reflect.DeepEqual(ordered(w), ordered(h)) {
			a, _ := json.Marshal(h)
			b, _ := json.Marshal(w)
			line := at + k + ": "
			if !empty(h) {
				line += string(a) + " -> "
			}
			out = append(out, line+string(b))
		}
	}
	return out
}

func empty(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case []any:
		return len(v) == 0
	case obj:
		return len(v) == 0
	default:
		return v == "" || v == false || v == 0.0
	}
}

// ordered sorts a list of words: for scopes, permissions and addresses the order says nothing.
func ordered(v any) any {
	list, ok := v.([]any)
	if !ok || slices.ContainsFunc(list, func(x any) bool { _, word := x.(string); return !word }) {
		return v
	}
	list = slices.Clone(list)
	slices.SortFunc(list, func(a, b any) int { return strings.Compare(a.(string), b.(string)) })
	return list
}

// full drops what is empty.
func full(x obj) obj {
	out := obj{}
	for k, v := range x {
		if o, ok := v.(obj); ok {
			v = full(o)
		}
		if !empty(v) {
			out[k] = v
		}
	}
	return out
}

// write makes the file, and a directory for each active policy beside it.
func (now present) write(ctx context.Context, r remote, name string) error {
	out := desired{Settings: full(now.settings), Applications: map[string]obj{}, Roles: map[string]obj{}, Groups: map[string]obj{}, Connections: map[string]obj{}, Webhooks: map[string]obj{}, SoDRules: map[string]obj{}, MailTexts: map[string]obj{}, Assignments: now.heldAs}
	if b, ok := out.Settings["branding"].(obj); ok {
		delete(b, "logo") // a picture, which is uploaded
	}
	for slug, a := range now.apps {
		x := full(only(a, "name", "audience", "settings"))
		cs := obj{}
		for name, c := range now.clients[slug] {
			set := full(only(c, "settings"))["settings"].(obj)
			delete(set, "client_name")
			if c["enabled"] == false {
				set["enabled"] = false
			}
			cs[name] = set
		}
		x["clients"] = cs
		if a["active_version"] != nil {
			var v policyFiles
			if _, err := r.Do(ctx, http.MethodGet, "/api/v1/applications/"+url.PathEscape(slug)+"/versions/"+field(a, "active_version"), nil, &v); err != nil {
				return err
			}
			if err := writePolicy(filepath.Join(filepath.Dir(name), "policies", slug), v); err != nil {
				return err
			}
			x["policy"] = "policies/" + slug
		}
		out.Applications[slug] = x
	}
	for k, x := range now.roles {
		if !builtin(x) {
			out.Roles[k] = full(only(x, "description", "permissions", "includes", "settings"))
		}
	}
	for k, x := range now.groups {
		if !managed(x) {
			out.Groups[k] = full(only(x, "kind", "description", "attributes"))
		}
	}
	for k, x := range now.conns {
		c := full(only(x, "kind", "name", "settings"))
		c["enabled"] = x["enabled"]
		if x["has_secret"] == true && field(x, "settings.client_auth") != "key" {
			c["secret"] = obj{"env": strings.ToUpper(strings.ReplaceAll(k, "-", "_")) + "_SECRET"}
		}
		out.Connections[k] = c
	}
	for k, x := range now.hooks {
		out.Webhooks[k] = only(x, "events", "enabled")
	}
	for k, x := range now.rules {
		out.SoDRules[k] = only(x, "roles", "max_held")
	}
	for k, x := range now.texts {
		if x["own"] == true {
			out.MailTexts[k] = only(x, "subject", "body")
		}
	}
	slices.SortFunc(out.Assignments, func(a, b assignment) int { return strings.Compare(a.String(), b.String()) })
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(out); err != nil {
		return err
	}
	return os.WriteFile(name, b.Bytes(), 0o644)
}

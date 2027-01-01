// Package client is the Go library for applications that use Wardreeve: it checks the access tokens
// that people bring, asks for decisions, and maintains relationships.
//
//	c, err := client.New("https://id.example.com/t/acme", client.Options{ClientID: "...", ClientSecret: "...", Audience: "https://docs.example.com"})
//	http.Handle("/documents/", c.Authenticate(documents))
//	...
//	d, err := c.Check(ctx, client.Question{Token: client.Token(ctx), Action: "read", Resource: client.Resource{Type: "docs.document", ID: id}})
//	if err != nil || !d.Allowed { // an error is never a permit
package client

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Options say who the application is. Give a client ID and secret, or an API token, or Source.
type Options struct {
	ClientID, ClientSecret string
	APIToken               string                                // agt_..., for scripts
	Source                 func(context.Context) (string, error) // makes access tokens, instead of the above
	Scopes                 []string                              // for the client's own tokens; default authz.check and authz.write
	Audience               string                                // what tokens for this application must name; needed by Verify
	Described              bool                                  // the application serves what Describe returns: Authenticate says where
	HTTP                   *http.Client                          // default: a client with a timeout of 10 seconds
	Attempts               int                                   // for requests that are safe to repeat; default 3
	Agent                  string                                // address of an agent beside the application, such as http://127.0.0.1:8181: Check and CheckAll ask it
	AgentToken             string                                // WARDREEVE_AGENT_TOKEN of the agent, if it has one
	RequestID              func(context.Context) string          // the ID of the request that the application is answering: goes along, and into the server's log
	Observe                func(context.Context, Exchange)       // hears of every request to the API, for logs, metrics and traces. It must be quick
}

// Exchange is one request to the API and what came back. It holds no token and no body.
type Exchange struct {
	Method, Path string
	Attempt      int    // 1 for the first
	Status       int    // 0 without an answer
	RequestID    string // under which the server's log and audit log have it
	Duration     time.Duration
	Err          error // of the connection
}

// Client is safe for concurrent use. Make one and keep it.
type Client struct {
	issuer string
	o      Options

	mu       sync.Mutex
	token    string
	expires  time.Time
	granting shared[string]

	keys  keySet
	agent *Client // nil: ask the server

	browser Browser // that an Account is used from
}

// New makes a client. issuer is the address of the tenant, as in its tokens.
func New(issuer string, o Options) (*Client, error) {
	addresses := []string{issuer}
	if o.Agent != "" {
		addresses = append(addresses, o.Agent)
	}
	for _, s := range addresses {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")) {
			return nil, fmt.Errorf("wardreeve: %q is not an https address", s)
		}
	}
	own := http.Client{Timeout: 10 * time.Second}
	if o.HTTP != nil {
		own = *o.HTTP
	}
	if own.Transport == nil {
		own.Transport = transport()
	}
	if own.CheckRedirect == nil {
		own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // tokens go nowhere else
	}
	o.HTTP = &own
	if o.Attempts == 0 {
		o.Attempts = 3
	}
	if o.Scopes == nil {
		o.Scopes = []string{"authz.check", "authz.write"}
	}
	c := &Client{issuer: strings.TrimRight(issuer, "/"), o: o}
	c.keys.fetch = c.fetchKeys
	if o.Agent != "" {
		c.agent = &Client{issuer: strings.TrimRight(o.Agent, "/"), o: Options{HTTP: o.HTTP, Attempts: o.Attempts, RequestID: o.RequestID, Observe: o.Observe, Source: func(context.Context) (string, error) { return o.AgentToken, nil }}}
	}
	return c, nil
}

// transport is the usual one, but keeps as many connections as an application needs that asks many questions at once.
// The usual one keeps two for each server and opens a new one for nearly every other question.
var transport = sync.OnceValue(func() http.RoundTripper {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok { // the application has put its own in its place
		return http.DefaultTransport
	}
	t = t.Clone()
	t.MaxIdleConnsPerHost = t.MaxIdleConns
	return t
})

// Error is a refusal by the server (RFC 9457).
type Error struct {
	Status   int             `json:"status"`
	Code     string          `json:"code"`
	Detail   string          `json:"detail"`
	Required []Obligation    `json:"required,omitempty"` // what the person would have to do
	Findings json.RawMessage `json:"findings,omitempty"`

	RequestID string `json:"-"` // under which the server's log has the request
}

func (e *Error) Error() string {
	return fmt.Sprintf("wardreeve: %s (%s, %d)", e.Detail, e.Code, e.Status)
}

// ---------------------------------------------------------------- decisions

// Resource is what somebody wants to act on.
type Resource struct {
	Type       string         `json:"type"` // application.type, such as docs.document
	ID         string         `json:"id"`
	Attributes map[string]any `json:"attributes,omitempty"`
	Parents    []Ref          `json:"parents,omitempty"`
}

// Ref names an object.
type Ref struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Question asks whether somebody may do something.
type Question struct {
	Token      string         `json:"token,omitempty"`     // the person's access token: identity and sign-in are taken from it
	Principal  string         `json:"principal,omitempty"` // or the ID of a user or service
	Action     string         `json:"action"`
	Resource   Resource       `json:"resource"`
	Context    map[string]any `json:"context,omitempty"`
	Supports   []string       `json:"supports,omitempty"` // kinds of obligations this application carries out
	Capability string         `json:"capability,omitempty"`
	OnBehalfOf string         `json:"on_behalf_of,omitempty"`
	Explain    bool           `json:"explain,omitempty"`
}

// String leaves out the tokens, which do not belong in a log.
func (q Question) String() string {
	return fmt.Sprintf("Question[%s, %s, %v]", q.Principal, q.Action, q.Resource)
}

// Obligation is a condition of a permit.
type Obligation struct {
	Kind string   `json:"kind"`
	Args []string `json:"args,omitempty"`
}

// Decision is the answer. Only Allowed permits anything, together with its obligations.
type Decision struct {
	Allowed     bool            `json:"allowed"`
	Result      string          `json:"result"` // allow, deny or indeterminate
	Reason      string          `json:"reason"`
	Message     string          `json:"message,omitempty"`
	Required    []Obligation    `json:"required,omitempty"`    // what would turn a refusal into a permit
	Obligations []Obligation    `json:"obligations,omitempty"` // what must be done with a permit
	Revision    string          `json:"revision,omitempty"`
	Version     int             `json:"policy_version,omitempty"`
	Explanation json.RawMessage `json:"explanation,omitempty"`
}

// UnmarshalJSON refuses an answer without a verdict: that is an error, not a refusal.
func (d *Decision) UnmarshalJSON(b []byte) error {
	type plain Decision
	x := struct {
		Allowed *bool `json:"allowed"`
		*plain
	}{plain: (*plain)(d)}
	if err := json.Unmarshal(b, &x); err != nil {
		return err
	}
	if x.Allowed == nil {
		return errors.New("wardreeve: the answer has no verdict")
	}
	d.Allowed = *x.Allowed
	return nil
}

// Obligation returns the arguments of an obligation, and whether there is one of this kind.
func (d Decision) Obligation(kind string) ([]string, bool) {
	for _, o := range d.Obligations {
		if o.Kind == kind {
			return o.Args, true
		}
	}
	return nil, false
}

// Visible returns what the obligations mask_fields and limit_fields leave of a record: hidden fields are null, and if only
// some may be shown, the others are missing. Name both kinds in Question.Supports. Only fields at the top are looked at. A
// refusal shows nothing: it is an error.
func (d Decision) Visible(record map[string]any) (map[string]any, error) {
	if !d.Allowed {
		return nil, errors.New("wardreeve: a refusal shows nothing")
	}
	out := maps.Clone(record)
	for _, o := range d.Obligations { // more than one of a kind, if several permits let a request through
		switch {
		case o.Kind == "limit_fields": // none at all, if two policies have no field in common
			maps.DeleteFunc(out, func(k string, _ any) bool { return !slices.Contains(o.Args, k) })
		case o.Kind == "mask_fields" && len(o.Args) == 0:
			return nil, errors.New("wardreeve: the decision does not say which fields to hide")
		case o.Kind == "mask_fields":
			for _, k := range o.Args {
				if _, ok := out[k]; ok {
					out[k] = nil
				}
			}
		}
	}
	return out, nil
}

// Check asks one question.
func (c *Client) Check(ctx context.Context, q Question) (Decision, error) {
	ds, err := c.CheckAll(ctx, "", q)
	if err != nil {
		return Decision{}, err
	}
	return ds[0], nil
}

// CheckAll asks up to 200 questions, all answered from the same state. With a revision that a
// change returned, older data refuses.
func (c *Client) CheckAll(ctx context.Context, minRevision string, qs ...Question) ([]Decision, error) {
	var out struct{ Decisions []Decision }
	in := map[string]any{"requests": qs}
	if minRevision != "" {
		in["min_revision"] = minRevision
	}
	from := c
	if c.agent != nil {
		from = c.agent
	}
	if _, err := from.send(ctx, true, http.MethodPost, "/api/v1/check", in, &out); err != nil {
		return nil, err
	}
	if len(out.Decisions) != len(qs) {
		return nil, errors.New("wardreeve: the server did not answer every question")
	}
	return out.Decisions, nil
}

// Objects tells which objects of a type somebody may act on. It doubles as a filter for the
// application's own query: one of IDs; or All, or inside one of Under, but then neither one of Except nor inside one.
// Check the conditional ones one by one, also if All or Under would include them. Allows does this for one object.
type Objects struct {
	All         bool     `json:"all"`
	AllIf       bool     `json:"all_conditional"`
	IDs         []string `json:"ids"`
	Conditional []string `json:"conditional_ids"`
	Under       []Ref    `json:"under"`
	UnderIf     []Ref    `json:"under_conditional"`
	Except      []Ref    `json:"except"`
	Complete    bool     `json:"complete"`
	Revision    string   `json:"revision"`
}

// Allows says whether an object is in the list. inside names everything that it lies in, also the outer containers. If it is
// not sure, only Check can tell. A sure no can be too strict, never a yes, for an object in several containers that only
// the application knows.
func (o Objects) Allows(object Ref, inside ...Ref) (yes, sure bool) {
	in := func(list []Ref) bool {
		return slices.ContainsFunc(list, func(x Ref) bool { return slices.Contains(inside, x) })
	}
	switch under, maybe := in(o.Under), in(o.UnderIf); {
	case slices.Contains(o.IDs, object.ID):
		// Wardreeve looked at it, but perhaps did not know that it lies in something that matters.
		sure = !in(o.Except) && !maybe
		return sure, sure
	case slices.Contains(o.Conditional, object.ID) || !o.Complete:
		return false, false
	case slices.Contains(o.Except, object) || in(o.Except):
		return false, !under && !maybe // or what it lies in disagrees
	case maybe || o.AllIf:
		return false, false
	default:
		return o.All || under, true
	}
}

// ListObjects answers "which objects may they act on?" The ID in the resource is ignored.
func (c *Client) ListObjects(ctx context.Context, q Question) (out Objects, err error) {
	_, err = c.send(ctx, true, http.MethodPost, "/api/v1/list-objects", q, &out)
	return out, err
}

// ---------------------------------------------------------------- relationships

// Tuple says that a subject has a relation to an object.
type Tuple struct {
	Object    Ref        `json:"object"`
	Relation  string     `json:"relation"`
	Subject   Subject    `json:"subject"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// Subject is a user, a group's members (type group, relation member), or another object.
type Subject struct {
	Type     string `json:"type"`
	ID       string `json:"id"`
	Relation string `json:"relation,omitempty"`
}

// Write adds and removes relationships of an application in one step and returns the revision, to
// be given to CheckAll by whoever must see the change. Writing the same again changes nothing.
func (c *Client) Write(ctx context.Context, app string, add, remove []Tuple) (revision string, err error) {
	return c.send(ctx, true, http.MethodPost, "/api/v1/applications/"+url.PathEscape(app)+"/relations", map[string]any{"add": add, "remove": remove}, nil)
}

// Forget removes every relationship of a deleted object. The type is without the application's name.
func (c *Client) Forget(ctx context.Context, app, typ, id string) error {
	_, err := c.Do(ctx, http.MethodDelete, "/api/v1/applications/"+url.PathEscape(app)+"/objects/"+url.PathEscape(typ)+"/"+url.PathEscape(id), nil, nil)
	return err
}

// Name says what objects of a type are called, by their IDs, so that whoever manages access finds and
// recognizes them: at most 1000 at a time. An empty name forgets it. The type is without the
// application's name.
func (c *Client) Name(ctx context.Context, app, typ string, names map[string]string) error {
	objects := make([]map[string]string, 0, len(names))
	for id, name := range names {
		objects = append(objects, map[string]string{"type": typ, "id": id, "name": name})
	}
	_, err := c.Do(ctx, http.MethodPut, "/api/v1/applications/"+url.PathEscape(app)+"/objects", map[string]any{"objects": objects}, nil)
	return err
}

// ---------------------------------------------------------------- transport

// Do sends any request of the API, described in its OpenAPI document. in and out are JSON values or
// nil. Requests that change something are not repeated, except PUT and DELETE.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) (revision string, err error) {
	return c.send(ctx, method != http.MethodPost && method != http.MethodPatch, method, path, in, out)
}

// dots are steps in a path that lead to another address: what belongs there is an ID, and no ID looks like them.
var dots = regexp.MustCompile(`(?i)(^|/)(\.|%2e){1,2}([/?#]|$)`)

func (c *Client) send(ctx context.Context, again bool, method, path string, in, out any) (string, error) {
	if dots.MatchString(path) {
		return "", fmt.Errorf("wardreeve: %q is not an ID", path[strings.LastIndex(path, "/")+1:])
	}
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return "", err
		}
	}
	renewed := false
	for n := 1; ; n++ {
		token, err := c.access(ctx)
		if err != nil {
			return "", err
		}
		r, err := http.NewRequestWithContext(ctx, method, c.issuer+path, bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		r.Header.Set("Authorization", "Bearer "+token)
		if in != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		if c.o.RequestID != nil {
			if id := c.o.RequestID(ctx); id != "" {
				r.Header.Set("X-Request-Id", id)
			}
		}
		if c.browser.IP != "" {
			r.Header.Set("X-Browser-IP", c.browser.IP)
		}
		if c.browser.UserAgent != "" {
			r.Header.Set("X-Browser-Agent", c.browser.UserAgent)
		}
		if l, _ := ctx.Value(languages{}).(string); cmp.Or(l, c.browser.Languages) != "" {
			r.Header.Set("Accept-Language", cmp.Or(l, c.browser.Languages))
		}
		start := time.Now()
		status, head, raw, err := c.roundTrip(r)
		if c.o.Observe != nil {
			c.o.Observe(ctx, Exchange{method, path, n, status, head.Get("X-Request-Id"), time.Since(start), err})
		}
		if err == nil && status < 300 {
			if out != nil && len(raw) > 0 {
				err = json.Unmarshal(raw, out)
			}
			return head.Get("X-Authz-Revision"), err
		}
		if err == nil {
			e := &Error{Status: status, Code: "http", Detail: http.StatusText(status)}
			json.Unmarshal(raw, e)
			e.Status, e.RequestID, err = status, head.Get("X-Request-Id"), e
			if status == http.StatusUnauthorized && !renewed && c.forget(token) {
				renewed = true // revoked or expired early: one more try with a new token
				continue
			}
			if !passing(status) {
				return "", err
			}
		}
		if !again || n >= c.o.Attempts || ctx.Err() != nil {
			return "", err
		}
		wait := pause(n)
		if s, e := strconv.Atoi(head.Get("Retry-After")); e == nil && s >= 0 && s <= 30 {
			wait = time.Duration(s) * time.Second
		}
		select {
		case <-ctx.Done():
			return "", err
		case <-time.After(wait):
		}
	}
}

func (c *Client) roundTrip(r *http.Request) (int, http.Header, []byte, error) {
	a, err := c.o.HTTP.Do(r)
	if err != nil {
		return 0, http.Header{}, nil, err
	}
	defer a.Body.Close()
	const most = 64 << 20
	raw, err := io.ReadAll(io.LimitReader(a.Body, most+1))
	if err == nil && len(raw) > most {
		err = errors.New("wardreeve: the answer is larger than 64 MiB")
	}
	return a.StatusCode, a.Header, raw, err
}

// access returns a token for the API, the same one until shortly before it expires.
func (c *Client) access(ctx context.Context) (string, error) {
	switch {
	case c.o.Source != nil:
		return c.o.Source(ctx)
	case c.o.APIToken != "":
		return c.o.APIToken, nil
	}
	known := func() string {
		c.mu.Lock()
		defer c.mu.Unlock()
		if time.Now().Before(c.expires) {
			return c.token
		}
		return ""
	}
	if t := known(); t != "" {
		return t, nil
	}
	return c.granting.do(ctx, func(ctx context.Context) (string, error) {
		for n := 1; ; n++ {
			if t := known(); t != "" { // somebody asked just before
				return t, nil
			}
			one, cancel := context.WithTimeout(ctx, 10*time.Second)
			t, err := c.Grant(one, url.Values{"grant_type": {"client_credentials"}, "scope": {strings.Join(c.o.Scopes, " ")}, "resource": {c.issuer + "/api"}})
			cancel()
			if err == nil {
				life := time.Duration(t.ExpiresIn) * time.Second
				c.mu.Lock()
				c.token, c.expires = t.AccessToken, time.Now().Add(life-min(life/5, 30*time.Second))
				c.mu.Unlock()
				return t.AccessToken, nil
			}
			if e, ok := errors.AsType[*OAuthError](err); n >= c.o.Attempts || ok && !passing(e.Status) {
				return "", err
			}
			time.Sleep(pause(n))
		}
	})
}

// passing reports an answer that another try may change.
func passing(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// pause is how long to wait after the nth try.
func pause(n int) time.Duration {
	p := time.Duration(100<<n) * time.Millisecond
	return p/2 + rand.N(p/2)
}

// shared is a question that everybody who needs the answer at the same moment asks together. Each waits as long as its own
// context says, and the question goes on for the others.
type shared[T any] struct {
	mu  sync.Mutex
	now *flight[T]
}

type flight[T any] struct {
	done   chan struct{}
	answer T
	err    error
}

func (s *shared[T]) do(ctx context.Context, ask func(context.Context) (T, error)) (T, error) {
	s.mu.Lock()
	f := s.now
	if f == nil {
		f = &flight[T]{done: make(chan struct{})}
		s.now = f
		go func() {
			f.answer, f.err = ask(context.WithoutCancel(ctx))
			s.mu.Lock()
			s.now = nil
			s.mu.Unlock()
			close(f.done)
		}()
	}
	s.mu.Unlock()
	select {
	case <-f.done:
		return f.answer, f.err
	case <-ctx.Done():
		var none T
		return none, ctx.Err()
	}
}

// forget drops a token that the server refused, and reports whether a new one can be had.
func (c *Client) forget(token string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if token != c.token {
		return c.token != ""
	}
	c.expires = time.Time{}
	return true
}

// Tokens is an answer of the token endpoint.
type Tokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
}

// String leaves out the tokens, which do not belong in a log.
func (t Tokens) String() string { return "Tokens[" + t.Scope + "]" }

// OAuthError is a refusal by the token endpoint.
type OAuthError struct {
	Status int    `json:"-"`
	Code   string `json:"error"`
	Detail string `json:"error_description"`
}

func (e *OAuthError) Error() string { return "wardreeve: " + e.Detail + " (" + e.Code + ")" }

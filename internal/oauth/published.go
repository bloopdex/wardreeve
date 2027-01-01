package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

// Published clients describe themselves in a document on the web, whose address is their ID
// (draft-ietf-oauth-client-id-metadata-document-03). An application says from which hosts it takes them
// and what they may ask for. Nobody here has looked at such a client, so people are asked every time.
//
// The row in the table clients belongs to the application that let it in first; which application
// counts is decided by what a request is for (see at).

const (
	documentSize  = 5 << 10
	documentShort = 5 * time.Minute // how long a document counts at least, and at most
	documentLong  = 24 * time.Hour
	documentUsual = time.Hour
	manyUnused    = 1000 // clients that nobody has allowed yet; the hourly cleanup removes them
)

func published(id string) bool {
	return strings.HasPrefix(id, "https://") || strings.HasPrefix(id, "http://")
}

// document is what a client publishes about itself. What Wardreeve has no use for is ignored.
type document struct {
	ClientID     string              `json:"client_id"`
	Name         string              `json:"client_name"`
	URI          string              `json:"client_uri"`
	RedirectURIs []string            `json:"redirect_uris"`
	Grants       []string            `json:"grant_types"`
	Responses    []string            `json:"response_types"`
	Auth         string              `json:"token_endpoint_auth_method"`
	Auths        []string            `json:"token_endpoint_auth_methods_supported"`
	JWKS         *jose.JSONWebKeySet `json:"jwks"`
	JWKSURI      string              `json:"jwks_uri"`
	Secret       any                 `json:"client_secret"`
	SecretEnds   any                 `json:"client_secret_expires_at"`
}

func refuse(why string) *Error {
	return fail("invalid_client", "The description of this application cannot be used: "+why+".")
}

// errOther: the address now describes another client, so whoever held grants under it is gone.
var errOther = refuse("it is about another client")

var errNotNow = &Error{Code: "temporarily_unavailable", Desc: "The description of this application cannot be read at the moment. Please try again.", Status: http.StatusServiceUnavailable}

// checkID validates the address of a document. It is compared as it is written, so nothing is normalized.
func (s *Server) checkID(id string, site Site) (*url.URL, error) {
	u, err := url.Parse(id)
	if err != nil || len(id) > 512 || u.User != nil || strings.ContainsAny(id, "#\\ ") || u.Path == "" || u.Path == "/" || u.Host == "" || u.Host != strings.ToLower(u.Host) || strings.ContainsFunc(u.Host, func(r rune) bool { return r > unicode.MaxASCII }) { // xn--..., so that no letter looks like another on the page
		return nil, refuse("its address is not valid")
	}
	for part := range strings.SplitSeq(u.Path, "/") {
		if part == "." || part == ".." {
			return nil, refuse("its address is not valid")
		}
	}
	own, err := url.Parse(site.Origin)
	if err != nil || s.Net.CheckURL(id) != nil || u.Hostname() == own.Hostname() {
		return nil, refuse("its address is not allowed")
	}
	return u, nil
}

// settings turns a document into those of a client.
func (d document) settings(id string, u *url.URL) (Settings, error) {
	switch {
	case d.ClientID != id:
		return Settings{}, errOther
	case d.Secret != nil || d.SecretEnds != nil:
		return Settings{}, refuse("it contains a secret, which everybody can read")
	case d.JWKS != nil && d.JWKSURI != "":
		return Settings{}, refuse("it has both jwks and jwks_uri")
	}
	out := Settings{Name: clean(d.Name), URI: d.URI, JWKS: d.JWKS, JWKSURI: d.JWKSURI}
	if out.Name == "" {
		out.Name = u.Host
	}
	if p, err := url.Parse(d.URI); err != nil || p.Scheme != "https" || p.Host == "" {
		out.URI = "" // only shown, and so no reason to refuse
	}
	offered := d.Auths
	if len(offered) == 0 {
		offered = []string{d.Auth}
	} else if d.Auth != "" && !slices.Contains(offered, d.Auth) {
		return Settings{}, refuse("its methods of authentication contradict each other")
	}
	switch {
	case slices.ContainsFunc(offered, func(a string) bool { return strings.HasPrefix(a, "client_secret") }):
		return Settings{}, refuse("it uses a secret, which cannot be agreed on this way")
	case slices.Contains(offered, "private_key_jwt"):
		out.Auth = "private_key_jwt"
	case slices.Contains(offered, "none"), slices.Equal(offered, []string{""}):
		out.Auth = "none"
	default:
		return Settings{}, refuse("none of its methods of authentication is supported")
	}
	if d.Grants == nil {
		d.Grants = []string{grantCode}
	}
	if d.Responses != nil && !slices.Contains(d.Responses, "code") || !slices.Contains(d.Grants, grantCode) {
		return Settings{}, refuse("it does not use the code flow")
	}
	out.Grants = []string{grantCode}
	if slices.Contains(d.Grants, grantRefresh) {
		out.Grants = append(out.Grants, grantRefresh)
	}
	for _, r := range d.RedirectURIs {
		if len(out.RedirectURIs) < 20 && checkRedirect(r) == nil && ownRedirect(r, u) {
			out.RedirectURIs = append(out.RedirectURIs, r)
		}
	}
	if len(out.RedirectURIs) == 0 {
		return Settings{}, refuse("none of its redirect addresses is on its own host or on the person's device")
	}
	return out, nil
}

// ownRedirect accepts addresses of the document's own host, of the person's own machine, and schemes that
// are the host's name turned around. Otherwise a stranger's document could lead to somebody else's page.
func ownRedirect(s string, u *url.URL) bool {
	r, err := url.Parse(s)
	if err != nil {
		return false
	}
	if r.Host != "" {
		return loopback(r) || r.Scheme == u.Scheme && r.Host == u.Host
	}
	labels := strings.Split(r.Scheme, ".")
	slices.Reverse(labels)
	name := strings.Join(labels, ".")
	return name == u.Hostname() || strings.HasSuffix(name, "."+u.Hostname())
}

// clean keeps the text of a stranger from being invisible, turned around or too long on a page.
func clean(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == utf8.RuneError || r == 0x2800 || !unicode.IsPrint(r) || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
	}), " ")
	if r := []rune(s); len(r) > 24 {
		s = string(r[:24]) + "…"
	}
	return s
}

// localhostAllowed lets programs on the person's machine choose their port also when they say localhost,
// as published clients do. redirectAllowed does it for addresses.
func localhostAllowed(list []string, got string) bool {
	g, err := url.Parse(got)
	if err != nil || g.Scheme != "http" || g.Hostname() != "localhost" || g.User != nil {
		return false
	}
	return slices.ContainsFunc(list, func(s string) bool {
		r, err := url.Parse(s)
		return err == nil && r.Scheme == "http" && r.Hostname() == "localhost" && got == strings.Replace(s, r.Host, g.Host, 1)
	})
}

// lets reports whether an application takes clients from the host.
func lets(p *authz.PublishedClients, host string) bool {
	return p != nil && slices.ContainsFunc(p.Hosts, func(h string) bool {
		tail, wild := strings.CutPrefix(h, "*")
		return h == host || wild && strings.HasSuffix(host, tail)
	})
}

// opened are the applications that take published clients.
func opened(ctx context.Context, tx *db.Tx) ([]authz.App, error) {
	apps, err := authz.Apps(ctx, tx)
	return slices.DeleteFunc(apps, func(a authz.App) bool { return a.Settings.Published == nil }), err
}

// at is a client as it is for one application. Only published clients differ: which application they
// belong to is decided by each request, and what they may ask for by that application.
func at(ctx context.Context, tx *db.Tx, c Client, aud string) (Client, error) {
	if !published(c.ID) {
		return c, nil
	}
	u, err := url.Parse(c.ID)
	if err != nil {
		return c, refuse("its address is not valid")
	}
	apps, err := opened(ctx, tx)
	if err != nil {
		return c, err
	}
	apps = slices.DeleteFunc(apps, func(a authz.App) bool {
		return !lets(a.Settings.Published, u.Hostname()) || aud != "" && a.Audience != aud
	})
	if len(apps) != 1 {
		return c, fail("invalid_target", "The application must name, in the parameter resource, what it wants access to, and be allowed there.")
	}
	a := apps[0]
	c.AppID, c.AppSlug, c.AppName, c.Audience, c.AppSettings = a.ID, a.Slug, a.Name, a.Audience, a.Settings
	c.Settings.Scopes = slices.DeleteFunc(slices.Clone(a.Settings.Published.Scopes), forAPI)
	return c, nil
}

// attempts keeps a page that is asked for again and again from making Wardreeve call others as often.
type attempts struct {
	mu sync.Mutex
	at map[string]time.Time
}

func (a *attempts) take(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.at) > 10000 || a.at == nil {
		a.at = map[string]time.Time{}
	}
	if time.Since(a.at[key]) < 5*time.Second {
		return false
	}
	a.at[key] = time.Now()
	return true
}

// Learn reads the document of a published client, if an application of the tenant takes clients from
// there and what is known is too old. It runs before the transaction that uses the client.
func (s *Server) Learn(ctx context.Context, site Site, id string) error {
	if !published(id) {
		return nil
	}
	u, err := s.checkID(id, site)
	if err != nil {
		return err
	}
	var known *Client
	var home uuid.UUID
	if err := s.DB.InTenant(ctx, site.Tenant.ID, func(tx *db.Tx) error {
		known, home = nil, uuid.Nil
		apps, err := opened(ctx, tx)
		if err != nil {
			return err
		}
		for _, a := range apps {
			if a.Audience == id {
				return refuse("its address is that of an application here")
			}
			if home == uuid.Nil && lets(a.Settings.Published, u.Hostname()) {
				home = a.ID
			}
		}
		c, err := GetClient(ctx, tx, id)
		if err == nil {
			known = &c
			return nil
		} else if !errors.Is(err, db.ErrNotFound) {
			return err
		} else if home == uuid.Nil {
			return nil
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM clients c WHERE tenant_id = $1 AND id LIKE 'http%' AND NOT EXISTS (SELECT 1 FROM consents k WHERE k.tenant_id = $1 AND k.client_id = c.id)`, tx.Tenant).Scan(&n); err != nil {
			return err
		}
		if n >= manyUnused {
			return errNotNow
		}
		return nil
	}); err != nil {
		return err
	}
	if home == uuid.Nil {
		return fail("invalid_client", "This application is not known here.")
	}
	if known != nil && (!known.Enabled || known.Settings.DocumentUntil != nil && time.Now().Before(*known.Settings.DocumentUntil)) {
		return nil
	}
	// A document that cannot be read just now does not make a known client a stranger.
	later := func() error {
		switch {
		case known == nil:
			return errNotNow
		case known.Settings.DocumentRefused != "":
			return fail("invalid_client", known.Settings.DocumentRefused)
		}
		return nil
	}
	if !s.attempts.take(site.Tenant.ID.String() + " " + id) {
		return later()
	}
	set, err := s.fetch(ctx, id, u)
	var wrong *Error
	if err != nil && !errors.As(err, &wrong) {
		return later()
	}
	return s.do(ctx, site, func(tx *db.Tx) error {
		if errors.Is(err, errOther) && known != nil {
			if _, err := tx.Exec(ctx, `UPDATE grants SET revoked_at = now() WHERE tenant_id = $1 AND client_id = $2 AND revoked_at IS NULL`, tx.Tenant, id); err != nil {
				return err
			}
		}
		if wrong != nil {
			if known != nil { // or the next request, which comes too early to read it again, would go by what it said before
				if _, err := tx.Exec(ctx, `UPDATE clients SET settings = settings || jsonb_build_object('document_refused', $3::text) WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id, wrong.Desc); err != nil {
					return err
				}
			}
			return wrong
		}
		if _, err := tx.Exec(ctx, `INSERT INTO clients (tenant_id, id, app_id, settings) VALUES ($1,$2,$3,$4) ON CONFLICT (tenant_id, id) DO UPDATE SET settings = excluded.settings`, tx.Tenant, id, home, set); err != nil {
			return err
		}
		event := "client.created"
		if known != nil {
			was, is := known.Settings, set
			was.DocumentUntil, is.DocumentUntil, was.DocumentRefused = nil, nil, ""
			if Same(was, is) {
				return nil
			}
			event = "client.updated"
		}
		return audit.Record(ctx, tx, audit.Event{Type: event, Actor: "client:" + id, Target: "client:" + id, Data: map[string]any{"name": set.Name, "enabled": true, "grants": set.Grants, "auth": set.Auth, "redirect_uris": set.RedirectURIs, "document": true}})
	})
}

var jsonType = regexp.MustCompile(`^application/([a-z0-9.!#$&^_-]+\+)?json\s*(;|$)`)
var maxAge = regexp.MustCompile(`(?:^|[\s,])max-age="?(\d{1,9})`)

// fetch reads and checks a document. An *Error means that it is wrong; anything else, that it could not be read.
func (s *Server) fetch(ctx context.Context, id string, u *url.URL) (Settings, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 6*time.Second) // nobody else may ask for a while, so it is finished even if this one has left
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return Settings{}, refuse("its address is not valid")
	}
	req.Header.Set("Accept", "application/json")
	status, head, body, err := s.Net.Do(req)
	var d document
	switch {
	case err != nil:
		return Settings{}, err
	case status >= 500 || status == http.StatusTooManyRequests:
		return Settings{}, fmt.Errorf("%s answered with status %d", id, status)
	case status != http.StatusOK:
		return Settings{}, refuse("there is none at its address")
	case len(body) > documentSize:
		return Settings{}, refuse("it is too long")
	case !jsonType.MatchString(strings.ToLower(head.Get("Content-Type"))) || json.Unmarshal(body, &d) != nil:
		return Settings{}, refuse("it is not JSON")
	}
	set, err := d.settings(id, u)
	if err != nil {
		return set, err
	}
	if err := set.check(s.Net); err != nil {
		return set, refuse(err.Error())
	}
	set.Scopes = []string{} // the application decides (see at)
	life, cache := documentUsual, strings.ToLower(head.Get("Cache-Control"))
	if strings.Contains(cache, "no-store") || strings.Contains(cache, "no-cache") {
		life = 0
	} else if m := maxAge.FindStringSubmatch(cache); m != nil {
		n, _ := strconv.Atoi(m[1])
		life = time.Duration(n) * time.Second
	}
	until := time.Now().Add(min(max(life, documentShort), documentLong)).UTC().Truncate(time.Second)
	set.DocumentUntil = &until
	return set, nil
}

// Same reports whether two settings say the same.
func Same(a, b Settings) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	var p, q any
	json.Unmarshal(x, &p)
	json.Unmarshal(y, &q)
	return reflect.DeepEqual(p, q)
}

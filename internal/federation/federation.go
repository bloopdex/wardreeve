// Package federation lets people sign in with accounts that live elsewhere: OpenID Connect
// providers, GitHub, and LDAP directories including Active Directory.
//
// A provider proves who someone is to itself. Which Wardreeve account that is, is decided here, and
// never by an email address alone (FE-02).
package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/safehttp"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/google/uuid"
)

// Service signs people in through connections.
type Service struct {
	DB    *db.DB
	Box   *secret.Box
	Dir   *directory.Directory
	Net   *safehttp.Client
	Authn *authn.Service

	discovered cache
}

// Settings of a connection. Fields that a kind does not use must be empty.
type Settings struct {
	Provider   string               `json:"provider,omitempty"`      // which entry of the catalog it was made from
	Domains    []string             `json:"domains,omitempty"`       // email domains this provider speaks for
	TrustEmail bool                 `json:"trust_email,omitempty"`   // take its addresses in these domains as verified even if it does not say so
	Hidden     bool                 `json:"hidden,omitempty"`        // no button on the sign-in page
	Existing   bool                 `json:"existing_only,omitempty"` // do not create accounts at the first sign-in
	MFA        string               `json:"mfa,omitempty"`           // "", "claim": believe amr=mfa, "always": the provider always asks for two factors
	Groups     map[string]uuid.UUID `json:"groups,omitempty"`        // provider's group -> Wardreeve group, kept in step at each sign-in
	GroupClaim string               `json:"group_claim,omitempty"`   // default groups
	Attributes map[string]string    `json:"attributes,omitempty"`    // user attribute -> claim or LDAP attribute

	SecretEnds string `json:"secret_expires_on,omitempty"` // day after which the provider no longer takes the secret, such as 2027-06-30: Wardreeve reminds

	// oidc and github
	Issuer   string   `json:"issuer,omitempty"`
	ClientID string   `json:"client_id,omitempty"`
	Scopes   []string `json:"scopes,omitempty"`

	Auth string `json:"client_auth,omitempty"` // how Wardreeve proves itself: "" with the secret, "key" with a signature

	LDAP *LDAP `json:"ldap,omitempty"`
}

type Connection struct {
	ID        uuid.UUID `json:"id"`
	Slug      string    `json:"slug"`
	Kind      string    `json:"kind"` // oidc, github or ldap
	Name      string    `json:"name"`
	Settings  Settings  `json:"settings"`
	Enabled   bool      `json:"enabled"`
	HasSecret bool      `json:"has_secret"`
	CreatedAt time.Time `json:"created_at"`
}

const columns = `id, slug, kind, name, settings, enabled, secret IS NOT NULL AS has_secret, created_at`

var slugRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,38}$`)
var domainRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

func invalid(f string, a ...any) error { return authz.Invalid{Msg: fmt.Sprintf(f, a...)} }

func List(ctx context.Context, tx *db.Tx) ([]Connection, error) {
	return db.All[Connection](ctx, tx, `SELECT `+columns+` FROM connections WHERE tenant_id = $1 ORDER BY name, id`, tx.Tenant)
}

func Get(ctx context.Context, tx *db.Tx, id uuid.UUID) (Connection, error) {
	return db.One[Connection](ctx, tx, `SELECT `+columns+` FROM connections WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id)
}

func (s *Service) check(c *Connection) error {
	if c.Name = strings.TrimSpace(c.Name); c.Name == "" || len(c.Name) > 100 || !slugRE.MatchString(c.Slug) {
		return invalid("a connection needs a name, and a short name of lower-case letters, digits and '-'")
	}
	set := &c.Settings
	for i, d := range set.Domains {
		if d = strings.ToLower(strings.TrimSpace(d)); !domainRE.MatchString(d) {
			return invalid("%q is not an email domain", d)
		}
		set.Domains[i] = d
	}
	if set.TrustEmail && len(set.Domains) == 0 {
		return invalid("trust_email needs the domains it is for")
	}
	if set.MFA != "" && set.MFA != "claim" && set.MFA != "always" {
		return invalid("mfa is claim or always")
	}
	if set.Provider != "" && !offered(set.Provider, c.Kind) {
		return invalid("there is no provider %q for connections of the kind %q", set.Provider, c.Kind)
	}
	if set.Auth != "" && (set.Auth != byKey || c.Kind != "oidc") {
		return invalid("client_auth is key or empty, and a key is for connections of the kind oidc")
	}
	if set.SecretEnds != "" && set.Auth == byKey {
		return invalid("a key does not expire: secret_expires_on is for secrets")
	}
	if set.SecretEnds != "" {
		if d, err := time.Parse(time.DateOnly, set.SecretEnds); err != nil || d.Year() < 2000 { // PostgreSQL has no year 0
			return invalid("secret_expires_on is a day such as 2027-06-30")
		}
	}
	switch c.Kind {
	case "github":
		if set.Issuer == "" {
			set.Issuer = "https://github.com"
		}
		fallthrough
	case "oidc":
		if set.LDAP != nil {
			return invalid("%s connections have no ldap settings", c.Kind)
		}
		if err := s.Net.CheckURL(set.Issuer); err != nil {
			return invalid("issuer: %v", err)
		}
		if set.ClientID == "" {
			return invalid("client_id is missing")
		}
		if c.Kind == "oidc" && len(set.Scopes) == 0 {
			set.Scopes = []string{"openid", "profile", "email"}
		}
		if c.Kind == "oidc" && !slices.Contains(set.Scopes, "openid") {
			return invalid("the openid scope is needed")
		}
	case "ldap":
		if set.LDAP == nil || set.Issuer != "" || set.ClientID != "" {
			return invalid("ldap connections have ldap settings only")
		}
		return set.LDAP.check(s.Net)
	default:
		return invalid("kind is oidc, github or ldap; SAML providers are connected through the SAML bridge")
	}
	return nil
}

// identity is who answers and what its subjects mean. If it changed, linked accounts could change
// hands, and somebody else would speak for the domains, attributes and groups of the connection.
func (c Connection) identity() string {
	l := LDAP{}
	if c.Settings.LDAP != nil {
		l = *c.Settings.LDAP
	}
	b, _ := json.Marshal([]any{c.Kind, c.Settings.Issuer, l.URL, l.CA, l.BaseDN, l.Filter, l.ID})
	return string(b)
}

// secretGoes is where the secret is sent. Who may change that must not learn the secret by it.
func (c Connection) secretGoes() string {
	l := LDAP{}
	if c.Settings.LDAP != nil {
		l = *c.Settings.LDAP
	}
	b, _ := json.Marshal([]any{c.Kind, c.Settings.Issuer, l.URL, l.CA, l.StartTLS})
	return string(b)
}

// groupSource is who says which groups somebody is in.
func (c Connection) groupSource() string {
	base := ""
	if c.Settings.LDAP != nil {
		base = c.Settings.LDAP.GroupBase
	}
	return fmt.Sprintf("%s %q %q", c.identity(), c.Settings.GroupClaim, base)
}

// Save creates a connection when it has no ID, else changes it. A nil secret keeps the old one.
//
// Saying that a provider speaks for existing accounts or decides attributes is an owner's choice:
// anyone who could name such a provider could sign in as somebody else.
func (s *Service) Save(ctx context.Context, tx *db.Tx, c Connection, plain *string) (Connection, error) {
	if err := s.check(&c); err != nil {
		return c, err
	}
	old := Connection{}
	event := "connection.created"
	if c.ID != uuid.Nil {
		event = "connection.updated"
		var err error
		if old, err = Get(ctx, tx, c.ID); err != nil {
			return c, err
		}
		if c.Kind != old.Kind || c.Slug != old.Slug {
			return c, invalid("kind and short name of a connection cannot be changed")
		}
	} else {
		c.ID = uuid.Must(uuid.NewV7())
	}
	linked := 0
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM external_identities WHERE tenant_id = $1 AND connection_id = $2`, tx.Tenant, c.ID).Scan(&linked); err != nil {
		return c, err
	}
	if !slices.Equal(c.Settings.Domains, old.Settings.Domains) || c.Settings.TrustEmail && !old.Settings.TrustEmail || !sameJSON(c.Settings.Attributes, old.Settings.Attributes) ||
		(linked > 0 || len(old.Settings.Domains)+len(old.Settings.Attributes) > 0) && c.identity() != old.identity() {
		if err := s.Dir.Authz.MayOwn(ctx, tx); err != nil {
			return c, err
		}
	}
	sameSource := c.groupSource() == old.groupSource()
	for name, g := range c.Settings.Groups {
		if sameSource && old.Settings.Groups[name] == g {
			continue
		}
		if _, err := directory.GetGroup(ctx, tx, g); errors.Is(err, db.ErrNotFound) {
			return c, invalid("groups: there is no group %s", g)
		} else if err != nil {
			return c, err
		}
		if err := s.Dir.Authz.MayPass(ctx, tx, authz.Node{Ref: authz.Ref{Type: "group", ID: g.String()}, Rel: "member"}, nil); err != nil {
			return c, err
		}
	}
	plain, err := credential(old, c, plain)
	if err != nil {
		return c, err
	}
	var sealed []byte
	if plain != nil && *plain != "" {
		var err error
		if sealed, err = s.Box.Seal(ctx, "connection", tx.Tenant, c.ID.String(), []byte(*plain)); err != nil {
			return c, err
		}
	}
	out, err := db.One[Connection](ctx, tx, `INSERT INTO connections (tenant_id, id, slug, kind, name, settings, secret, enabled) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (tenant_id, id) DO UPDATE SET name = $5, settings = $6, enabled = $8, secret = CASE WHEN $9 THEN connections.secret ELSE $7 END RETURNING `+columns,
		tx.Tenant, c.ID, c.Slug, c.Kind, c.Name, c.Settings, sealed, c.Enabled, plain == nil)
	if db.Violates(err, "slug") {
		return c, invalid("the short name is taken")
	}
	if err != nil {
		return c, err
	}
	return out, audit.Record(ctx, tx, audit.Event{Type: event, Target: "connection:" + c.ID.String(), Data: map[string]any{"kind": c.Kind, "slug": c.Slug, "enabled": c.Enabled, "domains": c.Settings.Domains, "issuer": c.Settings.Issuer, "secret_changed": plain != nil}})
}

var errOtherPlace = invalid("Enter the secret again: the address of the provider changed, and the old secret was not meant for it.")

func sameJSON(a, b map[string]string) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y) || len(a)+len(b) == 0
}

// Delete removes a connection and the links to it. Accounts stay.
func Delete(ctx context.Context, tx *db.Tx, id uuid.UUID) error {
	c, err := tx.Exec(ctx, `DELETE FROM connections WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id)
	if err != nil {
		return err
	}
	if c.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return audit.Record(ctx, tx, audit.Event{Type: "connection.deleted", Target: "connection:" + id.String()})
}

func (s *Service) secret(ctx context.Context, tx *db.Tx, id uuid.UUID) (string, error) {
	var sealed []byte
	if err := tx.QueryRow(ctx, `SELECT secret FROM connections WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id).Scan(&sealed); err != nil || sealed == nil {
		return "", err
	}
	b, err := s.Box.Open(ctx, "connection", tx.Tenant, id.String(), sealed)
	return string(b), err
}

// Buttons returns the connections offered on the sign-in page.
func Buttons(ctx context.Context, tx *db.Tx) ([]Connection, error) {
	cs, err := List(ctx, tx)
	return slices.DeleteFunc(cs, func(c Connection) bool { return !c.Enabled || c.Settings.Hidden || c.Kind == "ldap" }), err
}

// ForEmail finds the provider that speaks for an address, so that its people are sent there.
func ForEmail(ctx context.Context, tx *db.Tx, email string) (*Connection, error) {
	_, domain, ok := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
	if !ok {
		return nil, nil
	}
	cs, err := List(ctx, tx)
	for _, c := range cs {
		if c.Enabled && c.Kind != "ldap" && slices.Contains(c.Settings.Domains, domain) {
			return &c, err
		}
	}
	return nil, err
}

// Identity is a person as a provider describes them.
type Identity struct {
	Subject       string         `json:"subject"`
	Username      string         `json:"username"`
	Email         string         `json:"email"`
	EmailVerified bool           `json:"email_verified"`
	Name          string         `json:"name"`
	Language      string         `json:"language,omitempty"`
	Groups        []string       `json:"groups"`
	Attributes    map[string]any `json:"attributes"`
	MFA           bool           `json:"mfa"`
	Session       string         `json:"-"` // what the provider calls the session there

	confirm func(tx *db.Tx, u directory.User) error // asks for the address of a new account; nil where the source is trusted
}

// Link is an outside identity of a user.
type Link struct {
	ConnectionID uuid.UUID  `json:"connection_id"`
	Connection   string     `json:"connection"`
	Subject      string     `json:"subject"`
	CreatedAt    time.Time  `json:"created_at"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
}

func Links(ctx context.Context, tx *db.Tx, user uuid.UUID) ([]Link, error) {
	return db.All[Link](ctx, tx, `SELECT e.connection_id, c.name AS connection, e.subject, e.created_at, e.last_login_at FROM external_identities e JOIN connections c ON c.tenant_id = e.tenant_id AND c.id = e.connection_id
		WHERE e.tenant_id = $1 AND e.user_id = $2 ORDER BY e.created_at`, tx.Tenant, user)
}

// Unlink removes an outside identity, unless the person could then no longer sign in.
func Unlink(ctx context.Context, tx *db.Tx, user, connection uuid.UUID) error {
	f, err := authn.GetFactors(ctx, tx, user)
	if err != nil {
		return err
	}
	ls, err := Links(ctx, tx, user)
	if err != nil {
		return err
	}
	if !f.Password && len(f.Passkeys) == 0 && len(ls) < 2 {
		return invalid("this is the only way to sign in to the account; add a password or passkey first")
	}
	c, err := tx.Exec(ctx, `DELETE FROM external_identities WHERE tenant_id = $1 AND user_id = $2 AND connection_id = $3`, tx.Tenant, user, connection)
	if err != nil {
		return err
	}
	if c.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return audit.Record(ctx, tx, audit.Event{Type: "identity.unlinked", Target: "user:" + user.String(), User: user, Data: map[string]any{"connection": connection}})
}

var errExists = invalid("There is already an account with this email address. Sign in to it as usual, then connect the provider on your account page.")
var errNoAccount = invalid("There is no account for you here. Please ask your administrator.")

// resolve finds, links or creates the Wardreeve account of an outside identity. linkTo is the signed-in
// person who asked to connect it, if any.
func (s *Service) resolve(ctx context.Context, tx *db.Tx, c Connection, id Identity, linkTo uuid.UUID) (directory.User, error) {
	var none directory.User
	if id.Subject == "" || len(id.Subject) > 1000 {
		return none, errors.New("the provider gave no usable subject")
	}
	if now, err := Get(ctx, tx, c.ID); errors.Is(err, db.ErrNotFound) || err == nil && !now.Enabled { // switched off while it was asked
		return none, authn.ErrFlow
	} else if err != nil {
		return none, err
	}
	ctx = authz.AsSystem(ctx)
	known := func() ([]uuid.UUID, error) {
		return db.Column[uuid.UUID](ctx, tx, `UPDATE external_identities SET last_login_at = now() WHERE tenant_id = $1 AND connection_id = $2 AND subject = $3 RETURNING user_id`, tx.Tenant, c.ID, id.Subject)
	}
	owner, err := known()
	if err == nil && len(owner) == 0 {
		// The first time. New people come in one after the other: the same person may come twice at once, and two may want the same name.
		if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('arrival' || $1::text, 0))`, tx.Tenant); err == nil {
			owner, err = known()
		}
	}
	if err != nil {
		return none, err
	}
	var user directory.User
	how := ""
	switch {
	case len(owner) == 1 && linkTo != uuid.Nil && owner[0] != linkTo:
		return none, invalid("This identity already belongs to another account.")
	case len(owner) == 1:
		if user, err = directory.GetUser(ctx, tx, owner[0]); err != nil {
			return none, err
		}
	case linkTo != uuid.Nil:
		how = "by the person"
		if user, err = directory.GetUser(ctx, tx, linkTo); err != nil {
			return none, err
		}
	default:
		if user, how, err = s.adopt(ctx, tx, c, id); err != nil {
			return none, err
		}
	}
	if how != "" {
		if _, err := tx.Exec(ctx, `INSERT INTO external_identities (tenant_id, connection_id, subject, user_id, last_login_at) VALUES ($1,$2,$3,$4,now())`, tx.Tenant, c.ID, id.Subject, user.ID); err != nil {
			return none, err
		}
		if err := audit.Record(ctx, tx, audit.Event{Type: "identity.linked", Actor: "connection:" + c.ID.String(), Target: "user:" + user.ID.String(), User: user.ID, Data: map[string]any{"connection": c.ID, "how": how},
			Personal: map[string]any{"subject": id.Subject}}); err != nil {
			return none, err
		}
		if how != "at first sign-in" { // a new account has nobody to warn
			if err := s.Authn.Notify(ctx, tx, user, "Your account was connected to "+c.Name+". Whoever signs in there can sign in here."); err != nil {
				return none, err
			}
		}
	}
	if _, bad := directory.EmailKey(id.Email); how == "at first sign-in" && user.Email == nil && bad == nil {
		if err := id.confirm(tx, user); err != nil {
			return none, err
		}
	}
	if user, err = s.attributes(ctx, tx, c, id, user); err != nil {
		return none, err
	}
	return user, s.groups(ctx, tx, c, id, user.ID)
}

// adopt handles someone who comes from the provider for the first time.
func (s *Service) adopt(ctx context.Context, tx *db.Tx, c Connection, id Identity) (user directory.User, how string, err error) {
	email := ""
	if key, err := directory.EmailKey(id.Email); err == nil {
		email = key
	}
	_, domain, _ := strings.Cut(email, "@")
	speaksFor := slices.Contains(c.Settings.Domains, domain)
	verified := email != "" && (id.EmailVerified || c.Settings.TrustEmail && speaksFor)
	if email != "" {
		have, err := db.Column[uuid.UUID](ctx, tx, `SELECT id FROM users WHERE tenant_id = $1 AND email_key = $2`, tx.Tenant, email)
		if err != nil {
			return user, "", err
		}
		if len(have) == 1 {
			if user, err = directory.GetUser(ctx, tx, have[0]); err != nil {
				return user, "", err
			}
			admin, err := authn.Administers(ctx, tx, user.ID)
			if err != nil {
				return user, "", err
			}
			// Both sides must be sure of the address, the provider must be the authority for its
			// domain, and an administrator connects by hand while signed in.
			if !verified || !speaksFor || !user.EmailVerified && user.Status != "invited" || admin || user.Kind != "human" {
				return user, "", errExists
			}
			if user.Status == "invited" {
				user.Status, user.EmailVerified = "active", true
				user, err = s.Dir.UpdateUser(ctx, tx, user)
			}
			return user, "by email address", err
		}
	}
	if c.Settings.Existing {
		return user, "", errNoAccount
	}
	user = directory.User{Kind: "human", Name: id.Name, Language: id.Language}
	// An address that nobody vouches for is not taken from whoever it belongs to. The person confirms it like one they type
	// themselves. A directory is the organization's own.
	if email != "" && (verified || id.confirm == nil) {
		user.Email, user.EmailVerified = &id.Email, verified
	}
	// Usernames are looked at beforehand because a failed insert would end the transaction.
	names := []string{id.Username, id.Email, c.Slug + "-" + id.Subject}
	for range 3 {
		names = append(names, id.Username+"-"+secret.Digits(4))
	}
	names = append(names, c.Slug+"-"+secret.Digits(12))
	for _, n := range names {
		key, err := directory.Key(n)
		if err != nil {
			continue
		}
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1 AND username_key = $2)`, tx.Tenant, key).Scan(&taken); err != nil {
			return user, "", err
		}
		if !taken {
			user.Username = n
			user, err = s.Dir.CreateUser(ctx, tx, user)
			return user, "at first sign-in", err
		}
	}
	return user, "", errors.New("no free username")
}

func (s *Service) attributes(ctx context.Context, tx *db.Tx, c Connection, id Identity, user directory.User) (directory.User, error) {
	next := map[string]any{}
	for k, v := range user.Attributes {
		next[k] = v
	}
	for name := range c.Settings.Attributes {
		if v, ok := id.Attributes[name]; ok {
			next[name] = v
		} else {
			delete(next, name)
		}
	}
	a, _ := json.Marshal(next)
	b, _ := json.Marshal(user.Attributes)
	if string(a) == string(b) {
		return user, nil
	}
	user.Attributes = next
	return s.Dir.UpdateUser(ctx, tx, user)
}

// groups makes the memberships that came from this connection match what the provider says now.
// Memberships given in Wardreeve are left alone.
func (s *Service) groups(ctx context.Context, tx *db.Tx, c Connection, id Identity, user uuid.UUID) error {
	if len(c.Settings.Groups) == 0 {
		return nil
	}
	source := "connection:" + c.ID.String()
	me := authz.Ref{Type: "user", ID: user.String()}
	have, err := authz.Find(ctx, tx, authz.Filter{Subject: me, Relation: "member", Limit: 10000})
	if err != nil {
		return err
	}
	want := map[string]bool{}
	for _, g := range id.Groups {
		if a, ok := c.Settings.Groups[g]; ok {
			want[a.String()] = true
		}
	}
	var add, remove []authz.Tuple
	for _, t := range have {
		if t.Object.Type != "group" {
			continue
		}
		if t.Source == source && !want[t.Object.ID] {
			remove = append(remove, t)
		}
		delete(want, t.Object.ID)
	}
	for g := range want {
		id, _ := uuid.Parse(g)
		if _, err := directory.GetGroup(ctx, tx, id); err == nil { // it may have been deleted since
			add = append(add, authz.Tuple{Object: authz.Ref{Type: "group", ID: g}, Relation: "member", Subject: authz.Node{Ref: me}, Source: source})
		}
	}
	if len(add)+len(remove) == 0 {
		return nil
	}
	// A rule such as separation of duties may refuse the new groups. Then the old ones still go.
	err = tx.Savepoint(ctx, func(tx *db.Tx) error { return s.Dir.Authz.Write(ctx, tx, "", add, remove) })
	if err == nil {
		return nil
	}
	if !errors.As(err, new(authz.ErrConflict)) && !errors.Is(err, authz.ErrLastOwner) {
		return err
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "identity.groups_refused", Actor: source, Target: "user:" + user.String(), Outcome: "refused", Data: map[string]any{"why": err.Error()}}); err != nil {
		return err
	}
	for _, t := range remove {
		// One by one: a group that makes the last owner stays, and does not keep them out, nor the other groups in.
		if err := tx.Savepoint(ctx, func(tx *db.Tx) error { return s.Dir.Authz.Write(ctx, tx, "", nil, []authz.Tuple{t}) }); err != nil && !errors.Is(err, authz.ErrLastOwner) {
			return err
		}
	}
	return nil
}

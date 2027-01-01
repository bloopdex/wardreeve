package federation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/safehttp"
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
)

// LDAP describes a directory server. Active Directory works with
// filter (sAMAccountName={login}), id objectGUID, username sAMAccountName and nested true.
type LDAP struct {
	URL       string `json:"url"`                 // ldaps://host, or ldap://host with start_tls
	StartTLS  bool   `json:"start_tls,omitempty"` //
	CA        string `json:"ca,omitempty"`        // PEM, for a private certificate authority
	BindDN    string `json:"bind_dn"`             // account for searching; its password is the connection's secret
	BaseDN    string `json:"base_dn"`
	Filter    string `json:"filter,omitempty"`     // default (uid={login})
	ID        string `json:"id,omitempty"`         // attribute that never changes: default entryUUID
	Username  string `json:"username,omitempty"`   // default uid
	GroupBase string `json:"group_base,omitempty"` // search groups here by member instead of reading memberOf
	Nested    bool   `json:"nested,omitempty"`     // Active Directory: include groups within groups
}

// attribute is how attributes are named (RFC 4512, section 2.5). These names stand in filters as they are.
var attribute = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,99}(;[A-Za-z0-9-]{1,50})?$`)

// bounded keeps what goes into a filter short and simple: the library goes one level deeper for each "!", until the
// stack ends the whole process.
func (l *LDAP) bounded() error {
	if len(l.Filter) > 1000 {
		return invalid("ldap.filter is longer than 1000 bytes")
	}
	for _, a := range []struct{ field, name string }{{"id", l.ID}, {"username", l.Username}} {
		if !attribute.MatchString(a.name) {
			return invalid("ldap.%s is not the name of an attribute", a.field)
		}
	}
	return nil
}

func (l *LDAP) check(n *safehttp.Client) error {
	u, err := url.Parse(l.URL)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.Scheme != "ldaps" && !(u.Scheme == "ldap" && (l.StartTLS || n.Plain())) {
		return invalid("ldap.url must be ldaps://host[:port], or ldap:// with start_tls")
	}
	if _, err := ldap.ParseDN(l.BaseDN); err != nil || l.BaseDN == "" {
		return invalid("ldap.base_dn is not a distinguished name")
	}
	if _, err := ldap.ParseDN(l.BindDN); err != nil || l.BindDN == "" {
		return invalid("ldap.bind_dn is not a distinguished name")
	}
	for _, d := range []struct {
		field *string
		value string
	}{{&l.Filter, "(uid={login})"}, {&l.ID, "entryUUID"}, {&l.Username, "uid"}} {
		if *d.field == "" {
			*d.field = d.value
		}
	}
	if err := l.bounded(); err != nil {
		return err
	}
	if _, err := ldap.CompileFilter(strings.ReplaceAll(l.Filter, "{login}", "x")); err != nil || !strings.Contains(l.Filter, "{login}") {
		return invalid("ldap.filter must be a search filter that contains {login}")
	}
	if l.CA != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(l.CA)) {
		return invalid("ldap.ca holds no PEM certificate")
	}
	return nil
}

// A directory that an organization chose may answer whatever it likes. Without this one message could be 2 GiB long.
func init() { ber.MaxPacketLengthBytes = 4 << 20 }

// short is a connection that takes at most 8 MiB and 20 seconds for an answer, however many messages that is. Each
// question begins anew: one connection asks about everybody in the directory. It lies above TLS, because there the other
// side can make us write.
type short struct {
	net.Conn
	got atomic.Int64
}

func (s *short) Write(p []byte) (int, error) {
	s.got.Store(0)
	s.Conn.SetDeadline(time.Now().Add(20 * time.Second))
	return s.Conn.Write(p)
}

func (s *short) Read(p []byte) (int, error) {
	if s.got.Load() > 8<<20 {
		return 0, errors.New("the directory sent too much")
	}
	n, err := s.Conn.Read(p)
	s.got.Add(int64(n))
	return n, err
}

func (s *Service) dial(l *LDAP) (*ldap.Conn, error) {
	line, err := s.reach(l)
	if err != nil {
		return nil, err
	}
	c := ldap.NewConn(line, false)
	c.Start()
	c.SetTimeout(5 * time.Second)
	return c, nil
}

// reach connects and proves the server's identity.
func (s *Service) reach(l *LDAP) (*short, error) {
	u, err := url.Parse(l.URL)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{ServerName: u.Hostname(), RootCAs: s.Net.Roots(), MinVersion: tls.VersionTLS12}
	if l.CA != "" {
		cfg.RootCAs = x509.NewCertPool()
		cfg.RootCAs.AppendCertsFromPEM([]byte(l.CA))
	}
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		a, err := netip.ParseAddrPort(address)
		if err == nil && !s.Net.Allowed(a.Addr()) {
			err = safehttp.ErrBlocked
		}
		return err
	}}
	port := u.Port()
	if port == "" {
		port = map[bool]string{true: "636", false: "389"}[u.Scheme == "ldaps"]
	}
	raw, err := d.Dial("tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, err
	}
	raw.SetDeadline(time.Now().Add(20 * time.Second))
	if l.StartTLS {
		err = startTLS(raw)
	}
	if line := tls.Client(raw, cfg); err == nil && (l.StartTLS || u.Scheme == "ldaps") {
		raw, err = line, line.Handshake()
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	return &short{Conn: raw}, nil
}

// startTLS asks for encryption (RFC 4511, section 4.14). It reads nothing beyond the answer, so nothing that came before
// the encryption counts after it.
func startTLS(c net.Conn) error {
	q := ber.NewSequence("")
	q.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, ""))
	x := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationExtendedRequest, nil, "")
	x.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, "1.3.6.1.4.1.1466.20037", ""))
	q.AppendChild(x)
	if _, err := c.Write(q.Bytes()); err != nil {
		return err
	}
	a, err := ber.ReadPacket(c)
	if err != nil {
		return err
	}
	return ldap.GetLDAPError(a)
}

// session is a connection bound as the search account.
func (s *Service) search(l *LDAP, password string) (*ldap.Conn, error) {
	if password == "" {
		return nil, errors.New("the password of the search account is missing")
	}
	if err := l.bounded(); err != nil { // saved by a version that did not look
		return nil, err
	}
	c, err := s.dial(l)
	if err != nil {
		return nil, err
	}
	if err := c.Bind(l.BindDN, password); err != nil {
		c.Close()
		return nil, fmt.Errorf("search account: %w", err)
	}
	return c, nil
}

func (c Connection) wanted() []string {
	l := c.Settings.LDAP
	out := []string{l.ID, l.Username, "mail", "cn", "displayName", "memberOf", "userAccountControl"}
	for _, a := range c.Settings.Attributes {
		out = append(out, a)
	}
	return out
}

var errMany = errors.New("more than one entry matches")

// entry finds exactly one person.
func entry(conn *ldap.Conn, c Connection, filter string) (*ldap.Entry, error) {
	r, err := conn.Search(ldap.NewSearchRequest(c.Settings.LDAP.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 5, false, filter, c.wanted(), nil))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return nil, errMany
	}
	if err != nil {
		return nil, err
	}
	switch len(r.Entries) {
	case 0:
		return nil, nil
	case 1:
		return r.Entries[0], nil
	}
	return nil, errMany
}

func disabled(e *ldap.Entry) bool {
	n, _ := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
	return n&2 != 0
}

// describe turns an entry into an identity.
func describe(conn *ldap.Conn, c Connection, e *ldap.Entry) (Identity, error) {
	l := c.Settings.LDAP
	raw := e.GetRawAttributeValue(l.ID)
	if len(raw) == 0 {
		return Identity{}, fmt.Errorf("the entry has no %s", l.ID)
	}
	id := Identity{Subject: subject(l.ID, raw), Username: e.GetAttributeValue(l.Username), Email: e.GetAttributeValue("mail"), Name: e.GetAttributeValue("displayName"), Groups: e.GetAttributeValues("memberOf"), Attributes: map[string]any{}}
	if id.Name == "" {
		id.Name = e.GetAttributeValue("cn")
	}
	for name, from := range c.Settings.Attributes {
		if v := e.GetAttributeValues(from); len(v) == 1 {
			id.Attributes[name] = v[0]
		} else if len(v) > 1 {
			id.Attributes[name] = v
		}
	}
	if l.GroupBase != "" || l.Nested {
		dn, base, filter := ldap.EscapeFilter(e.DN), l.GroupBase, ""
		if filter = "(|(member=" + dn + ")(uniqueMember=" + dn + "))"; l.Nested {
			filter = "(member:1.2.840.113556.1.4.1941:=" + dn + ")"
		}
		if base == "" {
			base = l.BaseDN
		}
		r, err := conn.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1000, 5, false, filter, []string{"cn"}, nil))
		if err != nil {
			return id, err
		}
		for _, g := range r.Entries {
			id.Groups = append(id.Groups, g.DN, g.GetAttributeValue("cn"))
		}
	}
	return id, nil
}

// subject keeps binary IDs such as objectGUID readable.
func subject(attribute string, raw []byte) string {
	if strings.EqualFold(attribute, "objectGUID") || slices.ContainsFunc(raw, func(b byte) bool { return b < ' ' || b > '~' }) {
		return "b64:" + base64.RawStdEncoding.EncodeToString(raw)
	}
	return string(raw)
}

func filterValue(l *LDAP, sub string) string {
	if raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(sub, "b64:")); err == nil && strings.HasPrefix(sub, "b64:") {
		return ldap.EscapeFilter(string(raw))
	}
	return ldap.EscapeFilter(sub)
}

func (s *Service) directories(ctx context.Context, t uuid.UUID) (cs []Connection, secrets []string, err error) {
	err = s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
		cs, secrets = nil, nil
		all, err := List(ctx, tx)
		if err != nil {
			return err
		}
		for _, c := range all {
			if c.Enabled && c.Kind == "ldap" {
				p, err := s.secret(ctx, tx, c.ID)
				if err != nil {
					return err
				}
				cs, secrets = append(cs, c), append(secrets, p)
			}
		}
		return nil
	})
	return cs, secrets, err
}

// Outside checks a password against the tenant's directories; it is authn.Service.Outside. count is asked before a password is
// tried for an entry that was found.
func (s *Service) Outside(ctx context.Context, t uuid.UUID, login, password string, count func(entry string) error) (*authn.Proven, error) {
	// An empty password would make a bind anonymous, and an anonymous bind succeeds (RFC 4513 §5.1.2).
	if login = strings.TrimSpace(login); login == "" || password == "" || len(login) > 256 {
		return nil, nil
	}
	cs, secrets, err := s.directories(ctx, t)
	if err != nil {
		return nil, err
	}
	_, domain, mail := strings.Cut(strings.ToLower(login), "@")
	for i, c := range cs {
		if mail && len(c.Settings.Domains) > 0 && !slices.Contains(c.Settings.Domains, domain) {
			continue
		}
		id, err := s.bind(c, secrets[i], login, password, func(dn string) error { return count(c.ID.String() + dn) })
		if errors.As(err, new(authn.ErrThrottled)) {
			return nil, err
		} else if err != nil { // one unreachable directory must not stop people from the others
			slog.WarnContext(ctx, "directory not usable", "connection", c.ID, "error", err)
			s.trouble(ctx, t, c, "directory", err)
			continue
		}
		if id == nil {
			continue
		}
		out := &authn.Proven{Connection: c.ID, Level: level(c, *id)}
		err = s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
			u, err := s.resolve(ctx, tx, c, *id, uuid.Nil)
			out.User = u.ID
			return err
		})
		if errors.Is(err, authn.ErrFlow) { // the directory was switched off meanwhile
			return nil, nil
		}
		return out, err
	}
	return nil, nil
}

func (s *Service) bind(c Connection, secret, login, password string, count func(dn string) error) (*Identity, error) {
	l := c.Settings.LDAP
	conn, err := s.search(l, secret)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	e, err := entry(conn, c, strings.ReplaceAll(l.Filter, "{login}", ldap.EscapeFilter(login)))
	if err != nil || e == nil || disabled(e) {
		return nil, err
	}
	if err := count(e.DN); err != nil {
		return nil, err
	}
	user, err := s.dial(l) // its own connection, so the search account stays bound for the group search
	if err != nil {
		return nil, err
	}
	defer user.Close()
	if err := user.Bind(e.DN, password); ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) || ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) || ldap.IsErrorWithCode(err, ldap.LDAPResultInappropriateAuthentication) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	id, err := describe(conn, c, e)
	return &id, err
}

// Test checks a directory's settings and returns what it says about a login, without a password.
func (s *Service) Test(ctx context.Context, t, id uuid.UUID, login string) (*Identity, error) {
	cs, secrets, err := s.directories(ctx, t)
	if err != nil {
		return nil, err
	}
	if len(login) > 256 { // as at the sign-in
		return nil, nil
	}
	for i, c := range cs {
		if c.ID != id {
			continue
		}
		conn, err := s.search(c.Settings.LDAP, secrets[i])
		if err != nil {
			return nil, authz.Invalid{Msg: err.Error()}
		}
		defer conn.Close()
		e, err := entry(conn, c, strings.ReplaceAll(c.Settings.LDAP.Filter, "{login}", ldap.EscapeFilter(login)))
		if err != nil {
			return nil, authz.Invalid{Msg: err.Error()}
		}
		if e == nil {
			return nil, nil
		}
		out, err := describe(conn, c, e)
		if err != nil {
			return nil, authz.Invalid{Msg: err.Error()}
		}
		return &out, nil
	}
	return nil, db.ErrNotFound
}

// Sweep brings the people of all directories up to date: those who left or are disabled there are
// suspended here, and groups and attributes follow. It runs periodically.
func (s *Service) Sweep(ctx context.Context, t uuid.UUID) error {
	cs, secrets, err := s.directories(ctx, t)
	if err != nil {
		return err
	}
	var errs []error
	for i, c := range cs {
		if err := s.sweep(ctx, t, c, secrets[i]); err != nil {
			s.trouble(ctx, t, c, "sync", err)
			errs = append(errs, fmt.Errorf("%s: %w", c.Slug, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Service) sweep(ctx context.Context, t uuid.UUID, c Connection, secret string) error {
	type linked struct {
		Subject string
		UserID  uuid.UUID
	}
	var people []linked
	if err := s.DB.InTenant(ctx, t, func(tx *db.Tx) (err error) {
		people, err = db.All[linked](ctx, tx, `SELECT e.subject, e.user_id FROM external_identities e JOIN users u ON u.tenant_id = e.tenant_id AND u.id = e.user_id
			WHERE e.tenant_id = $1 AND e.connection_id = $2 AND u.status = 'active'`, tx.Tenant, c.ID)
		return err
	}); err != nil || len(people) == 0 {
		return err
	}
	conn, err := s.search(c.Settings.LDAP, secret)
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx = authz.AsSystem(audit.WithOrigin(ctx, "connection:"+c.ID.String(), "", ""))
	var errs []error // trouble with one, such as the last owner, must not keep the others here
	var gone []uuid.UUID
	for _, p := range people {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var id Identity
		e, err := entry(conn, c, "("+c.Settings.LDAP.ID+"="+filterValue(c.Settings.LDAP, p.Subject)+")")
		if err == nil {
			if e == nil || disabled(e) {
				gone = append(gone, p.UserID)
				continue
			}
			id, err = describe(conn, c, e)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("account %s: %w", p.UserID, err))
			if conn.IsClosing() { // the directory is away, and not one entry odd
				return errors.Join(errs...)
			}
			continue
		}
		// At once, and not kept: what a directory says about everybody may be more than there is memory.
		if err := s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
			u, err := directory.GetUser(ctx, tx, p.UserID)
			if err != nil {
				return err
			}
			if _, err := s.attributes(ctx, tx, c, id, u); err != nil {
				return err
			}
			return s.groups(ctx, tx, c, id, p.UserID)
		}); err != nil {
			errs = append(errs, fmt.Errorf("account %s: %w", p.UserID, err))
		}
	}
	// A wrong base DN or a half-restored directory must not lock everyone out.
	if n := len(gone); n > 1 && n == len(people) || n > 5 && n*5 > len(people) {
		return errors.Join(append(errs, fmt.Errorf("%d of %d people are missing; nobody was suspended", len(gone), len(people)))...)
	}
	for _, id := range gone {
		if err := s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
			u, err := directory.GetUser(ctx, tx, id)
			if errors.Is(err, db.ErrNotFound) || err == nil && u.Status != "active" {
				return nil
			} else if err != nil {
				return err
			}
			u.Status = "suspended"
			_, err = s.Dir.UpdateUser(ctx, tx, u)
			return err
		}); err != nil {
			errs = append(errs, fmt.Errorf("account %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

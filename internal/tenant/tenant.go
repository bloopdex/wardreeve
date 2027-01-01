// Package tenant manages tenants, their settings and their host names.
package tenant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// System is the slug of the tenant whose members administer the platform.
const System = "system"

type Tenant struct {
	ID        uuid.UUID  `json:"id"`
	Slug      string     `json:"slug"`
	Name      string     `json:"name"`
	Status    string     `json:"status"`
	Settings  Settings   `json:"settings"`
	Limits    Limits     `json:"limits"`
	CreatedAt time.Time  `json:"created_at"`
	DeleteAt  *time.Time `json:"delete_at,omitempty"` // the tenant is deleted then; until then it can be kept
}

// Settings are chosen by the tenant's administrators. Zero values mean the default.
type Settings struct {
	Timezone  string `json:"timezone,omitempty"`
	Languages struct {
		Default string   `json:"default,omitempty"` // for whoever has not said which, and whose browser asks for none that is offered
		Offered []string `json:"offered,omitempty"` // empty: all that Wardreeve has
	} `json:"languages,omitzero"`
	Branding struct {
		Color   string `json:"color,omitempty"`   // #rrggbb
		Logo    string `json:"logo,omitempty"`    // hash of the uploaded picture; SetLogo writes it
		Support string `json:"support,omitempty"` // shown on sign-in problems
	} `json:"branding,omitzero"`
	Session struct {
		IdleMinutes   int `json:"idle_minutes,omitempty"`
		MaxHours      int `json:"max_hours,omitempty"`
		MaxConcurrent int `json:"max_concurrent,omitempty"` // 0: no limit; otherwise the oldest ends
	} `json:"session,omitzero"`
	Login struct {
		NoPassword bool   `json:"no_password,omitempty"` // passwords cannot be used to sign in
		EmailCode  bool   `json:"email_code,omitempty"`  // sign in with a code sent by email
		SMSCode    bool   `json:"sms_code,omitempty"`    // SMS as a second factor, for those without another
		SignUp     bool   `json:"sign_up,omitempty"`
		MFA        string `json:"mfa,omitempty"`  // "", "optional", "admins", "all"
		Risk       string `json:"risk,omitempty"` // "" (record), "step_up" (ask for a second factor), "block" (refuse high risk)

		Application   string `json:"application,omitempty"`    // client whose pages people see who come from nowhere, such as those who were invited
		PasskeyDomain string `json:"passkey_domain,omitempty"` // a parent domain of this server's host, to share passkeys with applications there
	} `json:"login,omitzero"`
	Password struct {
		MinLength  int      `json:"min_length,omitempty"`   // default 15, or 8 where a second factor is required
		MaxAgeDays int      `json:"max_age_days,omitempty"` // default 0: no forced change (NIST SP 800-63B)
		Blocked    []string `json:"blocked,omitempty"`      // extra words that may not occur, such as the company name
	} `json:"password,omitzero"`
	Decisions struct {
		LogPermits    bool `json:"log_permits,omitempty"`
		LogInputs     bool `json:"log_inputs,omitempty"`
		RetentionDays int  `json:"retention_days,omitempty"`
	} `json:"decisions,omitzero"`
	Lifecycle struct {
		InactiveDays int  `json:"suspend_inactive_days,omitempty"` // people who do not use their account for so long are warned, then suspended
		SelfDelete   bool `json:"self_delete,omitempty"`           // people may delete their own account
	} `json:"lifecycle,omitzero"`
	Audit struct {
		PersonalDays int `json:"personal_days,omitempty"` // names, addresses and devices leave the audit log after this time
		KeepDays     int `json:"keep_days,omitempty"`     // events leave it; at least a year, default 0: they stay
	} `json:"audit,omitzero"`
	Administration struct {
		Networks []string `json:"networks,omitempty"` // from where people may administer, such as 192.0.2.0/24; empty: anywhere
	} `json:"administration,omitzero"`
	Governance struct {
		StaleDays int `json:"stale_days,omitempty"` // unused access is reported after this time
	} `json:"governance,omitzero"`
}

var (
	slugRE  = regexp.MustCompile(`^[a-z][a-z0-9-]{1,38}$`)
	logoRE  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	colorRE = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	hostRE  = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
)

// Validate reports the first setting that is out of range.
func (s Settings) Validate() error {
	if _, err := time.LoadLocation(s.Timezone); err != nil {
		return authz.Invalid{Msg: "timezone is not a known IANA zone"}
	}
	for _, l := range append(slices.Clone(s.Languages.Offered), s.Languages.Default) {
		if l != "" && !i18n.Known(l) {
			return authz.Invalid{Msg: fmt.Sprintf("%q is not a language that Wardreeve has", l)}
		}
	}
	if o, d := s.Languages.Offered, s.Languages.Default; len(o) > 0 && d != "" && !slices.Contains(o, d) {
		return authz.Invalid{Msg: "languages.default is not among those that are offered"}
	}
	if c := s.Branding.Color; c != "" && !colorRE.MatchString(c) {
		return authz.Invalid{Msg: "branding.color is not of the form #rrggbb"}
	}
	if l := s.Branding.Logo; l != "" && !logoRE.MatchString(l) {
		return authz.Invalid{Msg: "branding.logo is set by uploading a picture"}
	}
	for name, r := range map[string][3]int{
		"session.idle_minutes": {s.Session.IdleMinutes, 5, 60 * 24 * 30}, "session.max_hours": {s.Session.MaxHours, 1, 24 * 90}, "session.max_concurrent": {s.Session.MaxConcurrent, 1, 1000},
		"password.min_length": {s.Password.MinLength, 8, 64}, "password.max_age_days": {s.Password.MaxAgeDays, 1, 3650}, "decisions.retention_days": {s.Decisions.RetentionDays, 1, 3650}, "governance.stale_days": {s.Governance.StaleDays, 1, 3650},
		"lifecycle.suspend_inactive_days": {s.Lifecycle.InactiveDays, 14, 3650}, "audit.personal_days": {s.Audit.PersonalDays, 30, 3650}, "audit.keep_days": {s.Audit.KeepDays, 365, 36500},
	} {
		if r[0] != 0 && (r[0] < r[1] || r[0] > r[2]) {
			return authz.Invalid{Msg: fmt.Sprintf("%s must be between %d and %d", name, r[1], r[2])}
		}
	}
	if _, err := Networks(s.Administration.Networks); err != nil {
		return err
	}
	if d := s.Login.PasskeyDomain; d != "" && !hostRE.MatchString(d) {
		return authz.Invalid{Msg: "login.passkey_domain is not a domain"}
	}
	if !oneOf(s.Login.MFA, "", "optional", "admins", "all") || !oneOf(s.Login.Risk, "", "step_up", "block") {
		return authz.Invalid{Msg: "login.mfa is optional, admins or all; login.risk is step_up or block"}
	}
	return nil
}

// Networks reads a list of networks and single addresses.
func Networks(list []string) (out []netip.Prefix, err error) {
	if len(list) > 100 {
		return nil, authz.Invalid{Msg: "at most 100 networks can be named"}
	}
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if a, e := netip.ParseAddr(s); e == nil && a.Zone() == "" {
			p, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		if err != nil || p.Addr().Is4In6() {
			return nil, authz.Invalid{Msg: fmt.Sprintf("%q is not a network such as 192.0.2.0/24 or 2001:db8::/32", s)}
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Inside reports whether an address is in one of the networks. Without any, every address is.
func Inside(networks []string, ip string) bool {
	if len(networks) == 0 {
		return true
	}
	a, err := netip.ParseAddr(ip)
	ps, bad := Networks(networks)
	return err == nil && bad == nil && slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a.Unmap().WithZone("")) })
}

// Language is the one to use for somebody who asks for these, the most wanted first. Each is a code, a list of
// tags or a header Accept-Language.
func (s Settings) Language(wanted ...string) string {
	for _, w := range wanted {
		if w == "" {
			continue
		}
		if l := i18n.Match(w, s.Languages.Offered); l != "" {
			return l
		}
	}
	if s.Languages.Default != "" {
		return s.Languages.Default
	}
	return i18n.Offered(s.Languages.Offered)[0]
}

func oneOf(s string, list ...string) bool {
	for _, x := range list {
		if s == x {
			return true
		}
	}
	return false
}

// Idle and Max are the session limits.
func (s Settings) Idle() time.Duration {
	return time.Duration(or(s.Session.IdleMinutes, 12*60)) * time.Minute
}
func (s Settings) Max() time.Duration { return time.Duration(or(s.Session.MaxHours, 24*7)) * time.Hour }

func or(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

const columns = `id, slug, name, status, settings, limits, created_at, delete_at`

// Create adds a tenant with its keys and built-in roles, and with what then adds to it, if it is not nil: all of it or nothing.
func Create(ctx context.Context, d *db.DB, k *keys.Service, slug, name string, then func(*db.Tx, Tenant) error) (Tenant, error) {
	if !slugRE.MatchString(slug) {
		return Tenant{}, authz.Invalid{Msg: "a tenant's short name has 2 to 39 lower-case letters, digits and '-', starting with a letter"}
	}
	if err := CheckName(name); err != nil {
		return Tenant{}, err
	}
	var t Tenant
	err := d.InTenant(ctx, uuid.Must(uuid.NewV7()), func(tx *db.Tx) (err error) {
		if t, err = db.One[Tenant](ctx, tx, `INSERT INTO tenants (id, slug, name) VALUES ($1, $2, $3) RETURNING `+columns, tx.Tenant, slug, name); db.Violates(err, "slug") {
			return authz.Invalid{Msg: "the short name is taken"}
		} else if err != nil {
			return err
		}
		if err := prepare(ctx, tx, k); err != nil || then == nil {
			return err
		}
		return then(tx, t)
	})
	return t, err
}

func prepare(ctx context.Context, tx *db.Tx, k *keys.Service) error {
	var ready bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM roles WHERE tenant_id = $1 AND name = $2)`, tx.Tenant, authz.OwnerRole).Scan(&ready); err != nil || ready {
		return err
	}
	if err := k.Init(ctx, tx); err != nil {
		return err
	}
	if err := authz.CreateBuiltinRoles(ctx, tx); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "tenant.created", Target: "tenant:" + tx.Tenant.String()})
}

// Repair finishes tenants whose creation was interrupted, which could happen up to 1.0.0-beta.5.
func Repair(ctx context.Context, d *db.DB, k *keys.Service, id uuid.UUID) error {
	return d.InTenant(ctx, id, func(tx *db.Tx) error { return prepare(ctx, tx, k) })
}

// List returns all tenants. Platform administration only.
func List(ctx context.Context, d *db.DB) (out []Tenant, err error) {
	err = d.InPlatform(ctx, func(tx pgx.Tx) (err error) {
		out, err = db.All[Tenant](ctx, tx, `SELECT `+columns+` FROM tenants ORDER BY slug`)
		return err
	})
	return out, err
}

// BySlug and ByHost find the tenant a request is for.
func BySlug(ctx context.Context, d *db.DB, slug string) (t Tenant, err error) {
	err = d.InPlatform(ctx, func(tx pgx.Tx) (err error) {
		t, err = db.One[Tenant](ctx, tx, `SELECT `+columns+` FROM tenants WHERE slug = $1`, slug)
		return err
	})
	return t, err
}

func ByHost(ctx context.Context, d *db.DB, host string) (t Tenant, err error) {
	err = d.InPlatform(ctx, func(tx pgx.Tx) (err error) {
		t, err = db.One[Tenant](ctx, tx, `SELECT t.id, t.slug, t.name, t.status, t.settings, t.limits, t.created_at, t.delete_at FROM tenant_domains d JOIN tenants t ON t.id = d.tenant_id
			WHERE d.host = $1 AND d.verified_at IS NOT NULL`, strings.ToLower(host))
		return err
	})
	return t, err
}

// Get reads the current tenant.
func Get(ctx context.Context, tx *db.Tx) (Tenant, error) {
	return db.One[Tenant](ctx, tx, `SELECT `+columns+` FROM tenants WHERE id = $1`, tx.Tenant)
}

// CheckName keeps the name fit for mails, which go to people who know nobody here.
func CheckName(name string) error {
	switch {
	case strings.TrimSpace(name) == "":
		return authz.Invalid{Msg: "a tenant needs a name"}
	case utf8.RuneCountInString(name) > 100 || strings.ContainsFunc(name, unicode.IsControl) || strings.Contains(name, "://") || strings.Contains(strings.ToLower(name), "www."):
		return authz.Invalid{Msg: "the name of an organization has at most 100 characters and no address of a web page: it stands in mails"}
	}
	return nil
}

// Update changes name and settings. Whoever changes a part of them calls BumpRevision before reading them, or takes back
// what somebody else changes meanwhile.
func Update(ctx context.Context, tx *db.Tx, name string, s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	old, err := Get(ctx, tx)
	if err != nil {
		return err
	}
	if name != old.Name {
		if err := CheckName(name); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE tenants SET name = $2, settings = $3 WHERE id = $1`, tx.Tenant, name, s); err != nil {
		return err
	}
	if err := tx.Change(ctx, "tenant", map[string]any{"timezone": s.Timezone}); err != nil {
		return err
	}
	a, _ := json.Marshal(old.Settings)
	b, _ := json.Marshal(s)
	return audit.Record(ctx, tx, audit.Event{Type: "tenant.updated", Target: "tenant:" + tx.Tenant.String(), Data: map[string]any{"before": json.RawMessage(a), "after": json.RawMessage(b)}})
}

// SetStatus suspends or resumes a tenant. While suspended, nothing in it works.
func SetStatus(ctx context.Context, d *db.DB, id uuid.UUID, status string) error {
	if status != "active" && status != "suspended" {
		return authz.Invalid{Msg: "status is active or suspended"}
	}
	return d.InTenant(ctx, id, func(tx *db.Tx) error {
		t, err := Get(ctx, tx)
		if err != nil {
			return err
		}
		if t.Slug == System && status != "active" {
			return authz.Invalid{Msg: "the system tenant cannot be suspended"}
		}
		if t.DeleteAt != nil && status == "active" {
			return authz.Invalid{Msg: "the tenant is going to be deleted; cancel that first"}
		}
		if err := tx.BumpRevision(ctx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tenants SET status = $2 WHERE id = $1`, id, status); err != nil {
			return err
		}
		if err := tx.Change(ctx, "tenant", map[string]any{"status": status}); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{Type: "tenant." + status, Target: "tenant:" + id.String()})
	})
}

// Delete stops a tenant and sets the time from which it can be deleted for good, or with a nil time keeps
// it after all. It stays suspended then: whoever keeps it resumes it separately, so that a mistake in one
// step does not open it. slug must be its short name, which nobody types by accident.
func Delete(ctx context.Context, d *db.DB, id uuid.UUID, slug string, at *time.Time) (t Tenant, err error) {
	err = d.InTenant(ctx, id, func(tx *db.Tx) error {
		if t, err = Get(ctx, tx); err != nil {
			return err
		}
		if t.Slug == System {
			return authz.Invalid{Msg: "the system tenant cannot be deleted"}
		}
		if at != nil && t.Slug != slug {
			return authz.Invalid{Msg: "the short name of the tenant does not match"}
		}
		if at == nil && t.DeleteAt == nil {
			return nil
		}
		if err := tx.BumpRevision(ctx); err != nil {
			return err
		}
		event, data := "tenant.kept", map[string]any(nil)
		if at != nil {
			event, data = "tenant.deletion_scheduled", map[string]any{"at": at.UTC()}
		}
		if t, err = db.One[Tenant](ctx, tx, `UPDATE tenants SET status = 'suspended', delete_at = $2 WHERE id = $1 RETURNING `+columns, id, at); err != nil {
			return err
		}
		if err := tx.Change(ctx, "tenant", map[string]any{"status": t.Status}); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{Type: event, Target: "tenant:" + id.String(), Data: data})
	})
	return t, err
}

// Limits are set by the platform's operator, so that one tenant cannot take everything from the others.
// 0 means no limit.
type Limits struct {
	Requests      int `json:"requests_per_minute,omitempty"` // to one server
	Users         int `json:"users,omitempty"`
	Applications  int `json:"applications,omitempty"`
	Relationships int `json:"relationships,omitempty"`
}

// SetLimits replaces the limits of a tenant. What it has already stays; only more is refused.
func SetLimits(ctx context.Context, d *db.DB, id uuid.UUID, l Limits) error {
	if min(l.Requests, l.Users, l.Applications, l.Relationships) < 0 || max(l.Requests, l.Users, l.Applications, l.Relationships) > 1e9 {
		return authz.Invalid{Msg: "a limit is between 0, which means none, and a billion"}
	}
	return d.InTenant(ctx, id, func(tx *db.Tx) error {
		t, err := Get(ctx, tx)
		if err != nil {
			return err
		}
		if t.Slug == System && l != (Limits{}) {
			return authz.Invalid{Msg: "the system tenant has no limits: its administrators must get in when it matters"}
		}
		if _, err := tx.Exec(ctx, `UPDATE tenants SET limits = $2 WHERE id = $1`, id, l); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{Type: "tenant.limits", Target: "tenant:" + id.String(), Data: map[string]any{"before": t.Limits, "after": l}})
	})
}

// SetLogo stores the picture that the sign-in pages show, or removes it when data is empty. Only pictures
// whose decoder is small and well known are taken, and no SVG, which can contain programs.
func SetLogo(ctx context.Context, tx *db.Tx, data []byte) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	t, err := Get(ctx, tx)
	if err != nil {
		return err
	}
	if t.Settings.Branding.Logo = ""; len(data) > 0 {
		c, kind, err := image.DecodeConfig(bytes.NewReader(data))
		if err != nil || len(data) > 256<<10 || c.Width > 2000 || c.Height > 2000 {
			return authz.Invalid{Msg: "the logo is a PNG or JPEG picture of at most 256 KiB and 2000 pixels on each side"}
		}
		h := sha256.Sum256(data)
		t.Settings.Branding.Logo = hex.EncodeToString(h[:16])
		if _, err := tx.Exec(ctx, `INSERT INTO logos (tenant_id, hash, type, data) VALUES ($1,$2,$3,$4)
			ON CONFLICT (tenant_id) DO UPDATE SET hash = excluded.hash, type = excluded.type, data = excluded.data`, tx.Tenant, t.Settings.Branding.Logo, "image/"+kind, data); err != nil {
			return err
		}
	} else if _, err := tx.Exec(ctx, `DELETE FROM logos WHERE tenant_id = $1`, tx.Tenant); err != nil {
		return err
	}
	return Update(ctx, tx, t.Name, t.Settings)
}

// Logo returns the picture with that hash.
func Logo(ctx context.Context, tx *db.Tx, hash string) (kind string, data []byte, err error) {
	err = tx.QueryRow(ctx, `SELECT type, data FROM logos WHERE tenant_id = $1 AND hash = $2`, tx.Tenant, hash).Scan(&kind, &data)
	if errors.Is(err, pgx.ErrNoRows) {
		err = db.ErrNotFound
	}
	return kind, data, err
}

// Domain is a host name of a tenant. It is used only after its owner has proved control in DNS.
type Domain struct {
	Host       string     `json:"host"`
	Token      string     `json:"token"` // to publish as TXT record _wardreeve-challenge.<host>
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
}

func Domains(ctx context.Context, tx *db.Tx) ([]Domain, error) {
	return db.All[Domain](ctx, tx, `SELECT host, token, verified_at FROM tenant_domains WHERE tenant_id = $1 ORDER BY host`, tx.Tenant)
}

func AddDomain(ctx context.Context, tx *db.Tx, host string) (Domain, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !hostRE.MatchString(host) {
		return Domain{}, authz.Invalid{Msg: "that is not a host name"}
	}
	d, err := db.One[Domain](ctx, tx, `INSERT INTO tenant_domains (host, tenant_id, token) VALUES ($1,$2,$3) RETURNING host, token, verified_at`, host, tx.Tenant, secret.Token())
	if db.Violates(err, "") {
		return d, authz.Invalid{Msg: "the host name is already registered"}
	}
	if err != nil {
		return d, err
	}
	return d, audit.Record(ctx, tx, audit.Event{Type: "domain.added", Target: "tenant:" + tx.Tenant.String(), Data: map[string]any{"host": host}})
}

// VerifyDomain compares the published TXT records with the token.
func VerifyDomain(ctx context.Context, tx *db.Tx, host string, records []string, lookupErr error) error {
	d, err := db.One[Domain](ctx, tx, `SELECT host, token, verified_at FROM tenant_domains WHERE tenant_id = $1 AND host = $2`, tx.Tenant, host)
	if err != nil {
		return err
	}
	if lookupErr != nil {
		return authz.Invalid{Msg: "the TXT record _wardreeve-challenge." + d.Host + " could not be read"}
	}
	for _, r := range records {
		if strings.TrimSpace(r) == d.Token {
			if _, err := tx.Exec(ctx, `UPDATE tenant_domains SET verified_at = now() WHERE tenant_id = $1 AND host = $2`, tx.Tenant, host); db.Violates(err, "tenant_domains_owner") {
				return authz.Invalid{Msg: "another tenant has proved control of this name"}
			} else if err != nil {
				return err
			}
			return audit.Record(ctx, tx, audit.Event{Type: "domain.verified", Target: "tenant:" + tx.Tenant.String(), Data: map[string]any{"host": host}})
		}
	}
	return authz.Invalid{Msg: "the TXT record does not contain the token"}
}

func RemoveDomain(ctx context.Context, tx *db.Tx, host string) error {
	c, err := tx.Exec(ctx, `DELETE FROM tenant_domains WHERE tenant_id = $1 AND host = $2`, tx.Tenant, host)
	if err != nil {
		return err
	}
	if c.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return audit.Record(ctx, tx, audit.Event{Type: "domain.removed", Target: "tenant:" + tx.Tenant.String(), Data: map[string]any{"host": host}})
}

// Package directory holds people, service accounts and groups.
package directory

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/mail"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/google/uuid"
	"golang.org/x/text/secure/precis"
	"golang.org/x/text/unicode/norm"
)

type User struct {
	ID            uuid.UUID      `json:"id"`
	Kind          string         `json:"kind"` // human or service
	Username      string         `json:"username"`
	Email         *string        `json:"email,omitempty"`
	EmailVerified bool           `json:"email_verified"`
	Phone         *string        `json:"phone,omitempty"`
	PhoneVerified bool           `json:"phone_verified"`
	Name          string         `json:"name"`
	Status        string         `json:"status"` // invited, active, suspended
	Attributes    map[string]any `json:"attributes"`
	ExternalID    *string        `json:"external_id,omitempty"`
	ManagedBy     string         `json:"managed_by,omitempty"` // scim: kept up to date from outside
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	LastLoginAt   *time.Time     `json:"last_login_at,omitempty"`
	ValidUntil    *time.Time     `json:"valid_until,omitempty"` // the account ends then, by itself
	Language      string         `json:"language,omitempty"`    // that the person reads, such as fr; empty: nobody has said
}

const userColumns = `id, kind, username, email, email_verified, phone, phone_verified, name, ` + db.Status + ` AS status, attributes, external_id, managed_by, created_at, updated_at, last_login_at, valid_until, language`

// Reads is the language for something that the person has just asked for: their own, or that of the request.
func (u User) Reads(ctx context.Context) string {
	if u.Language != "" {
		return u.Language
	}
	return i18n.From(ctx)
}

type Directory struct{ Authz *authz.Engine }

func invalid(msg string) error { return authz.Invalid{Msg: msg} }

// ErrTaken says that a unique value is in use. Public pages must not pass it on.
var ErrTaken = authz.Invalid{Msg: "the username, email address, phone number or external ID is already in use"}

var phoneRE = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

// Key makes the form of a username that must be unique: case, width and composition do not matter.
func Key(username string) (string, error) {
	k, err := precis.UsernameCaseMapped.CompareKey(username)
	if err != nil || len(k) > 128 {
		return "", invalid("the username is empty, too long or contains characters that are not allowed")
	}
	return k, nil
}

// EmailKey makes the form of an address that must be unique.
func EmailKey(email string) (string, error) {
	a, err := mail.ParseAddress(email)
	if err != nil || a.Address != email || len(email) > 254 || strings.ContainsAny(email, "\r\n\"") {
		return "", invalid("the email address is not valid")
	}
	// Letters that look alike become the same here, so what comes out has to be looked at again: a wide @ must not
	// make another address of it.
	key := strings.ToLower(norm.NFKC.String(email))
	if a, err := mail.ParseAddress(key); err != nil || a.Address != key || strings.Count(key, "@") != 1 {
		return "", invalid("the email address is not valid")
	}
	return key, nil
}

func (u *User) check() (username, email *string, err error) {
	k, err := Key(u.Username)
	if err != nil {
		return nil, nil, err
	}
	username = &k
	if u.Email != nil && *u.Email == "" {
		u.Email = nil
	}
	if u.Email != nil {
		e, err := EmailKey(*u.Email)
		if err != nil {
			return nil, nil, err
		}
		email = &e
	} else {
		u.EmailVerified = false
	}
	if u.Phone != nil && *u.Phone == "" {
		u.Phone = nil
	}
	if u.Phone != nil && !phoneRE.MatchString(*u.Phone) {
		return nil, nil, invalid("a phone number is written +<country><number>, digits only")
	}
	if u.Phone == nil {
		u.PhoneVerified = false
	}
	if u.ExternalID != nil && *u.ExternalID == "" {
		u.ExternalID = nil
	}
	if len(u.Name) > 200 {
		return nil, nil, invalid("the name is too long")
	}
	if raw, err := json.Marshal(u.Attributes); err != nil || len(raw) > 32<<10 {
		return nil, nil, invalid("attributes are larger than 32 KiB")
	}
	if u.Attributes == nil {
		u.Attributes = map[string]any{}
	}
	if u.Language != "" && !i18n.Known(u.Language) {
		return nil, nil, invalid("the language is not one that Wardreeve has")
	}
	if u.Kind != "human" && u.Kind != "service" {
		return nil, nil, invalid("kind is human or service")
	}
	return username, email, nil
}

// changed puts the part of a user that decisions depend on into the change feed.
func changed(ctx context.Context, tx *db.Tx, u User) error {
	return tx.Change(ctx, "user", authz.Principal{ID: u.ID.String(), Kind: u.Kind, Username: u.Username, Status: u.Status, Attributes: u.Attributes, ValidUntil: u.ValidUntil})
}

// CreateUser adds a user. The ID is always made here (ID-01).
func (d *Directory) CreateUser(ctx context.Context, tx *db.Tx, u User) (User, error) {
	if u.Status == "" {
		u.Status = "active"
	}
	if u.Kind == "" {
		u.Kind = "human"
	}
	if u.Status != "active" && u.Status != "invited" && u.Status != "suspended" {
		return u, invalid("status is invited, active or suspended")
	}
	if u.ended() {
		return u, invalid("valid_until has passed already")
	}
	name, email, err := u.check()
	if err != nil {
		return u, err
	}
	if err := tx.BumpRevision(ctx); err != nil {
		return u, err
	}
	out, err := db.One[User](ctx, tx, `INSERT INTO users (tenant_id, kind, username, username_key, email, email_key, email_verified, phone, phone_verified, name, status, attributes, external_id, valid_until, language)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING `+userColumns,
		tx.Tenant, u.Kind, u.Username, name, u.Email, email, u.EmailVerified, u.Phone, u.PhoneVerified, u.Name, u.Status, u.Attributes, u.ExternalID, u.ValidUntil, u.Language)
	if db.Violates(err, "users") {
		return u, ErrTaken
	}
	if err != nil {
		return u, err
	}
	if err := tx.Room(ctx, "users"); err != nil {
		return u, err
	}
	if err := changed(ctx, tx, out); err != nil {
		return u, err
	}
	return out, audit.Record(ctx, tx, audit.Event{Type: "user.created", Target: "user:" + out.ID.String(), User: out.ID, Data: map[string]any{"kind": out.Kind, "status": out.Status},
		Personal: map[string]any{"username": out.Username, "email": out.Email}})
}

func GetUser(ctx context.Context, tx *db.Tx, id uuid.UUID) (User, error) {
	return db.One[User](ctx, tx, `SELECT `+userColumns+` FROM users WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id)
}

// FindLogin finds a person by what they type at sign-in: a verified email address or phone number,
// or a username. What somebody has proved comes before what somebody else has chosen as a name.
func FindLogin(ctx context.Context, tx *db.Tx, login string) (User, error) {
	login = strings.TrimSpace(login)
	key, _ := Key(login)
	email, _ := EmailKey(login)
	return db.One[User](ctx, tx, `SELECT `+userColumns+` FROM users WHERE tenant_id = $1 AND kind = 'human' AND
		(username_key = nullif($2, '') OR email_key = nullif($3, '') AND email_verified OR phone = $4 AND phone_verified)
		ORDER BY coalesce(email_key = nullif($3, '') AND email_verified, false) DESC, coalesce(phone = $4 AND phone_verified, false) DESC LIMIT 1`, tx.Tenant, key, email, login)
}

// FindEmail finds the person whose verified address this is.
func FindEmail(ctx context.Context, tx *db.Tx, email string) (User, error) {
	key, err := EmailKey(email)
	if err != nil {
		return User{}, err
	}
	return db.One[User](ctx, tx, `SELECT `+userColumns+` FROM users WHERE tenant_id = $1 AND kind = 'human' AND email_key = $2 AND email_verified`, tx.Tenant, key)
}

// UserFilter selects users for lists.
type UserFilter struct {
	Search string // part of username, name or email
	Status string
	Kind   string
	After  uuid.UUID
	Limit  int
}

func ListUsers(ctx context.Context, tx *db.Tx, f UserFilter) ([]User, error) {
	like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(f.Search) + "%"
	return db.All[User](ctx, tx, `SELECT `+userColumns+` FROM users WHERE tenant_id = $1 AND id > $2 AND ($3 = '%%' OR username ILIKE $3 OR name ILIKE $3 OR email ILIKE $3)
		AND ($4 = '' OR `+db.Status+` = $4) AND ($5 = '' OR kind = $5) ORDER BY id LIMIT $6`, tx.Tenant, f.After, like, f.Status, f.Kind, f.Limit)
}

// UpdateUser stores u. Suspension ends every session and token in the same transaction (ID-02).
// Changing the address of someone else needs control over them, because recovery goes there.
func (d *Directory) UpdateUser(ctx context.Context, tx *db.Tx, u User) (User, error) {
	if err := tx.BumpRevision(ctx); err != nil {
		return u, err
	}
	old, err := db.One[User](ctx, tx, `SELECT `+userColumns+` FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tx.Tenant, u.ID)
	if err != nil {
		return u, err
	}
	if !u.UpdatedAt.IsZero() && !u.UpdatedAt.Equal(old.UpdatedAt) {
		return u, db.ErrStale // changed between the caller's reading and now: what is not meant to change would go back
	}
	u.Kind = old.Kind
	name, email, err := u.check()
	if err != nil {
		return u, err
	}
	if u.Status != old.Status && (u.Status != "active" && u.Status != "suspended" && u.Status != "invited") {
		return u, invalid("status is invited, active or suspended")
	}
	if u.ended() {
		if u.Status == "active" && old.Status == "suspended" {
			return u, invalid("the end of this account has passed; move or remove valid_until as well")
		}
		if u.Status == "active" {
			u.Status = "suspended"
		}
	}
	term := !sameTime(old.ValidUntil, u.ValidUntil)
	moved := !same(old.Email, u.Email) || !same(old.Phone, u.Phone)
	if moved || old.Username != u.Username || u.EmailVerified && !old.EmailVerified || u.PhoneVerified && !old.PhoneVerified {
		if err := d.Authz.MayControl(ctx, tx, u.ID); err != nil {
			return u, err
		}
	}
	if old.Status != u.Status || term {
		if err := d.Authz.MayStop(ctx, tx, u.ID); err != nil {
			return u, err
		}
	}
	var out User
	err = d.Authz.Guarded(ctx, tx, func() (err error) { // updated_at always grows: transactions can begin in the same microsecond
		out, err = db.One[User](ctx, tx, `UPDATE users SET username = $3, username_key = $4, email = $5, email_key = $6, email_verified = $7, phone = $8, phone_verified = $9,
			name = $10, status = $11, attributes = $12, external_id = $13, valid_until = $14, language = $15, warned_at = CASE WHEN status = $11 THEN warned_at END, updated_at = greatest(now(), updated_at + interval '1 microsecond') WHERE tenant_id = $1 AND id = $2 RETURNING `+userColumns,
			tx.Tenant, u.ID, u.Username, name, u.Email, email, u.EmailVerified, u.Phone, u.PhoneVerified, u.Name, u.Status, u.Attributes, u.ExternalID, u.ValidUntil, u.Language)
		return err
	})
	if db.Violates(err, "users") {
		return u, ErrTaken
	}
	if err != nil {
		return u, err
	}
	if out.Status != "active" && (old.Status == "active" || old.ended()) { // the job that ends accounts comes here with the second
		if err := session.EndUser(ctx, tx, u.ID, "suspended", uuid.Nil); err != nil {
			return u, err
		}
	}
	if old.Status == "invited" && out.Status != "invited" {
		// They are here, by whichever way. The invitation would let whoever reads the mailbox choose how to sign in.
		if _, err := tx.Exec(ctx, `UPDATE one_time_tokens SET consumed_at = now() WHERE tenant_id = $1 AND user_id = $2 AND purpose = 'invite' AND consumed_at IS NULL`, tx.Tenant, u.ID); err != nil {
			return u, err
		}
	}
	if moved {
		// Links and codes sent to the old address must not work any more.
		if _, err := tx.Exec(ctx, `UPDATE one_time_tokens SET consumed_at = now() WHERE tenant_id = $1 AND user_id = $2 AND consumed_at IS NULL`, tx.Tenant, u.ID); err != nil {
			return u, err
		}
		if err := session.EndBegun(ctx, tx, u.ID, nil); err != nil {
			return u, err
		}
	}
	if err := changed(ctx, tx, out); err != nil {
		return u, err
	}
	fields := []string{}
	for f, differs := range map[string]bool{"username": old.Username != out.Username, "email": !same(old.Email, out.Email), "phone": !same(old.Phone, out.Phone), "name": old.Name != out.Name,
		"status": old.Status != out.Status, "attributes": !sameJSON(old.Attributes, out.Attributes), "external_id": !same(old.ExternalID, out.ExternalID), "language": old.Language != out.Language, "valid_until": term} {
		if differs {
			fields = append(fields, f)
		}
	}
	return out, audit.Record(ctx, tx, audit.Event{Type: "user.updated", Target: "user:" + u.ID.String(), User: u.ID, Data: map[string]any{"fields": fields, "status": out.Status}})
}

// ended reports whether the account's own end has passed.
func (u User) ended() bool { return u.ValidUntil != nil && !time.Now().Before(*u.ValidUntil) }

func sameTime(a, b *time.Time) bool { return a == b || a != nil && b != nil && a.Equal(*b) }

func same(a, b *string) bool { return a == b || a != nil && b != nil && *a == *b }

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// DeleteUser removes a user with all credentials, sessions and relationships, and the personal part
// of the audit records about them. The audit chain stays valid (ID-05).
func (d *Directory) DeleteUser(ctx context.Context, tx *db.Tx, id uuid.UUID) error {
	if err := tx.BumpRevision(ctx); err != nil {
		return err
	}
	if _, err := GetUser(ctx, tx, id); err != nil {
		return err
	}
	if err := d.Authz.MayStop(ctx, tx, id); err != nil {
		return err
	}
	if err := session.EndUser(ctx, tx, id, "deleted", uuid.Nil); err != nil {
		return err
	}
	if err := d.Authz.RemoveObject(ctx, tx, authz.Ref{Type: "user", ID: id.String()}); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM users WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id); err != nil {
		if db.Violates(err, "clients") {
			return invalid("an OAuth client uses this service account; delete the client first")
		}
		return err
	}
	for _, q := range []string{
		`DELETE FROM permission_usage WHERE tenant_id = $1 AND principal_id = $2::uuid`,
		`DELETE FROM decision_log WHERE tenant_id = $1 AND principal = $2::text`,
	} {
		if _, err := tx.Exec(ctx, q, tx.Tenant, id.String()); err != nil {
			return err
		}
	}
	if err := tx.Change(ctx, "user-", map[string]any{"id": id}); err != nil {
		return err
	}
	if err := audit.Record(ctx, tx, audit.Event{Type: "user.deleted", Target: "user:" + id.String()}); err != nil {
		return err
	}
	return audit.Erase(ctx, tx, id)
}

// ---------------------------------------------------------------- groups

type Group struct {
	ID          uuid.UUID      `json:"id"`
	Kind        string         `json:"kind"` // group, organization, department, team
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Attributes  map[string]any `json:"attributes"`
	ExternalID  *string        `json:"external_id,omitempty"`
	ManagedBy   string         `json:"managed_by,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

const groupColumns = `id, kind, name, description, attributes, external_id, managed_by, created_at, updated_at`

func (g *Group) check() (string, error) {
	if g.Kind == "" {
		g.Kind = "group"
	}
	if g.Kind != "group" && g.Kind != "organization" && g.Kind != "department" && g.Kind != "team" {
		return "", invalid("kind is group, organization, department or team")
	}
	g.Name = strings.TrimSpace(norm.NFC.String(g.Name))
	if g.Name == "" || len(g.Name) > 200 || strings.ContainsFunc(g.Name, func(r rune) bool { return r < ' ' }) {
		return "", invalid("a group needs a name of at most 200 bytes without control characters")
	}
	if g.Attributes == nil {
		g.Attributes = map[string]any{}
	}
	if raw, err := json.Marshal(g.Attributes); err != nil || len(raw) > 32<<10 {
		return "", invalid("attributes are larger than 32 KiB")
	}
	return strings.ToLower(norm.NFKC.String(g.Name)), nil
}

// SaveGroup creates a group when its ID is empty and updates it otherwise.
func (d *Directory) SaveGroup(ctx context.Context, tx *db.Tx, g Group) (Group, error) {
	key, err := g.check()
	if err != nil {
		return g, err
	}
	if err := tx.BumpRevision(ctx); err != nil {
		return g, err
	}
	event := "group.updated"
	var out Group
	if g.ID == uuid.Nil {
		event = "group.created"
		out, err = db.One[Group](ctx, tx, `INSERT INTO groups (tenant_id, kind, name, name_key, description, attributes, external_id) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING `+groupColumns,
			tx.Tenant, g.Kind, g.Name, key, g.Description, g.Attributes, g.ExternalID)
	} else {
		out, err = db.One[Group](ctx, tx, `UPDATE groups SET kind = $3, name = $4, name_key = $5, description = $6, attributes = $7, external_id = $8, updated_at = now()
			WHERE tenant_id = $1 AND id = $2 RETURNING `+groupColumns, tx.Tenant, g.ID, g.Kind, g.Name, key, g.Description, g.Attributes, g.ExternalID)
	}
	if db.Violates(err, "groups") {
		return g, invalid("a group of this kind and name, or with this external ID, exists already")
	}
	if err != nil {
		return g, err
	}
	if err := tx.Change(ctx, "group", map[string]any{"id": out.ID, "name": out.Name}); err != nil {
		return g, err
	}
	return out, audit.Record(ctx, tx, audit.Event{Type: event, Target: "group:" + out.ID.String(), Data: map[string]any{"kind": out.Kind, "name": out.Name}})
}

func GetGroup(ctx context.Context, tx *db.Tx, id uuid.UUID) (Group, error) {
	return db.One[Group](ctx, tx, `SELECT `+groupColumns+` FROM groups WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id)
}

func ListGroups(ctx context.Context, tx *db.Tx, search string, after uuid.UUID, limit int) ([]Group, error) {
	return db.All[Group](ctx, tx, `SELECT `+groupColumns+` FROM groups WHERE tenant_id = $1 AND id > $2 AND strpos(name_key, lower($3)) > 0 OR tenant_id = $1 AND id > $2 AND $3 = '' ORDER BY id LIMIT $4`, tx.Tenant, after, search, limit)
}

// DeleteGroup removes a group, its memberships and everything granted to it.
func (d *Directory) DeleteGroup(ctx context.Context, tx *db.Tx, id uuid.UUID) error {
	g, err := GetGroup(ctx, tx, id)
	if err != nil {
		return err
	}
	ref := authz.Ref{Type: "group", ID: id.String()}
	if err := d.Authz.MayPass(ctx, tx, authz.Node{Ref: ref, Rel: "manager"}, nil); err != nil {
		return err
	}
	if err := d.Authz.RemoveObject(ctx, tx, ref); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM groups WHERE tenant_id = $1 AND id = $2`, tx.Tenant, id); err != nil {
		return err
	}
	if err := tx.Change(ctx, "group-", map[string]any{"id": id}); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "group.deleted", Target: "group:" + id.String(), Data: map[string]any{"name": g.Name}})
}

// Member is one direct member of a group.
type Member struct {
	Type      string     `json:"type"` // user or group
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Relation  string     `json:"relation"` // member or manager
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Source    string     `json:"source,omitempty"`
}

// Cursor names a member for Members, which goes on after it.
func (m Member) Cursor() string {
	return base64.RawURLEncoding.EncodeToString([]byte(m.Name + "\x00" + m.ID + "\x00" + m.Relation))
}

// Members lists by name.
func Members(ctx context.Context, tx *db.Tx, id uuid.UUID, after string, limit int) ([]Member, error) {
	raw, err := base64.RawURLEncoding.DecodeString(after)
	last := strings.Split(string(raw), "\x00")
	if err != nil || len(last) != 3 && after != "" || !utf8.Valid(raw) {
		return nil, invalid("after is not a value of next")
	}
	last = append(last, "", "")
	return db.All[Member](ctx, tx, `SELECT * FROM (SELECT t.subject_type AS type, t.subject_id AS id, coalesce(u.username, g.name, '') COLLATE "C" AS name, t.relation, t.expires_at, t.source FROM tuples t
		LEFT JOIN users u ON t.subject_type = 'user' AND u.tenant_id = t.tenant_id AND u.id = t.subject_id::uuid
		LEFT JOIN groups g ON t.subject_type = 'group' AND g.tenant_id = t.tenant_id AND g.id = t.subject_id::uuid
		WHERE t.tenant_id = $1 AND t.object_type = 'group' AND t.object_id = $2) m
		WHERE $3 = '' OR (name, id, relation) > ($4, $5, $6) ORDER BY name, id, relation LIMIT $7`, tx.Tenant, id.String(), after, last[0], last[1], last[2], limit)
}

// MemberTuple builds the relationship for a direct member.
func MemberTuple(group uuid.UUID, relation, subjectType, subjectID string) (authz.Tuple, error) {
	t := authz.Tuple{Object: authz.Ref{Type: "group", ID: group.String()}, Relation: relation, Subject: authz.Node{Ref: authz.Ref{Type: subjectType, ID: subjectID}}}
	switch subjectType {
	case "group":
		t.Subject.Rel = "member"
	case "user":
	default:
		return t, invalid("a member is a user or a group")
	}
	return t, nil
}

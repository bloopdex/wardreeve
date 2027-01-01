package api

import (
	"errors"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/google/uuid"
)

// someUsers is how many accounts one import takes. All of them are made in one transaction, during which
// other changes of the tenant wait.
const someUsers = 200

// ImportedUser is an account that moves here from another system.
type ImportedUser struct {
	directory.User
	PasswordHash string `json:"password_hash,omitempty"` // Argon2id, bcrypt, scrypt or PBKDF2; people keep their passwords
	MustChange   bool   `json:"must_change,omitempty"`   // the password must be changed at the first sign-in
}

// UserImport brings accounts. With dry_run everything is tried, and nothing stays.
type UserImport struct {
	Users  []ImportedUser `json:"users"`
	DryRun bool           `json:"dry_run,omitempty"`
}

// UserImported says what became of each account, in the order they were sent.
type UserImported struct {
	Created int            `json:"created"`
	Failed  int            `json:"failed"`
	Items   []ImportedItem `json:"items"`
}

type ImportedItem struct {
	Username string     `json:"username"`
	ID       *uuid.UUID `json:"id,omitempty"`
	Code     string     `json:"code,omitempty"`            // why not, as in the errors of the API
	Error    string     `json:"error,omitempty" say:"yes"` // the same for people
}

var errDryRun = errors.New("only tried")

func (c *Call) importUsers(in UserImport) (out UserImported, err error) {
	if len(in.Users) == 0 || len(in.Users) > someUsers {
		return out, bad("send between 1 and %d users at a time", someUsers)
	}
	for _, u := range in.Users {
		if len(u.Attributes) > 0 {
			if err := c.may("tenant:users.attributes", c.tenant()); err != nil {
				return out, err
			}
			break
		}
	}
	err = c.Tx.Savepoint(c, func(tx *db.Tx) error {
		out = UserImported{Items: make([]ImportedItem, len(in.Users))}
		for i, u := range in.Users {
			item := &out.Items[i]
			item.Username = u.Username
			err := tx.Savepoint(c, func(tx *db.Tx) error {
				made, err := c.importUser(tx, u)
				item.ID = &made.ID
				return err
			})
			if err == nil {
				out.Created++
				continue
			}
			p := problemOf(err)
			if p.Status >= 500 {
				return err
			}
			out.Failed++
			item.ID, item.Code, item.Error = nil, p.Code, p.Detail
		}
		if in.DryRun {
			return errDryRun
		}
		return audit.Record(c, tx, audit.Event{Type: "user.imported", Target: "tenant:" + tx.Tenant.String(), Data: map[string]any{"created": out.Created, "failed": out.Failed}})
	})
	if errors.Is(err, errDryRun) {
		for i := range out.Items {
			out.Items[i].ID = nil // of an account that does not exist
		}
		err = nil
	}
	return out, err
}

func (c *Call) importUser(tx *db.Tx, u ImportedUser) (directory.User, error) {
	if u.ID != uuid.Nil {
		return u.User, errOwnID
	}
	if u.PasswordHash != "" {
		if err := authn.CheckHash(u.PasswordHash); err != nil {
			return u.User, err
		}
		if u.Kind == "service" {
			return u.User, bad("service accounts have no password")
		}
		if u.Status == "invited" {
			return u.User, bad("somebody with a password is not invited; leave status out")
		}
	}
	made, err := c.OAuth.Authn.Dir.CreateUser(c, tx, u.User)
	if err != nil || u.PasswordHash == "" {
		return made, err
	}
	return made, authn.StoreHash(c, tx, made.ID, u.PasswordHash, u.MustChange)
}

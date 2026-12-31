package federation

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/google/uuid"
)

// Trial is one thing that was tried with a provider.
type Trial struct {
	What   string `json:"what" say:"yes"`
	Result string `json:"result"` // ok, failed, or unknown if the provider does not say
	Detail string `json:"detail" say:"yes"`
}

// Try finds out what can be found out about settings without a person signing in. Nothing is saved.
func (s *Service) Try(ctx context.Context, t uuid.UUID, c Connection, plain *string, callback string) ([]Trial, error) {
	if err := s.check(&c); err != nil {
		return nil, err
	}
	password := ""
	if plain != nil {
		password = *plain
	} else if c.ID != uuid.Nil {
		if err := s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
			old, err := Get(ctx, tx, c.ID)
			if err != nil {
				return err
			}
			if old.Settings.Auth != c.Settings.Auth {
				return nil // what is saved is for the other way
			}
			if old.HasSecret && c.Settings.Auth == "" && old.secretGoes() != c.secretGoes() {
				return errOtherPlace
			}
			password, err = s.secret(ctx, tx, c.ID)
			return err
		}); err != nil {
			return nil, err
		}
	}
	if c.Kind == "ldap" {
		return s.tryLDAP(c, password), nil
	}
	out := []Trial{}
	s.discovered.mu.Lock()
	delete(s.discovered.m, c.Settings.Issuer) // as it is now, not as it was
	s.discovered.mu.Unlock()
	m, err := s.endpoints(ctx, c)
	if c.Kind == "oidc" {
		if err != nil {
			return append(out, Trial{"Find the provider", "failed", clip(err.Error())}), nil
		}
		out = append(out, Trial{"Find the provider", "ok", "It describes itself as " + m.Issuer + "."})
		if set, err := s.Net.Keys(ctx, m.JWKS, ""); err != nil || len(set.Keys) == 0 {
			out = append(out, Trial{"Read its keys", "failed", "Without them, its answers cannot be checked. " + clip(fmt.Sprint(err))})
		} else {
			out = append(out, Trial{"Read its keys", "ok", fmt.Sprintf("%d found.", len(set.Keys))})
		}
	}
	return append(out, s.tryClient(ctx, c, m, password, callback)), nil
}

// tryClient redeems a code that does not exist. A provider that knows the client complains about the
// code, and one that does not complains about the client.
func (s *Service) tryClient(ctx context.Context, c Connection, m metadata, password, callback string) Trial {
	what := "Accept the client ID and secret"
	if c.Settings.Auth == byKey {
		what = "Accept the client ID and key"
		if password == "" {
			return Trial{what, "unknown", "The key is made when the connection is saved. Register its address at the provider, then test again."}
		}
	}
	if password == "" {
		return Trial{what, "unknown", "There is no secret to try."}
	}
	status, code, _, err := s.ask(ctx, c, m, password, url.Values{"grant_type": {"authorization_code"}, "code": {secret.Token()}, "redirect_uri": {callback}, "code_verifier": {secret.Token()}, "client_id": {c.Settings.ClientID}})
	switch {
	case err != nil:
		return Trial{what, "failed", clip(err.Error())}
	case code == "invalid_grant", code == "bad_verification_code":
		return Trial{what, "ok", "The provider knows this client."}
	case code == "invalid_client", code == "incorrect_client_credentials", code == "unauthorized_client", status == http.StatusUnauthorized:
		return Trial{what, "failed", "The provider refused them (" + clip(code) + "). Look at the client ID and the secret, or the address of the key."}
	case code == "redirect_uri_mismatch":
		return Trial{what, "failed", "The provider does not know the redirect address " + callback + "."}
	}
	return Trial{what, "unknown", clip(fmt.Sprintf("The provider answered with status %d %s, which does not tell. Sign in with your own account to be sure.", status, code))}
}

func tokenRequest(ctx context.Context, c Connection, m metadata, password string, v url.Values) (*http.Request, error) {
	if c.Settings.Auth == byKey {
		password = "" // it signs, and is not sent
	}
	post := slices.Contains(m.Auth, "client_secret_post") && !slices.Contains(m.Auth, "client_secret_basic")
	if post && password != "" {
		v.Set("client_secret", password)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.Token, strings.NewReader(v.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if !post && password != "" {
		req.SetBasicAuth(url.QueryEscape(c.Settings.ClientID), url.QueryEscape(password))
	}
	return req, nil
}

func (s *Service) tryLDAP(c Connection, password string) []Trial {
	conn, err := s.search(c.Settings.LDAP, password)
	if err != nil {
		return []Trial{{"Sign in to the directory as the search account", "failed", clip(err.Error())}}
	}
	defer conn.Close()
	out := []Trial{{"Sign in to the directory as the search account", "ok", ""}}
	// One entry is enough to see that there are people with the attributes that are read.
	_, err = entry(conn, c, "(&("+c.Settings.LDAP.Username+"=*)("+c.Settings.LDAP.ID+"=*))")
	switch {
	case err != nil && errors.Is(err, errMany):
		out = append(out, Trial{"Find people", "ok", "There are people with the attributes " + c.Settings.LDAP.Username + " and " + c.Settings.LDAP.ID + "."})
	case err != nil:
		out = append(out, Trial{"Find people", "failed", clip(err.Error())})
	default:
		out = append(out, Trial{"Find people", "unknown", "At most one entry has the attributes " + c.Settings.LDAP.Username + " and " + c.Settings.LDAP.ID + ". Look at where people are, and at the attributes."})
	}
	return out
}

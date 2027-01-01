package oauth

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/google/uuid"
)

// Token serves the token endpoint.
func (s *Server) Token(w http.ResponseWriter, r *http.Request, site Site) {
	s.post(w, r, site, func(ctx context.Context, tx *db.Tx, c Client) (any, error) {
		kind := r.PostForm.Get("grant_type")
		if !slices.Contains(allGrants, kind) {
			return nil, fail("unsupported_grant_type", "The grant type is not supported.")
		}
		if !c.may(kind) {
			return nil, fail("unauthorized_client", "The client may not use this grant type.")
		}
		b, err := s.binding(ctx, tx, r, site, c)
		if err != nil {
			return nil, err
		}
		switch kind {
		case grantCode:
			return s.fromCode(ctx, tx, site, c, r, b)
		case grantRefresh:
			return s.fromRefresh(ctx, tx, site, c, r, b)
		case grantClient:
			return s.fromClient(ctx, tx, site, c, r, b)
		case grantDevice:
			return s.fromDevice(ctx, tx, site, c, r, b)
		}
		return s.exchange(ctx, tx, site, c, r, b)
	})
}

// revokeGrant ends a grant with everything issued from it.
func revokeGrant(ctx context.Context, tx *db.Tx, id uuid.UUID, why string) error {
	c, err := tx.Exec(ctx, `UPDATE grants SET revoked_at = now() WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL`, tx.Tenant, id)
	if err != nil || c.RowsAffected() == 0 {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Type: "grant.revoked", Target: "grant:" + id.String(), Data: map[string]any{"why": why}})
}

// spoiled ends a grant because one of its credentials was misused, and refuses.
func spoiled(ctx context.Context, tx *db.Tx, id uuid.UUID, why, desc string) error {
	if err := revokeGrant(ctx, tx, id, why); err != nil {
		return err
	}
	return fail("invalid_grant", desc)
}

func (s *Server) fromCode(ctx context.Context, tx *db.Tx, site Site, c Client, r *http.Request, b binding) (any, error) {
	code := secret.Hash(r.PostForm.Get("code"))
	x, err := db.One[struct {
		GrantID                                uuid.UUID
		RedirectURI, Challenge, Nonce, DpopJKT string
		Live                                   bool
	}](ctx, tx, `UPDATE auth_codes SET consumed_at = now() WHERE tenant_id = $1 AND hash = $2 AND consumed_at IS NULL RETURNING grant_id, redirect_uri, challenge, nonce, dpop_jkt, expires_at > now() AS live`, tx.Tenant, code)
	if err == db.ErrNotFound {
		used, err := db.Column[uuid.UUID](ctx, tx, `SELECT grant_id FROM auth_codes WHERE tenant_id = $1 AND hash = $2`, tx.Tenant, code)
		if err != nil {
			return nil, err
		}
		if len(used) == 1 { // stolen or replayed: nobody keeps what it bought
			return nil, spoiled(ctx, tx, used[0], "code_reuse", "The code was used before.")
		}
		return nil, fail("invalid_grant", "The code is not valid.")
	} else if err != nil {
		return nil, err
	}
	g, err := getGrant(ctx, tx, x.GrantID)
	if err != nil {
		return nil, err
	}
	verifier, to := r.PostForm.Get("code_verifier"), r.PostForm.Get("redirect_uri")
	why := ""
	switch {
	case g.ClientID != c.ID:
		why = "wrong_client"
	case !x.Live:
		why = "expired"
	case to != x.RedirectURI && (to != "" || x.Challenge == ""):
		why = "wrong_redirect_uri"
	case x.Challenge == "" && verifier != "", x.Challenge != "" && !verifyChallenge(x.Challenge, verifier):
		why = "wrong_verifier"
	case x.DpopJKT != "" && x.DpopJKT != b.jkt:
		why = "wrong_key"
	}
	if why != "" {
		return nil, spoiled(ctx, tx, g.ID, why, "The code is not valid for this request.")
	}
	if err := checkResource(r, g); err != nil {
		return nil, err
	}
	if c, err = at(ctx, tx, c, g.Audience[0]); err != nil {
		return nil, err
	}
	return s.issue(ctx, tx, site, c, g, b, x.Nonce)
}

// checkResource: a token request may repeat the resource of the authorization, not change it.
func checkResource(r *http.Request, g grant) error {
	for _, a := range r.PostForm["resource"] {
		if !slices.Contains(g.Audience, a) {
			return fail("invalid_target", "The authorization was given for another resource.")
		}
	}
	return nil
}

// issue makes the first tokens of a grant.
func (s *Server) issue(ctx context.Context, tx *db.Tx, site Site, c Client, g grant, b binding, nonce string) (any, error) {
	if c.public() && b != (binding{}) {
		// A public client proves itself at each refresh with the key it started with.
		g.Data.JKT, g.Data.Cert = b.jkt, b.cert
		if _, err := tx.Exec(ctx, `UPDATE grants SET data = $3 WHERE tenant_id = $1 AND id = $2`, tx.Tenant, g.ID, g.Data); err != nil {
			return nil, err
		}
	}
	return s.tokens(ctx, tx, site, c, g, g.Scopes, b, nonce, true)
}

func (s *Server) tokens(ctx context.Context, tx *db.Tx, site Site, c Client, g grant, scopes []string, b binding, nonce string, refresh bool) (tokenResponse, error) {
	out, err := s.access(ctx, tx, site, c, &g, g.UserID.String(), scopes, g.Audience[0], b, nil)
	if err != nil {
		return out, err
	}
	if refresh && c.may(grantRefresh) {
		if out.RefreshToken, err = s.refreshToken(ctx, tx, c, g); err != nil {
			return out, err
		}
	}
	if slices.Contains(scopes, ScopeOpenID) {
		out.IDToken, err = s.idToken(ctx, tx, site, c, g, nonce, out.AccessToken)
	}
	return out, err
}

func (s *Server) fromRefresh(ctx context.Context, tx *db.Tx, site Site, c Client, r *http.Request, b binding) (any, error) {
	hash := secret.Hash(r.PostForm.Get("refresh_token"))
	// The lock makes parallel uses queue up here; all but the first find the token used.
	x, err := db.One[struct {
		GrantID    uuid.UUID
		Used, Live bool
	}](ctx, tx, `SELECT grant_id, consumed_at IS NOT NULL AS used, expires_at > now() AS live FROM refresh_tokens WHERE tenant_id = $1 AND hash = $2 FOR UPDATE`, tx.Tenant, hash)
	if err == db.ErrNotFound {
		return nil, fail("invalid_grant", "The refresh token is not valid.")
	} else if err != nil {
		return nil, err
	}
	if x.Used {
		return nil, spoiled(ctx, tx, x.GrantID, "refresh_reuse", "The refresh token was used before.")
	}
	g, err := getGrant(ctx, tx, x.GrantID)
	if err != nil {
		return nil, err
	}
	switch {
	case g.ClientID != c.ID:
		return nil, spoiled(ctx, tx, g.ID, "wrong_client", "The refresh token is not valid.")
	case !x.Live:
		return nil, fail("invalid_grant", "The refresh token has expired.")
	case g.Data.JKT != "" && g.Data.JKT != b.jkt, g.Data.Cert != "" && g.Data.Cert != b.cert:
		return nil, fail("invalid_grant", "The refresh token is bound to another key.")
	}
	if c, err = at(ctx, tx, c, g.Audience[0]); err != nil {
		return nil, lost(err)
	}
	if err := s.still(ctx, tx, c, g, g.Audience[0]); err != nil {
		return nil, err
	}
	scopes := g.Scopes
	if v := strings.Fields(r.PostForm.Get("scope")); len(v) > 0 {
		scopes = nil
		for _, a := range v {
			if !slices.Contains(g.Scopes, a) {
				return nil, fail("invalid_scope", "The scope is larger than what was authorized.")
			}
			scopes = append(scopes, a)
		}
	}
	// What an administrator has taken from the client since is gone.
	scopes = slices.DeleteFunc(slices.Clone(scopes), func(a string) bool { return !slices.Contains(c.Settings.Scopes, a) })
	if err := checkResource(r, g); err != nil {
		return nil, err
	}
	if g.Audience[0] != c.Audience {
		if _, err := audienceFor(site, c, g.Audience, nil); err != nil {
			return nil, err
		}
	}
	if !g.Offline && g.SessionID != nil {
		if err := session.Seen(ctx, tx, *g.SessionID); err != nil {
			return nil, err
		}
	}
	if !c.Settings.KeepRefresh {
		if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET consumed_at = now() WHERE tenant_id = $1 AND hash = $2`, tx.Tenant, hash); err != nil {
			return nil, err
		}
	}
	return s.tokens(ctx, tx, site, c, g, scopes, b, "", !c.Settings.KeepRefresh)
}

// own returns the scopes a client may use on its own behalf.
func (c Client) own(asked string) ([]string, error) {
	user := []string{ScopeOpenID, ScopeOffline, ScopeAccount, ScopeManage, "profile", "email", "phone", "groups", "roles"}
	mine := slices.DeleteFunc(slices.Clone(c.Settings.Scopes), func(a string) bool { return slices.Contains(user, a) })
	v := strings.Fields(asked)
	if len(v) == 0 {
		return mine, nil
	}
	for _, a := range v {
		if !slices.Contains(mine, a) {
			return nil, fail("invalid_scope", "The client may not use the scope "+printable(a)+" on its own.")
		}
	}
	return v, nil
}

func (s *Server) fromClient(ctx context.Context, tx *db.Tx, site Site, c Client, r *http.Request, b binding) (any, error) {
	if c.UserID == nil {
		return nil, fail("unauthorized_client", "The client has no service account.")
	}
	var status string
	if err := tx.QueryRow(ctx, `SELECT `+db.Status+` FROM users WHERE tenant_id = $1 AND id = $2`, tx.Tenant, *c.UserID).Scan(&status); err != nil {
		return nil, err
	}
	if status != "active" {
		return nil, fail("invalid_grant", "The service account is suspended.")
	}
	scopes, err := c.own(r.PostForm.Get("scope"))
	if err != nil {
		return nil, err
	}
	aud, err := audienceFor(site, c, r.PostForm["resource"], scopes)
	if err != nil {
		return nil, err
	}
	return s.access(ctx, tx, site, c, nil, c.UserID.String(), scopes, aud, b, nil)
}

const tokenTypeAccess = "urn:ietf:params:oauth:token-type:access_token"

// exchange lets a service that received a user's token get one for the next service (RFC 8693).
func (s *Server) exchange(ctx context.Context, tx *db.Tx, site Site, c Client, r *http.Request, b binding) (any, error) {
	f := r.PostForm
	if f.Get("subject_token_type") != tokenTypeAccess || f.Has("requested_token_type") && f.Get("requested_token_type") != tokenTypeAccess || f.Has("actor_token") {
		return nil, fail("invalid_request", "Only access tokens can be exchanged, and the client itself is the actor.")
	}
	sub, err := s.Inspect(ctx, tx, site, f.Get("subject_token"))
	if err == ErrToken {
		return nil, fail("invalid_grant", "The subject token is not valid.")
	} else if err != nil {
		return nil, err
	}
	switch {
	case sub.Audience != c.Audience:
		// Otherwise a service could turn any token it gets hold of into rights elsewhere.
		return nil, fail("invalid_grant", "The subject token was not issued for this client's application.")
	case sub.Grant == "":
		return nil, fail("invalid_grant", "Only tokens of people can be exchanged; a service authenticates itself.")
	}
	had := strings.Fields(sub.Scope)
	var scopes []string
	if v := strings.Fields(f.Get("scope")); len(v) == 0 {
		scopes = slices.DeleteFunc(slices.Clone(had), func(a string) bool {
			return !slices.Contains(c.Settings.Scopes, a) || a == ScopeOpenID || a == ScopeOffline
		})
	} else {
		mine, err := c.own("")
		if err != nil {
			return nil, err
		}
		for _, a := range v {
			if !slices.Contains(mine, a) || forAPI(a) && !slices.Contains(had, a) {
				return nil, fail("invalid_scope", "The client may not get the scope "+printable(a)+" this way.")
			}
			scopes = append(scopes, a)
		}
	}
	asked := append(slices.Clone(f["resource"]), f["audience"]...)
	aud, err := audienceFor(site, c, asked, scopes)
	if err != nil {
		return nil, err
	}
	for _, a := range scopes { // for another service the client's own scopes count; at home, what the person agreed to
		if aud == sub.Audience && !slices.Contains(had, a) {
			return nil, fail("invalid_scope", "The person's token does not have the scope "+printable(a)+".")
		}
	}
	id, err := uuid.Parse(sub.Grant)
	if err != nil {
		return nil, fail("invalid_grant", "The subject token is not valid.")
	}
	g, err := getGrant(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if err := s.still(ctx, tx, c, g, aud); err != nil {
		return nil, err
	}
	act := map[string]any{"sub": c.ID}
	if sub.Actor != nil {
		act["act"] = sub.Actor
	}
	// The new token outlives the one it came from by less than a minute.
	if c.Settings.AccessMinutes == 0 {
		c.Settings.AccessMinutes = defaultMinutes
	}
	c.Settings.AccessMinutes = min(c.Settings.AccessMinutes, max(1, int(time.Until(time.Unix(sub.Expires, 0))/time.Minute)))
	out, err := s.access(ctx, tx, site, c, &g, sub.Subject, scopes, aud, b, act)
	if err != nil {
		return nil, err
	}
	out.IssuedType = tokenTypeAccess
	return out, audit.Record(ctx, tx, audit.Event{Type: "token.exchanged", Target: "user:" + sub.Subject, Data: map[string]any{"grant": g.ID, "audience": aud, "scopes": scopes}})
}

// ---------------------------------------------------------------- introspection, revocation, user info

// Introspect tells a resource server about a token meant for it (RFC 7662).
func (s *Server) Introspect(w http.ResponseWriter, r *http.Request, site Site) {
	s.post(w, r, site, func(ctx context.Context, tx *db.Tx, c Client) (any, error) {
		if c.public() {
			return nil, fail("invalid_client", "Introspection needs client authentication.")
		}
		inactive := map[string]any{"active": false}
		token := r.PostForm.Get("token")
		if strings.HasPrefix(token, "agr_") {
			x, err := db.One[struct {
				Expires time.Time
				GrantID uuid.UUID
			}](ctx, tx, `SELECT expires_at AS expires, grant_id FROM refresh_tokens WHERE tenant_id = $1 AND hash = $2 AND consumed_at IS NULL AND expires_at > now()`, tx.Tenant, secret.Hash(token))
			if err == db.ErrNotFound {
				return inactive, nil
			} else if err != nil {
				return nil, err
			}
			g, err := getGrant(ctx, tx, x.GrantID)
			if _, refused := err.(*Error); refused || err == nil && g.ClientID != c.ID {
				return inactive, nil
			} else if err != nil {
				return nil, err
			}
			return map[string]any{"active": true, "client_id": g.ClientID, "sub": g.UserID, "scope": strings.Join(g.Scopes, " "), "exp": x.Expires.Unix(), "iss": site.Issuer()}, nil
		}
		cl, err := s.Inspect(ctx, tx, site, token)
		if err == ErrToken || err == nil && cl.Audience != c.Audience && cl.Client != c.ID {
			return inactive, nil
		} else if err != nil {
			return nil, err
		}
		kind := "Bearer"
		if cl.Confirm != nil && cl.Confirm.JKT != "" {
			kind = "DPoP"
		}
		out := cl.all()
		out["active"], out["token_type"] = true, kind
		return out, nil
	})
}

// Revoke ends a token of the calling client (RFC 7009). A refresh token takes its grant along.
func (s *Server) Revoke(w http.ResponseWriter, r *http.Request, site Site) {
	s.post(w, r, site, func(ctx context.Context, tx *db.Tx, c Client) (any, error) {
		token := r.PostForm.Get("token")
		done := struct{}{}
		if token == "" {
			return nil, fail("invalid_request", "The token is missing.")
		}
		if strings.HasPrefix(token, "agr_") {
			ids, err := db.Column[uuid.UUID](ctx, tx, `SELECT g.id FROM refresh_tokens t JOIN grants g ON g.tenant_id = t.tenant_id AND g.id = t.grant_id WHERE t.tenant_id = $1 AND t.hash = $2 AND g.client_id = $3`, tx.Tenant, secret.Hash(token), c.ID)
			if err != nil || len(ids) == 0 {
				return done, err
			}
			return done, revokeGrant(ctx, tx, ids[0], "client")
		}
		if strings.HasPrefix(token, "aga_") {
			_, err := tx.Exec(ctx, `UPDATE access_tokens SET revoked_at = now() WHERE tenant_id = $1 AND hash = $2 AND client_id = $3 AND revoked_at IS NULL`, tx.Tenant, secret.Hash(token), c.ID)
			return done, err
		}
		cl, err := s.Inspect(ctx, tx, site, token)
		if err == ErrToken || err == nil && cl.Client != c.ID {
			return done, nil
		} else if err != nil {
			return nil, err
		}
		_, err = once(ctx, tx, "revoked", cl.ID, time.Unix(cl.Expires, 0))
		return done, err
	})
}

// UserInfo returns claims about the person behind an access token.
func (s *Server) UserInfo(w http.ResponseWriter, r *http.Request, site Site) {
	if open(w, r) {
		return
	}
	var out map[string]any
	err := form(w, r)
	if t := r.PostForm.Get("access_token"); t != "" && r.Header.Get("Authorization") == "" {
		r.Header.Set("Authorization", "Bearer "+t) // RFC 6750 §2.2
	}
	if err == nil {
		err = s.do(r.Context(), site, func(tx *db.Tx) error {
			cl, err := s.Bearer(r.Context(), tx, r, site, site.Base+"/oauth/userinfo")
			if err != nil {
				return err
			}
			scopes := strings.Fields(cl.Scope)
			if !slices.Contains(scopes, ScopeOpenID) {
				return &Error{Code: "insufficient_scope", Desc: "The openid scope is missing.", Status: http.StatusForbidden}
			}
			id, err := uuid.Parse(cl.Subject)
			if err != nil {
				return ErrToken
			}
			c, err := GetClient(r.Context(), tx, cl.Client)
			if err == nil {
				c, err = at(r.Context(), tx, c, cl.Audience)
			}
			if err != nil {
				return err
			}
			out, err = s.userClaims(r.Context(), tx, id, scopes, c)
			return err
		})
	}
	if err != nil {
		Challenge(w, err)
		s.sendError(w, r, site, err)
		return
	}
	send(w, http.StatusOK, out)
}

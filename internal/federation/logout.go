package federation

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/google/uuid"
)

// LogoutURL is the address to register at the provider for its messages that somebody signed out there.
func LogoutURL(site authn.Site, slug string) string { return CallbackURL(site, slug) + "/ended" }

const loggedOut = "http://schemas.openid.net/event/backchannel-logout"

// Ended takes a provider's message that a session there is over (OpenID Connect Back-Channel Logout 1.0), and ends
// what came from it here: the one session it names, or all that the person began through this provider.
func (s *Service) Ended(ctx context.Context, t uuid.UUID, slug, token string) error {
	var c Connection
	if err := s.DB.InTenant(ctx, t, func(tx *db.Tx) (err error) { c, err = find(ctx, tx, slug); return err }); err != nil {
		return err
	}
	if c.Kind != "oidc" {
		return invalid("This provider sends no such messages.")
	}
	m, err := s.endpoints(ctx, c)
	if err != nil {
		return err
	}
	claims, typ, err := s.signed(ctx, c, m, token)
	if err != nil {
		return invalid("The message is not valid: %s.", err)
	}
	str := func(k string) string { v, _ := claims[k].(string); return v }
	events, _ := claims["events"].(map[string]any)
	_, about := events[loggedOut].(map[string]any)
	_, nonce := claims["nonce"]
	exp, _ := claims["exp"].(float64)
	iat, _ := claims["iat"].(float64)
	sub, sid, id := str("sub"), str("sid"), str("jti")
	switch {
	case typ != "" && !slices.Contains([]string{"logout+jwt", "jwt"}, strings.TrimPrefix(strings.ToLower(typ), "application/")):
		return invalid("The message is not valid: it is of another type.")
	case !about || nonce: // §2.4: so that an ID token cannot pass as one
		return invalid("The message is not valid: it does not say that somebody signed out.")
	case sub == "" && sid == "" || id == "":
		return invalid("The message is not valid: it does not say who, or has no ID.")
	case iat < float64(time.Now().Unix()-24*3600):
		return invalid("The message is not valid: it is older than a day.")
	}
	return s.DB.InTenant(ctx, t, func(tx *db.Tx) error {
		until := time.Unix(int64(min(exp, float64(time.Now().Unix()+24*3600))), 0).Add(5 * time.Minute) // not for ever: nothing older than a day is taken
		n, err := tx.Exec(ctx, `INSERT INTO seen_ids (tenant_id, kind, hash, expires_at) VALUES ($1, 'logout', $2, $3) ON CONFLICT DO NOTHING`, tx.Tenant, secret.Hash(c.ID.String()+" "+id), until)
		if err != nil || n.RowsAffected() == 0 { // told twice
			return err
		}
		ids, err := db.Column[uuid.UUID](ctx, tx, `SELECT s.id FROM sessions s WHERE s.tenant_id = $1 AND s.connection_id = $2 AND s.revoked_at IS NULL AND ($3 = '' OR s.upstream = $3)
			AND ($4 = '' OR s.user_id = (SELECT e.user_id FROM external_identities e WHERE e.tenant_id = $1 AND e.connection_id = $2 AND e.subject = $4))`, tx.Tenant, c.ID, sid, sub)
		if err != nil {
			return err
		}
		return session.End(audit.WithOrigin(ctx, "connection:"+c.ID.String(), "", ""), tx, "signed_out_at_provider", ids...)
	})
}

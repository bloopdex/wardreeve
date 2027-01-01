package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/google/uuid"
)

const deviceLife = 10 * time.Minute

type deviceData struct {
	Scopes   []string `json:"scopes"`
	Audience string   `json:"audience"`
	Issuer   string   `json:"iss"`
	JKT      string   `json:"jkt,omitempty"`
	IP       string   `json:"ip"`
	Agent    string   `json:"agent"`
}

// DeviceRequest is what the confirmation page shows.
type DeviceRequest struct {
	Client Client
	In     string // the application that the access is for
	Code   string
	Scopes []string
	IP     string // where the device asked from
	Agent  string
	AAL    int // the session needs at least this
}

// Device starts a sign-in for a device without a browser (RFC 8628).
func (s *Server) Device(w http.ResponseWriter, r *http.Request, site Site) {
	s.post(w, r, site, func(ctx context.Context, tx *db.Tx, c Client) (any, error) {
		if !c.may(grantDevice) {
			return nil, fail("unauthorized_client", "The client may not use the device flow.")
		}
		d := deviceData{Issuer: site.Issuer(), IP: audit.IP(ctx), Agent: printable(r.UserAgent())}
		for _, x := range strings.Fields(r.PostForm.Get("scope")) {
			if slices.Contains(c.Settings.Scopes, x) && !slices.Contains(d.Scopes, x) && x != ScopeLogin {
				d.Scopes = append(d.Scopes, x)
			}
		}
		if len(d.Scopes) == 0 {
			return nil, fail("invalid_scope", "None of the requested scopes is allowed for the client.")
		}
		var err error
		if d.Audience, err = audienceFor(site, c, r.PostForm["resource"], d.Scopes); err != nil {
			return nil, err
		}
		b, err := s.binding(ctx, tx, r, site, c)
		if err != nil {
			return nil, err
		}
		d.JKT = b.jkt
		code, user := "agd_"+secret.Token(), secret.UserCode()
		// A clash of user codes fails here on the unique constraint; the client asks again.
		if _, err := tx.Exec(ctx, `INSERT INTO device_codes (tenant_id, hash, user_code, client_id, data, expires_at) VALUES ($1,$2,$3,$4,$5,$6)`,
			tx.Tenant, secret.Hash(code), user, c.ID, d, time.Now().Add(deviceLife)); err != nil {
			return nil, err
		}
		shown := user[:4] + "-" + user[4:]
		page := site.Base + "/device"
		return map[string]any{"device_code": code, "user_code": shown, "verification_uri": page, "verification_uri_complete": page + "?user_code=" + url.QueryEscape(shown),
			"expires_in": int(deviceLife.Seconds()), "interval": 5}, nil
	})
}

func plainCode(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, strings.ToUpper(s))
}

type deviceRow struct {
	Hash     []byte
	ClientID string
	Data     deviceData
}

func pendingDevice(ctx context.Context, tx *db.Tx, code string) (deviceRow, Client, error) {
	d, err := db.One[deviceRow](ctx, tx, `SELECT hash, client_id, data FROM device_codes
		WHERE tenant_id = $1 AND user_code = $2 AND expires_at > now() AND consumed_at IS NULL AND grant_id IS NULL AND NOT denied FOR UPDATE`, tx.Tenant, plainCode(code))
	if err != nil {
		return d, Client{}, err
	}
	c, err := GetClient(ctx, tx, d.ClientID)
	if err == nil && !c.Enabled {
		err = db.ErrNotFound
	}
	return d, c, err
}

// FindDevice returns the waiting request of a user code, or db.ErrNotFound.
func FindDevice(ctx context.Context, tx *db.Tx, code string) (DeviceRequest, error) {
	d, c, err := pendingDevice(ctx, tx, code)
	p := plainCode(code)
	if err != nil || len(p) != 8 {
		return DeviceRequest{}, err
	}
	need, err := level(ctx, tx, c, d.Data.Audience)
	if err != nil {
		return DeviceRequest{}, err
	}
	in, err := nameOf(ctx, tx, c, d.Data.Audience)
	if err != nil {
		return DeviceRequest{}, err
	}
	return DeviceRequest{Client: c, In: in, Code: p[:4] + "-" + p[4:], Scopes: d.Data.Scopes, IP: d.Data.IP, Agent: d.Data.Agent, AAL: need}, nil
}

// AnswerDevice lets the person of a session allow or refuse a waiting device. The page always
// asks, because someone else may have sent them the code.
func (s *Server) AnswerDevice(ctx context.Context, tx *db.Tx, site Site, sess session.Session, code string, allow bool) error {
	d, c, err := pendingDevice(ctx, tx, code)
	if err != nil {
		return err
	}
	if !allow {
		_, err := tx.Exec(ctx, `UPDATE device_codes SET denied = true WHERE tenant_id = $1 AND hash = $2`, tx.Tenant, d.Hash)
		return err
	}
	if need, err := level(ctx, tx, c, d.Data.Audience); err != nil {
		return err
	} else if sess.AAL < need {
		return fail("access_denied", "The application needs a second factor.")
	}
	if err := s.assigned(ctx, tx, c, d.Data.Audience, sess); err != nil {
		return err
	}
	// So that it stands among the applications with access, where the person can end it.
	if err := saveConsent(ctx, tx, c, sess, consentTo(site, c, request{Scopes: d.Data.Scopes, Audience: d.Data.Audience})); err != nil {
		return err
	}
	g, err := s.grantFor(ctx, tx, c, sess, d.Data.Scopes, d.Data.Audience, d.Data.Issuer)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE device_codes SET grant_id = $3 WHERE tenant_id = $1 AND hash = $2`, tx.Tenant, d.Hash, g.ID)
	return err
}

func (s *Server) fromDevice(ctx context.Context, tx *db.Tx, site Site, c Client, r *http.Request, b binding) (any, error) {
	hash := secret.Hash(r.PostForm.Get("device_code"))
	x, err := db.One[struct {
		ClientID           string
		Data               deviceData
		GrantID            *uuid.UUID
		Denied, Used, Live bool
		Early              bool
	}](ctx, tx, `SELECT client_id, data, grant_id, denied, consumed_at IS NOT NULL AS used, expires_at > now() AS live,
		coalesce(last_poll_at > now() - make_interval(secs => interval_s) + interval '0.5 seconds', false) AS early
		FROM device_codes WHERE tenant_id = $1 AND hash = $2 FOR UPDATE`, tx.Tenant, hash)
	if errors.Is(err, db.ErrNotFound) || err == nil && x.ClientID != c.ID {
		return nil, fail("invalid_grant", "The device code is not valid.")
	} else if err != nil {
		return nil, err
	}
	switch {
	case x.Used:
		return nil, spoiled(ctx, tx, *x.GrantID, "code_reuse", "The device code was used before.")
	case x.Denied:
		return nil, fail("access_denied", "The person refused.")
	case !x.Live:
		return nil, fail("expired_token", "The device code has expired.")
	case x.Early:
		if _, err := tx.Exec(ctx, `UPDATE device_codes SET last_poll_at = now(), interval_s = least(interval_s + 5, 60) WHERE tenant_id = $1 AND hash = $2`, tx.Tenant, hash); err != nil {
			return nil, err
		}
		return nil, fail("slow_down", "Ask less often.")
	case x.Data.JKT != "" && x.Data.JKT != b.jkt:
		return nil, fail("invalid_grant", "The device code is bound to another key.")
	case x.GrantID == nil:
		if _, err := tx.Exec(ctx, `UPDATE device_codes SET last_poll_at = now() WHERE tenant_id = $1 AND hash = $2`, tx.Tenant, hash); err != nil {
			return nil, err
		}
		return nil, fail("authorization_pending", "The person has not answered yet.")
	}
	g, err := getGrant(ctx, tx, *x.GrantID)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE device_codes SET consumed_at = now() WHERE tenant_id = $1 AND hash = $2`, tx.Tenant, hash); err != nil {
		return nil, err
	}
	return s.issue(ctx, tx, site, c, g, b, "")
}

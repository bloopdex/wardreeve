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
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/google/uuid"
)

// SignOut is what the sign-out page shows: a question, or the end with a way on.
type SignOut struct {
	Ask    url.Values // set: ask first, and post these values back with answer=yes
	Frames []string   // addresses to load so that applications end their sessions
	Next   string     // where to go on, if the application may name it
}

// Logout serves RP-initiated logout.
func (s *Server) Logout(w http.ResponseWriter, r *http.Request, site Site) {
	w.Header().Set("Cache-Control", "no-store")
	if err := form(w, r); err != nil {
		s.UI.Problem(w, r, site, http.StatusBadRequest, "The request cannot be read.")
		return
	}
	own := r.Method == http.MethodPost && s.UI.Posted(r)
	if r.Method == http.MethodPost && !own { // the session cookie only comes along with a GET
		http.Redirect(w, r, site.Base+"/oauth/logout?"+r.Form.Encode(), http.StatusSeeOther)
		return
	}
	var out SignOut
	ended := false
	err := s.do(r.Context(), site, func(tx *db.Tx) error {
		out, ended = SignOut{}, false
		ctx, q := r.Context(), r.Form
		var hint struct{ Iss, Sub, Aud, Sid string }
		if h := q.Get("id_token_hint"); h != "" { // an expired one is still good
			err := s.Keys.Verify(ctx, tx, h, typID, &hint)
			if err != nil && !errors.Is(err, keys.ErrInvalid) {
				return err
			}
			// Whoever stays signed in for long has one whose key is gone. It proves nothing any more, so the person is asked.
			if err != nil && !errors.Is(err, keys.ErrGone) || err == nil && (hint.Iss != site.Issuer() || q.Get("client_id") != "" && q.Get("client_id") != hint.Aud) {
				return fail("invalid_request", "The sign-out request is not valid.")
			}
		}
		client := q.Get("client_id")
		if client == "" {
			client = hint.Aud
		}
		if to := q.Get("post_logout_redirect_uri"); to != "" {
			c, err := GetClient(ctx, tx, client)
			if err != nil && !errors.Is(err, db.ErrNotFound) {
				return err
			}
			if err != nil || !slices.Contains(c.Settings.PostLogoutURIs, to) {
				return fail("invalid_request", "The application asked to return to an address that is not registered for it.")
			}
			if v := q.Get("state"); v != "" {
				sep := "?"
				if strings.Contains(to, "?") {
					sep = "&"
				}
				to += sep + url.Values{"state": {v}}.Encode()
			}
			if c.Enabled { // one that was switched off, perhaps because its address belongs to somebody else now, gets nobody
				out.Next = to
			}
		}
		sess, err := s.UI.Session(r, tx)
		if err != nil || sess == nil {
			return err
		}
		// Without proof that the application had this very session, anyone's link could sign people out.
		if !(own && r.PostForm.Get("answer") == "yes") && hint.Sid != sess.ID.String() {
			out = SignOut{Ask: q}
			return nil
		}
		if out.Frames, err = frames(ctx, tx, site, sess.ID); err != nil {
			return err
		}
		ended = true
		return session.End(audit.WithOrigin(ctx, "user:"+sess.UserID.String(), audit.IP(ctx), audit.Agent(ctx)), tx, "signed_out", sess.ID)
	})
	var e *Error
	if errors.As(err, &e) {
		s.UI.Problem(w, r, site, http.StatusBadRequest, e.Desc)
		return
	} else if err != nil {
		s.sendError(w, r, site, err)
		return
	}
	if ended {
		s.UI.Forget(w, site)
	}
	if out.Ask == nil && len(out.Frames) == 0 && out.Next != "" {
		http.Redirect(w, r, out.Next, http.StatusSeeOther)
		return
	}
	s.UI.SignOut(w, r, site, out)
}

// frames lists the front-channel logout addresses of the applications used in a session.
func frames(ctx context.Context, tx *db.Tx, site Site, sess uuid.UUID) ([]string, error) {
	uris, err := db.Column[string](ctx, tx, `SELECT DISTINCT c.settings->>'frontchannel_logout_uri' FROM grants g JOIN clients c ON c.tenant_id = g.tenant_id AND c.id = g.client_id
		WHERE g.tenant_id = $1 AND g.session_id = $2 AND c.enabled AND coalesce(c.settings->>'frontchannel_logout_uri', '') <> ''`, tx.Tenant, sess)
	for i, u := range uris {
		sep := "?"
		if strings.Contains(u, "?") {
			sep = "&"
		}
		uris[i] = u + sep + url.Values{"iss": {site.Issuer()}, "sid": {sess.String()}}.Encode()
	}
	return uris, err
}

// LogoutToken makes the message of a back-channel logout and returns where to post it. The address
// is empty when the client no longer wants it.
func (s *Server) LogoutToken(ctx context.Context, tx *db.Tx, issuer, client, sub, sid string) (address, token string, err error) {
	c, err := GetClient(ctx, tx, client)
	if errors.Is(err, db.ErrNotFound) || err == nil && (!c.Enabled || c.Settings.BackchannelURI == "") {
		return "", "", nil
	} else if err != nil {
		return "", "", err
	}
	now := time.Now()
	token, err = s.Keys.Sign(ctx, tx, c.Settings.IDTokenAlg, typLogout, map[string]any{"iss": issuer, "aud": client, "sub": sub, "sid": sid, "iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": uuid.NewString(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": struct{}{}}})
	return c.Settings.BackchannelURI, token, err
}

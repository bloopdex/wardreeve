package web

import (
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/go-jose/go-jose/v4"
)

// SignIn stores a flow and sends the browser to its first step.
func (p *Pages) SignIn(w http.ResponseWriter, r *http.Request, site oauth.Site, f authn.Flow) {
	if _, err := p.begin(w, r, site, f); err != nil {
		p.fail(w, r, site, err)
		return
	}
	if f.Languages != "" {
		setCookie(w, site, "uilang", f.Languages, time.Hour)
	} else if cookie(r, site, "uilang") != "" { // of an application before
		dropCookie(w, site, "uilang")
	}
	to := "/login"
	if f.Create && site.Tenant.Settings.Login.SignUp {
		to = "/signup"
	}
	http.Redirect(w, r, site.Base+to, http.StatusSeeOther)
}

func (p *Pages) begin(w http.ResponseWriter, r *http.Request, site oauth.Site, f authn.Flow) (token string, err error) {
	f.Device = deviceOf(w, r, site)
	if err = p.in(r, site, func(tx *db.Tx) error { token, err = p.OAuth.Authn.Begin(r.Context(), tx, f); return err }); err == nil {
		setCookie(w, site, "flow", token, time.Hour)
	}
	return token, err
}

// fid names a flow inside its pages. With two sign-ins in two windows the cookie knows only the
// later one, and a form of the first must not continue it.
func fid(token string) string { return hex.EncodeToString(secret.Hash("page " + token))[:16] }

// flow returns the token of the sign-in that a form belongs to.
func (p *Pages) flow(w http.ResponseWriter, r *http.Request, site oauth.Site) (string, bool) {
	t := cookie(r, site, "flow")
	if t == "" || r.PostForm.Get("fid") != fid(t) {
		p.fail(w, r, site, authn.ErrFlow)
		return "", false
	}
	return t, true
}

// login shows the present step. With the parameter to, the console or the account page (at)
// starts a sign-in and names the place to come back to; it is used only as a fragment, so it cannot lead anywhere else.
func (p *Pages) login(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	q := r.URL.Query()
	if token := cookie(r, site, "flow"); token != "" && !q.Has("to") {
		p.step(w, r, site, token, nil, view{})
		return
	}
	f := authn.Flow{Kind: "login", ReturnTo: site.Base + "/console/"} // which passes on whoever manages nothing
	if q.Get("at") == "account" {
		f.ReturnTo = site.Base + "/account/"
	}
	if to := q.Get("to"); to != "" {
		f.ReturnTo += "#" + url.PathEscape(to)
	}
	if err := p.in(r, site, func(tx *db.Tx) error {
		sess, err := p.Session(r, tx)
		if err == nil && sess != nil {
			f.Session, f.User, f.Fixed = sess.ID, sess.UserID, true
			if q.Get("level") == "2" {
				f.MinAAL = 2
			}
		}
		return err
	}); err != nil {
		p.fail(w, r, site, err)
		return
	}
	p.SignIn(w, r, site, f)
}

// step finds out what comes next, and shows it or finishes.
func (p *Pages) step(w http.ResponseWriter, r *http.Request, site oauth.Site, token string, problem error, v view) {
	status := http.StatusOK
	if problem != nil {
		status, v.Error = explain(r, problem)
	}
	if v.Lost != "" {
		v.Error = "This passkey was removed from the account. Use another one, or another way to sign in."
	}
	var st authn.Step
	err := p.in(r, site, func(tx *db.Tx) (err error) {
		if st, err = p.OAuth.Authn.Next(r.Context(), tx, token); err != nil {
			return err
		}
		v.Buttons, err = federation.Buttons(r.Context(), tx)
		return err
	})
	if err != nil {
		if errors.Is(err, authn.ErrFlow) {
			dropCookie(w, site, "flow")
		}
		p.fail(w, r, site, err)
		return
	}
	if st.Name == "done" {
		p.finish(w, r, site, token)
		return
	}
	v.Step, v.FID, v.SignUp = st, fid(token), site.Tenant.Settings.Login.SignUp
	if v.Login == "" {
		v.Login = st.Flow.Hint
	}
	if st.Name == "identify" && st.Flow.Fixed {
		v.Login = st.User.Username
	}
	if asked := r.URL.Query().Get("asked"); asked == "email" || asked == "sms" { // the same page in another language
		v.Asked = true
	}
	if r.URL.Query().Has("done") {
		v.Notice = "That is set. Now sign in with it."
	} else if r.URL.Query().Has("ready") {
		v.Notice = "Your address is confirmed. Sign in with the password you chose, and your account is ready."
		if st.Flow.Kind == "invite" {
			v.Notice = "Your account is ready. Choose how to sign in to it."
		}
	}
	v.Title = map[string]string{"identify": "Sign in", "second": "Confirm it is you", "confirm_email": "Confirm it is you", "enroll": "Protect your account", "password": "Choose how to sign in", "blocked": "This sign-in was stopped"}[st.Name]
	p.show(w, r, site, status, st.Name, v)
}

func (p *Pages) finish(w http.ResponseWriter, r *http.Request, site oauth.Site, token string) {
	var reads string
	_, sid, to, err := p.OAuth.Authn.FinishThen(r.Context(), site.Tenant.ID, token, func(tx *db.Tx, f authn.Flow, _ session.Session) (err error) {
		// Whoever chose a language on the way in gets mails in it from now on, unless their account names another.
		var status string
		if err = tx.QueryRow(r.Context(), `SELECT language, status FROM users WHERE tenant_id = $1 AND id = $2`, tx.Tenant, f.User).Scan(&reads, &status); err != nil || reads != "" {
			return err
		}
		if reads = i18n.Match(cookie(r, site, "lang"), site.Tenant.Settings.Languages.Offered); reads == "" {
			return nil
		}
		if _, err = tx.Exec(r.Context(), `UPDATE users SET language = $3, updated_at = greatest(now(), updated_at + interval '1 microsecond') WHERE tenant_id = $1 AND id = $2`, tx.Tenant, f.User, reads); err != nil {
			return err
		}
		return audit.Record(r.Context(), tx, audit.Event{Type: "user.updated", Actor: "user:" + f.User.String(), Target: "user:" + f.User.String(), User: f.User, Data: map[string]any{"fields": []string{"language"}, "status": status}})
	})
	if err != nil {
		p.fail(w, r, site, err)
		return
	}
	dropCookie(w, site, "flow")
	setCookie(w, site, "sid", sid, 0)
	if reads != "" {
		setCookie(w, site, "mylang", reads, 0)
	}
	if to == "" {
		to = site.Base + "/console/"
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// next continues after a form: on success with the next step, otherwise the same page again.
func (p *Pages) next(w http.ResponseWriter, r *http.Request, site oauth.Site, token string, err error, v view) {
	if err != nil {
		p.step(w, r, site, token, err, v)
		return
	}
	http.Redirect(w, r, site.Base+"/login", http.StatusSeeOther)
}

func (p *Pages) password(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	token, ok := p.flow(w, r, site)
	if !ok {
		return
	}
	login, pass := strings.TrimSpace(r.PostForm.Get("login")), r.PostForm.Get("password")
	v := view{Login: login}
	if pass != "" {
		p.next(w, r, site, token, p.OAuth.Authn.Password(r.Context(), site.Tenant.ID, token, login, pass), v)
		return
	}
	// Whoever a provider speaks for signs in there.
	var c *federation.Connection
	err := p.in(r, site, func(tx *db.Tx) (err error) { c, err = federation.ForEmail(r.Context(), tx, login); return err })
	if err == nil && c != nil {
		if err = p.OAuth.Authn.With(r.Context(), site.Tenant.ID, token, func(_ *db.Tx, f *authn.Flow) error { f.Hint = login; return nil }); err == nil {
			p.leave(w, r, site, token, c.Slug)
			return
		}
	}
	if err == nil {
		v.Error = "Enter your password, or use another way to sign in."
		if site.Tenant.Settings.Login.NoPassword {
			v.Error = "Use a passkey or another way to sign in."
		}
	}
	p.step(w, r, site, token, err, v)
}

func (p *Pages) passkeyOptions(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	opt, err := p.OAuth.Authn.PasskeyOptions(r.Context(), site.Tenant.ID, cookie(r, site, "flow"), site.Site)
	reply(w, r, opt, err)
}

func reply(w http.ResponseWriter, r *http.Request, v any, err error) {
	if err != nil {
		status, text := explain(r, err)
		answerJSON(w, status, map[string]string{"detail": i18n.Say(langOf(r, siteOf(r)), text)})
		return
	}
	answerJSON(w, http.StatusOK, v)
}

func (p *Pages) passkey(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	if token, ok := p.flow(w, r, site); ok {
		response := []byte(r.PostForm.Get("response"))
		err, v := p.OAuth.Authn.Passkey(r.Context(), site.Tenant.ID, token, site.Site, response), view{}
		if errors.Is(err, authn.ErrWrong) {
			if v.Lost = p.OAuth.Authn.LostPasskey(r.Context(), site.Tenant.ID, response); v.Lost != "" {
				v.Domain = site.PasskeyDomain()
			}
		}
		p.next(w, r, site, token, err, v)
	}
}

func (p *Pages) send(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	token, ok := p.flow(w, r, site)
	if !ok {
		return
	}
	kind, login := r.PostForm.Get("kind"), strings.TrimSpace(r.PostForm.Get("login"))
	err := p.OAuth.Authn.SendCode(r.Context(), site.Tenant.ID, token, kind, login)
	v := view{Login: login, Asked: err == nil}
	if err == nil && kind == "sms" {
		v.Notice = "A code is on its way to your phone."
	} else if err == nil {
		v.Notice = "If the account exists and has a confirmed address, a code is on its way."
	}
	p.step(w, r, site, token, err, v)
}

func (p *Pages) code(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	if token, ok := p.flow(w, r, site); ok {
		kind := r.PostForm.Get("kind")
		err := p.OAuth.Authn.Code(r.Context(), site.Tenant.ID, token, kind, r.PostForm.Get("code"))
		p.next(w, r, site, token, err, view{Login: r.PostForm.Get("login"), Asked: kind == "email" || kind == "sms"})
	}
}

func (p *Pages) with(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	if token, ok := p.flow(w, r, site); ok {
		p.leave(w, r, site, token, r.PathValue("slug"))
	}
}

// leave sends the browser to an identity provider.
func (p *Pages) leave(w http.ResponseWriter, r *http.Request, site oauth.Site, token, slug string) {
	to, err := p.Fed.Start(r.Context(), site.Tenant.ID, token, slug, site.Site, "")
	if err != nil {
		p.step(w, r, site, token, err, view{})
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (p *Pages) endedElsewhere(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	err := r.ParseForm()
	if err == nil {
		err = p.Fed.Ended(r.Context(), siteOf(r).Tenant.ID, r.PathValue("slug"), r.PostForm.Get("logout_token"))
	}
	if err == nil {
		w.Header().Set("Cache-Control", "no-store")
		return
	}
	status, code, said := http.StatusServiceUnavailable, "temporarily_unavailable", "Try again."
	if bad := new(authz.Invalid); errors.As(err, bad) {
		status, code, said = http.StatusBadRequest, "invalid_request", err.Error()
	}
	answerJSON(w, status, map[string]string{"error": code, "error_description": said})
}

// keysForProvider shows a provider the key with which Wardreeve signs its requests there.
func (p *Pages) keysForProvider(w http.ResponseWriter, r *http.Request) {
	var set jose.JSONWebKeySet
	err := p.OAuth.DB.InTenant(r.Context(), siteOf(r).Tenant.ID, func(tx *db.Tx) (err error) {
		set, err = p.Fed.PublicKeys(r.Context(), tx, r.PathValue("slug"))
		return err
	})
	switch {
	case errors.Is(err, db.ErrNotFound):
		answerJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	case err != nil:
		answerJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable"})
	default:
		answerJSON(w, http.StatusOK, set)
	}
}

func (p *Pages) callback(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	if state, ok := strings.CutPrefix(r.URL.Query().Get("state"), oauth.OwnState); ok {
		p.forward(w, r, site, state)
		return
	}
	token := cookie(r, site, "flow")
	linked, err := p.Fed.Callback(r.Context(), site.Tenant.ID, token, r.PathValue("slug"), r.URL.Query(), site.Site)
	switch {
	case linked && err != nil:
		p.fail(w, r, site, err)
	case linked:
		dropCookie(w, site, "flow")
		http.Redirect(w, r, site.Base+"/account/#signin", http.StatusSeeOther)
	default:
		p.next(w, r, site, token, err, view{})
	}
}

// forward passes a provider's answer on to the application on whose own pages the sign-in began. It is worth
// nothing there without the rest of that sign-in, which the application keeps for the browser.
func (p *Pages) forward(w http.ResponseWriter, r *http.Request, site oauth.Site, state string) {
	var to string
	if err := p.in(r, site, func(tx *db.Tx) (err error) {
		to, err = oauth.ReturnTo(r.Context(), tx, state, r.PathValue("slug"))
		return err
	}); err != nil {
		p.fail(w, r, site, err)
		return
	}
	v := url.Values{}
	for _, k := range []string{"state", "code", "iss", "error", "error_description"} {
		if x := r.URL.Query().Get(k); x != "" {
			v.Set(k, x)
		}
	}
	sep := "?"
	if strings.Contains(to, "?") {
		sep = "&"
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, to+sep+v.Encode(), http.StatusSeeOther)
}

// link starts connecting an account elsewhere to the signed-in person, for the console. It adds a
// way to sign in, so it needs a recent sign-in with everything the account has.
func (p *Pages) link(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	var f authn.Flow
	stale := false
	err := p.in(r, site, func(tx *db.Tx) error {
		sess, err := p.Session(r, tx)
		if err != nil {
			return err
		}
		if sess == nil {
			return authn.ErrFlow
		}
		have, err := authn.GetFactors(r.Context(), tx, sess.UserID)
		stale = time.Since(sess.AuthTime) > time.Hour || have.Second() && sess.AAL < 2
		f = authn.Flow{Kind: "link", User: sess.UserID, Fixed: true, Session: sess.ID}
		return err
	})
	if err == nil && stale {
		answerJSON(w, http.StatusForbidden, map[string]string{"code": "step_up_required", "detail": i18n.T(langOf(r, site), "Sign in again to do this.")})
		return
	}
	var token, to string
	if err == nil {
		token, err = p.begin(w, r, site, f)
	}
	if err == nil {
		to, err = p.Fed.Start(r.Context(), site.Tenant.ID, token, r.PathValue("slug"), site.Site, "")
	}
	reply(w, r, map[string]string{"location": to}, err)
}

func (p *Pages) newPassword(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	token, ok := p.flow(w, r, site)
	if !ok {
		return
	}
	done, err := p.OAuth.Authn.ChangePassword(r.Context(), site.Tenant.ID, token, r.PostForm.Get("password"))
	if err == nil && done {
		http.Redirect(w, r, site.Base+"/login?done", http.StatusSeeOther)
		return
	}
	p.next(w, r, site, token, err, view{})
}

func (p *Pages) enrollOptions(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	opt, err := p.OAuth.Authn.EnrollPasskey(r.Context(), site.Tenant.ID, cookie(r, site, "flow"), site.Site)
	reply(w, r, opt, err)
}

func (p *Pages) enrollPasskey(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	token, ok := p.flow(w, r, site)
	if !ok {
		return
	}
	codes, done, err := p.OAuth.Authn.EnrollPasskeyFinish(r.Context(), site.Tenant.ID, token, site.Site, "", []byte(r.PostForm.Get("response")))
	if err != nil {
		p.next(w, r, site, token, err, view{})
		return
	}
	p.codes(w, r, site, codes, done)
}

func (p *Pages) codes(w http.ResponseWriter, r *http.Request, site oauth.Site, codes []string, done bool) {
	v := view{Title: "Keep your recovery codes", Codes: codes, Next: template.URL(site.Base + "/login")}
	if done {
		v.Next += "?done"
	}
	p.show(w, r, site, http.StatusOK, "codes", v)
}

func (p *Pages) enrollApp(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	token, ok := p.flow(w, r, site)
	if !ok {
		return
	}
	key, uri, err := p.OAuth.Authn.EnrollTOTP(r.Context(), site.Tenant.ID, token, site.Site)
	if err != nil {
		p.step(w, r, site, token, err, view{})
		return
	}
	v := view{Title: "Add an authenticator app", FID: fid(token), Key: key}
	v.QR = template.URL(authn.QR(uri))
	p.show(w, r, site, http.StatusOK, "app", v)
}

func (p *Pages) enrollCode(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	token, ok := p.flow(w, r, site)
	if !ok {
		return
	}
	codes, err := p.OAuth.Authn.EnrollTOTPFinish(r.Context(), site.Tenant.ID, token, r.PostForm.Get("code"))
	switch status, text := 0, ""; {
	case errors.Is(err, authn.ErrFlow):
		p.fail(w, r, site, err)
	case err != nil: // the app has the key already, so only the code is asked again
		status, text = explain(r, err)
		p.show(w, r, site, status, "app", view{Title: "Add an authenticator app", FID: fid(token), Error: text})
	default:
		p.codes(w, r, site, codes, false)
	}
}

// restart forgets who is signing in, to go on as someone else, and keeps where to go.
func (p *Pages) restart(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	token, ok := p.flow(w, r, site)
	if !ok {
		return
	}
	var f authn.Flow
	err := p.OAuth.Authn.With(r.Context(), site.Tenant.ID, token, func(_ *db.Tx, old *authn.Flow) error {
		f = authn.Flow{Kind: "login", ReturnTo: old.ReturnTo, App: old.App, Client: old.Client, MinAAL: old.MinAAL, Languages: old.Languages, Fresh: old.Again()}
		return nil
	})
	if err != nil {
		p.fail(w, r, site, err)
		return
	}
	p.SignIn(w, r, site, f)
}

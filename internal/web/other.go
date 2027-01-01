package web

import (
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/google/uuid"
)

// ---------------------------------------------------------------- links, recovery, registration

func (p *Pages) showLink(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	token := r.URL.Query().Get("token")
	var purpose, username string
	if err := p.in(r, site, func(tx *db.Tx) (err error) {
		purpose, username, err = authn.PeekLink(r.Context(), tx, token)
		return err
	}); err != nil {
		p.fail(w, r, site, err)
		return
	}
	title := map[string]string{"invite": i18n.T(langOf(r, site), "Welcome to {0}", site.Name), "recover": "Recover your account", "verify": "Confirm your email address", "signup": "Finish your registration"}[purpose]
	if title == "" {
		p.Problem(w, r, site, http.StatusBadRequest, "This link cannot be used here.")
		return
	}
	p.show(w, r, site, http.StatusOK, "link", view{Title: title, Token: token, Link: purpose, Login: username, Step: signupStep(site)})
}

func (p *Pages) openLink(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	flow, done, err := p.OAuth.Authn.OpenLink(r.Context(), site.Tenant.ID, r.PostForm.Get("token"), authn.Flow{Device: deviceOf(w, r, site)})
	if err != nil {
		p.fail(w, r, site, err)
		return
	}
	if flow == "" {
		next := ""
		if err := p.in(r, site, func(tx *db.Tx) (err error) { next, err = authn.Home(r.Context(), tx, ""); return err }); err != nil {
			p.fail(w, r, site, err)
			return
		}
		if next == "" {
			next = site.Base + "/account/"
		}
		p.show(w, r, site, http.StatusOK, "message", view{Title: "Done", Notice: done, Next: template.URL(next)})
		return
	}
	setCookie(w, site, "flow", flow, time.Hour)
	to := "/login"
	if done != "" {
		to += "?ready"
	}
	http.Redirect(w, r, site.Base+to, http.StatusSeeOther)
}

// client is the application whose sign-in this browser has begun, or "".
func (p *Pages) client(r *http.Request, site oauth.Site) (id string) {
	p.in(r, site, func(tx *db.Tx) error {
		st, err := p.OAuth.Authn.Next(r.Context(), tx, cookie(r, site, "flow"))
		id = st.Flow.Client
		return err
	})
	return id
}

func (p *Pages) recover(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	login := strings.TrimSpace(r.PostForm.Get("login"))
	if err := p.OAuth.Authn.Recover(r.Context(), site.Tenant.ID, site.Site, login, p.client(r, site)); err != nil {
		status, text := explain(r, err)
		p.show(w, r, site, status, "recover", view{Title: "Recover your account", Login: login, Error: text})
		return
	}
	p.show(w, r, site, http.StatusOK, "message", view{Title: "Look into your mailbox", Notice: "If the account exists and has a confirmed address, a link is on its way. It works for one hour."})
}

// signupStep tells the page how long a password must be.
func signupStep(site oauth.Site) authn.Step {
	return authn.Step{Tenant: site.Tenant, MinPassword: authn.MinPassword(site.Tenant.Settings, authn.Factors{})}
}

func (p *Pages) showSignup(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	if !site.Tenant.Settings.Login.SignUp {
		p.Problem(w, r, site, http.StatusNotFound, "Registration is closed.")
		return
	}
	p.show(w, r, site, http.StatusOK, "signup", view{Title: "Create an account", Step: signupStep(site)})
}

func (p *Pages) signup(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	f := r.PostForm
	err := p.OAuth.Authn.SignUp(r.Context(), site.Tenant.ID, site.Site, strings.TrimSpace(f.Get("username")), strings.TrimSpace(f.Get("email")), strings.TrimSpace(f.Get("name")), f.Get("password"), p.client(r, site))
	if err != nil {
		status, text := explain(r, err)
		p.show(w, r, site, status, "signup", view{Title: "Create an account", Step: signupStep(site), Error: text, Login: f.Get("username"), Email: f.Get("email"), Name: f.Get("name")})
		return
	}
	p.show(w, r, site, http.StatusOK, "message", view{Title: "Look into your mailbox", Notice: "A link to finish your registration is on its way."})
}

// ---------------------------------------------------------------- consent, devices, signing out

// Consent asks whether an application may act for the person.
func (p *Pages) Consent(w http.ResponseWriter, r *http.Request, site oauth.Site, c oauth.Consent) {
	v := view{Title: "Allow access?", Consent: &c}
	if err := p.person(r, site, c.Session.UserID, &v); err != nil {
		p.fail(w, r, site, err)
		return
	}
	p.show(w, r, site, http.StatusOK, "consent", v)
}

func (p *Pages) person(r *http.Request, site oauth.Site, id uuid.UUID, v *view) error {
	return p.in(r, site, func(tx *db.Tx) (err error) { v.User, err = directory.GetUser(r.Context(), tx, id); return err })
}

// SignOut asks whether to sign out, or says that it is done.
func (p *Pages) SignOut(w http.ResponseWriter, r *http.Request, site oauth.Site, o oauth.SignOut) {
	v := view{Title: "You are signed out", SignOut: &o, Next: template.URL(o.Next)}
	if o.Ask != nil {
		v.Title, v.Asking = "Sign out?", true
	}
	p.show(w, r, site, http.StatusOK, "signout", v)
}

// device asks for the code that a television or command line shows, then whether to allow it.
func (p *Pages) device(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	code := r.URL.Query().Get("user_code")
	if code == "" {
		p.show(w, r, site, http.StatusOK, "device", view{Title: "Connect a device"})
		return
	}
	var sess *session.Session
	v := view{Title: "Connect this device?"}
	err := p.in(r, site, func(tx *db.Tx) (err error) {
		if sess, err = p.Session(r, tx); err != nil || sess == nil {
			return err
		}
		d, err := oauth.FindDevice(r.Context(), tx, code)
		if err == nil {
			v.Device = &d
		}
		return err
	})
	switch {
	case errors.Is(err, db.ErrNotFound):
		p.unknownDevice(w, r, site)
	case err != nil:
		p.fail(w, r, site, err)
	case sess == nil || sess.AAL < v.Device.AAL:
		f := authn.Flow{Kind: "login", ReturnTo: site.Base + "/device?user_code=" + url.QueryEscape(code)}
		if sess != nil {
			f.Session, f.User, f.Fixed, f.MinAAL = sess.ID, sess.UserID, true, v.Device.AAL
		}
		p.SignIn(w, r, site, f)
	default:
		if err := p.person(r, site, sess.UserID, &v); err != nil {
			p.fail(w, r, site, err)
			return
		}
		p.show(w, r, site, http.StatusOK, "allow", v)
	}
}

func (p *Pages) unknownDevice(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	p.show(w, r, site, http.StatusNotFound, "device", view{Title: "Connect a device", Error: "That code is not known, or it has expired. Check it, or start again on the device."})
}

func (p *Pages) answerDevice(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	allow := r.PostForm.Get("answer") == "allow"
	var refused *oauth.Error // kept outside, so that the record of it is stored
	err := p.in(r, site, func(tx *db.Tx) error {
		sess, err := p.Session(r, tx)
		if err != nil {
			return err
		}
		if sess == nil || r.PostForm.Get("user") != sess.UserID.String() {
			return authn.ErrFlow // the page was shown to someone else
		}
		err = p.OAuth.AnswerDevice(actor(r.Context(), sess.UserID), tx, site, *sess, r.PostForm.Get("code"), allow)
		if errors.As(err, &refused) {
			return nil
		}
		return err
	})
	if err == nil && refused != nil {
		err = refused
	}
	switch {
	case errors.Is(err, db.ErrNotFound):
		p.unknownDevice(w, r, site)
	case err != nil:
		p.fail(w, r, site, err)
	case allow:
		p.show(w, r, site, http.StatusOK, "message", view{Title: "The device is connected", Notice: "You can close this page and go on there."})
	default:
		p.show(w, r, site, http.StatusOK, "message", view{Title: "The device was refused", Notice: "It gets no access. You can close this page."})
	}
}

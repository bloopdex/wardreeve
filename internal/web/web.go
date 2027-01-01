// Package web serves what a browser shows: the pages for signing in, consent, devices, links and
// signing out, rendered here, and the console, which is a static program that uses the public API.
package web

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/i18n"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/google/uuid"
)

//go:embed pages.html static
var files embed.FS

var (
	static, _ = fs.Sub(files, "static")
	build     = fingerprint()
	pages     = parse()
)

// parse makes the pages in each language.
func parse() map[string]*template.Template {
	out := map[string]*template.Template{}
	for _, l := range i18n.Languages {
		strong := func(v any) template.HTML {
			return template.HTML("<strong><bdi>" + template.HTMLEscaper(v) + "</bdi></strong>")
		}
		out[l.Code] = template.Must(template.New("").Funcs(template.FuncMap{
			"lang": func() string { return l.Code }, "dir": func() string { return l.Dir },
			"t":    func(text string, args ...any) template.HTML { return i18n.HTML(l.Code, text, args...) },
			"s":    func(text string, args ...any) string { return i18n.T(l.Code, text, args...) },
			"n":    func(n int, one, other string) string { return i18n.N(l.Code, n, one, other) },
			"b":    strong,
			"code": func(v any) template.HTML { return template.HTML("<code>" + template.HTMLEscaper(v) + "</code>") },
			"key": func(v any) template.HTML {
				return template.HTML(`<code class="key">` + template.HTMLEscaper(v) + "</code>")
			},
			"list": func(l []string) template.HTML {
				var all []string
				for _, x := range l {
					all = append(all, string(strong(x)))
				}
				return template.HTML(strings.Join(all, ", "))
			},
			"scope": func(s string) string {
				if text := scopeText(s); text != "" {
					return i18n.T(l.Code, text)
				}
				return ""
			},
		}).ParseFS(files, "pages.html"))
	}
	return out
}

// fingerprint names the present static files, so that browsers may keep them for ever.
func fingerprint() string {
	h := sha256.New()
	for _, all := range []fs.FS{static, i18n.Files()} {
		fs.WalkDir(all, ".", func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				b, _ := fs.ReadFile(all, p)
				fmt.Fprintf(h, "%s %d ", p, len(b))
				h.Write(b)
			}
			return err
		})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// Pages implements oauth.UI.
type Pages struct {
	OAuth *oauth.Server
	Fed   *federation.Service
	mux   *http.ServeMux
}

var _ oauth.UI = (*Pages)(nil)

type siteKey struct{}

// For attaches the site to a request. Every request that reaches the pages or the protocol has
// gone through it. It also finds out which language is read there: that of the account that signed in here, the
// one that was chosen here, the one that the application asked for, or the one that the browser asks for.
func For(r *http.Request, site oauth.Site) *http.Request {
	ctx := context.WithValue(r.Context(), siteKey{}, site)
	for _, w := range []string{cookie(r, site, "mylang"), cookie(r, site, "lang"), cookie(r, site, "uilang"), r.Header.Get("Accept-Language")} {
		if l := i18n.Match(w, site.Tenant.Settings.Languages.Offered); l != "" {
			ctx = i18n.With(ctx, l)
			break
		}
	}
	return r.WithContext(ctx)
}

// langOf is the language of the pages for a request.
func langOf(r *http.Request, site oauth.Site) string {
	return site.Tenant.Settings.Language(i18n.From(r.Context()))
}

// choose keeps the language that somebody picked, and shows the page again. A sign-in that has begun goes on.
func choose(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	if l := r.PostForm.Get("language"); slices.Contains(i18n.Offered(site.Tenant.Settings.Languages.Offered), l) {
		setCookie(w, site, "lang", l, 400*24*time.Hour)
		dropCookie(w, site, "mylang")
	} else if l == "" { // that of the browser again
		dropCookie(w, site, "lang")
		dropCookie(w, site, "mylang")
	}
	back := r.PostForm.Get("back")
	if !strings.HasPrefix(back, "/") || strings.ContainsAny(back, "\\\r\n") || strings.HasPrefix(back, "//") { // it stays here
		back = "/login"
	}
	http.Redirect(w, r, site.Base+back, http.StatusSeeOther)
}

// back is the address of the page that is shown, for coming back to it in another language. A page that a form led to
// has none of its own, but the step it belongs to has.
func back(r *http.Request, name string) string {
	switch {
	case name == "codes" || name == "app" || name == "message" || name == "signout": // cannot be shown twice
		return ""
	case r.Method == http.MethodGet && r.URL.Path != "/login/callback":
		if strings.HasPrefix(r.URL.Path, "/login/") {
			return "/login"
		}
		return r.URL.RequestURI()
	case r.URL.Path == "/signup" || r.URL.Path == "/recover" || r.URL.Path == "/device":
		return r.URL.Path
	}
	return "/login"
}

func siteOf(r *http.Request) oauth.Site { s, _ := r.Context().Value(siteKey{}).(oauth.Site); return s }

type page = func(http.ResponseWriter, *http.Request, oauth.Site)

// New makes the pages; paths begin at the tenant's base address.
func New(s *oauth.Server, fed *federation.Service) *Pages {
	p := &Pages{OAuth: s, Fed: fed, mux: http.NewServeMux()}
	get := func(pattern string, fn page) {
		p.mux.HandleFunc("GET "+pattern, func(w http.ResponseWriter, r *http.Request) { fn(w, r, siteOf(r)) })
	}
	post := func(pattern string, fn page) {
		p.mux.HandleFunc("POST "+pattern, func(w http.ResponseWriter, r *http.Request) {
			if !p.Posted(r) {
				p.Problem(w, r, siteOf(r), http.StatusForbidden, "This form did not come from a page of this site.")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
			if err := r.ParseForm(); err != nil {
				p.Problem(w, r, siteOf(r), http.StatusBadRequest, "The form cannot be read.")
				return
			}
			fn(w, r, siteOf(r))
		})
	}
	get("/{$}", func(w http.ResponseWriter, r *http.Request, site oauth.Site) {
		http.Redirect(w, r, site.Base+"/console/", http.StatusSeeOther)
	})
	get("/console/{$}", p.console)
	get("/account/{$}", func(w http.ResponseWriter, r *http.Request, site oauth.Site) { app(w, r, site, "account") })
	get("/assets/{build}/{file}", asset)
	get("/assets/{build}/texts/{file}", spoken)
	post("/language", choose)
	get("/brand.css", brand)
	get("/logo/{hash}", p.logo)

	get("/login", p.login)
	post("/login/password", p.password)
	post("/login/passkey/options", p.passkeyOptions)
	post("/login/passkey", p.passkey)
	post("/login/send", p.send)
	post("/login/code", p.code)
	post("/login/with/{slug}", p.with)
	get("/login/callback/{slug}", p.callback)
	// A provider may answer with a form. The browser keeps this site's cookies back then, and sends
	// them with the GET that follows.
	p.mux.HandleFunc("POST /login/callback/{slug}", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if r.ParseForm() == nil {
			http.Redirect(w, r, federation.CallbackURL(siteOf(r).Site, url.PathEscape(r.PathValue("slug")))+"?"+r.PostForm.Encode(), http.StatusSeeOther)
		}
	})
	// The provider's server says that somebody signed out there. No browser is involved: the signature counts.
	p.mux.HandleFunc("POST /login/callback/{slug}/ended", p.endedElsewhere)
	p.mux.HandleFunc("GET /login/callback/{slug}/keys", p.keysForProvider)
	post("/login/link/{slug}", p.link)
	post("/login/new-password", p.newPassword)
	post("/login/enroll/options", p.enrollOptions)
	post("/login/enroll/passkey", p.enrollPasskey)
	post("/login/enroll/app", p.enrollApp)
	post("/login/enroll/code", p.enrollCode)
	post("/login/restart", p.restart)

	get("/link", p.showLink)
	post("/link", p.openLink)
	get("/recover", func(w http.ResponseWriter, r *http.Request, site oauth.Site) {
		p.show(w, r, site, http.StatusOK, "recover", view{Title: "Recover your account"})
	})
	post("/recover", p.recover)
	get("/signup", p.showSignup)
	post("/signup", p.signup)
	get("/device", p.device)
	post("/device", p.answerDevice)
	p.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p.Problem(w, r, siteOf(r), http.StatusNotFound, "There is no such page.")
	})
	return p
}

func (p *Pages) ServeHTTP(w http.ResponseWriter, r *http.Request) { p.mux.ServeHTTP(w, r) }

// ---------------------------------------------------------------- cookies and origin

func secure(site oauth.Site) bool { return strings.HasPrefix(site.Origin, "https://") }

// cookieName keeps the tenants of one host apart. __Host- keeps other hosts of the domain out.
func cookieName(site oauth.Site, kind string) string {
	id := site.Tenant.ID.String()
	n := kind + "_" + id[len(id)-12:]
	if secure(site) {
		return "__Host-" + n
	}
	return n
}

// setCookie keeps a value for a time, or for the life of the browser with 0.
func setCookie(w http.ResponseWriter, site oauth.Site, kind, value string, life time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: cookieName(site, kind), Value: value, Path: "/", MaxAge: int(life.Seconds()), Secure: secure(site), HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func dropCookie(w http.ResponseWriter, site oauth.Site, kind string) {
	setCookie(w, site, kind, "", -time.Second)
}

func cookie(r *http.Request, site oauth.Site, kind string) string {
	if c, err := r.Cookie(cookieName(site, kind)); err == nil {
		return c.Value
	}
	return ""
}

// Session returns the browser's session, or nil.
func (p *Pages) Session(r *http.Request, tx *db.Tx) (*session.Session, error) {
	v := cookie(r, siteOf(r), "sid")
	if v == "" {
		return nil, nil
	}
	s, err := session.Get(r.Context(), tx, v)
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return &s, err
}

// Forget removes the session cookie.
func (p *Pages) Forget(w http.ResponseWriter, site oauth.Site) {
	dropCookie(w, site, "sid")
	dropCookie(w, site, "mylang") // whoever comes next may read another
}

// Posted reports whether a request came from a page of this site. Browsers send at least one of the
// two headers with every POST.
func (p *Pages) Posted(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" {
		return o == siteOf(r).Origin
	}
	return r.Header.Get("Sec-Fetch-Site") == "same-origin"
}

// deviceOf returns the hash that recognizes a browser, and gives it a cookie the first time.
func deviceOf(w http.ResponseWriter, r *http.Request, site oauth.Site) string {
	v := cookie(r, site, "dev")
	if v == "" {
		v = secret.Token()
	}
	setCookie(w, site, "dev", v, 400*24*time.Hour)
	return hex.EncodeToString(secret.Hash(v))
}

func actor(ctx context.Context, user uuid.UUID) context.Context {
	return audit.WithOrigin(ctx, "user:"+user.String(), audit.IP(ctx), audit.Agent(ctx))
}

// ---------------------------------------------------------------- rendering

// view is what the templates see.
type view struct {
	Title, Error, Notice string
	Base, Assets, Tenant string
	Logo, Support, App   string
	Back, Texts          string // the page again, in another language; the texts of a program
	Languages            []i18n.Language
	Login, Email, Name   string // what the person typed
	FID                  string // which sign-in the page belongs to

	Step    authn.Step
	Buttons []federation.Connection
	SignUp  bool
	Asked   bool   // a code was sent
	Key     string // of an authenticator app
	QR      template.URL
	Codes   []string
	Lost    string // a passkey that the account no longer has, for the browser to forget
	Domain  string // which passkeys belong to
	Token   string // of a link
	Link    string // and what it is for
	User    directory.User
	Consent *oauth.Consent
	Device  *oauth.DeviceRequest
	SignOut *oauth.SignOut
	Asking  bool         // whether to sign out; SignOut.Ask may be empty
	Next    template.URL // ours, or registered by an administrator
}

// policy for the pages. form-action is missing on purpose: browsers apply it to the redirects that
// follow a form, and signing in ends with one to the application.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"

func headers(w http.ResponseWriter, csp string) {
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin") // with less, browsers hide the origin of our own forms from us
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/html; charset=utf-8")
}

func (p *Pages) show(w http.ResponseWriter, r *http.Request, site oauth.Site, status int, name string, v view) {
	set := site.Tenant.Settings
	v.Base, v.Tenant, v.Assets, v.Support = site.Base, site.Name, site.Base+"/assets/"+build, set.Branding.Support
	if set.Branding.Logo != "" {
		v.Logo = site.Base + "/logo/" + set.Branding.Logo
	}
	lang := langOf(r, site)
	if v.Languages = languages(site); len(v.Languages) > 1 {
		v.Back = back(r, name)
		if kind := r.PostForm.Get("kind"); v.Asked && (kind == "email" || kind == "sms") {
			v.Back += "?asked=" + kind // the code that was sent still counts
		}
	}
	v.Title, v.Error, v.Notice = i18n.Say(lang, v.Title), i18n.Say(lang, v.Error), i18n.Say(lang, v.Notice)
	var b bytes.Buffer
	if err := pages[lang].ExecuteTemplate(&b, name, v); err != nil {
		slog.ErrorContext(r.Context(), "page failed", "page", name, "error", err)
		http.Error(w, "The page cannot be shown.", http.StatusInternalServerError)
		return
	}
	csp := policy
	if v.SignOut != nil && len(v.SignOut.Frames) > 0 {
		csp += "; frame-src https: http://localhost:* http://127.0.0.1:*"
	}
	headers(w, csp)
	w.Header().Set("Content-Language", lang)
	w.WriteHeader(status)
	w.Write(b.Bytes())
}

// Problem shows why something did not work.
func (p *Pages) Problem(w http.ResponseWriter, r *http.Request, site oauth.Site, status int, text string) {
	p.show(w, r, site, status, "problem", view{Title: "This did not work", Error: text})
}

// explain turns an error into a status and words for the person.
func explain(r *http.Request, err error) (int, string) {
	var bad authz.Invalid
	var slow authn.ErrThrottled
	var full db.Full
	var o *oauth.Error
	switch {
	case errors.Is(err, authn.ErrWrong):
		return http.StatusUnauthorized, err.Error()
	case errors.Is(err, authn.ErrFlow):
		return http.StatusBadRequest, err.Error()
	case errors.As(err, &slow):
		return http.StatusTooManyRequests, err.Error()
	case errors.As(err, &bad):
		return http.StatusBadRequest, bad.Error()
	case errors.As(err, &o):
		return http.StatusBadRequest, o.Desc
	case errors.As(err, &full):
		return http.StatusConflict, "This organization cannot take more people at the moment. Please tell its administrator."
	case db.BadText(err):
		return http.StatusBadRequest, "The text contains characters that are not allowed."
	case errors.Is(err, db.ErrNotFound):
		return http.StatusNotFound, "That does not exist, or it is over."
	case errors.Is(err, authn.ErrBusy):
		return http.StatusServiceUnavailable, "Too many people are signing in right now. Please try again in a moment."
	}
	slog.Log(r.Context(), db.Severity(r.Context()), "page request failed", "path", r.URL.Path, "error", err)
	return http.StatusServiceUnavailable, "Something went wrong here. Nothing was changed. Please try again."
}

func (p *Pages) fail(w http.ResponseWriter, r *http.Request, site oauth.Site, err error) {
	status, text := explain(r, err)
	p.Problem(w, r, site, status, text)
}

func (p *Pages) in(r *http.Request, site oauth.Site, fn func(*db.Tx) error) error {
	return p.OAuth.DB.InTenant(r.Context(), site.Tenant.ID, fn)
}

// scopeText says what a scope allows. Scopes that applications define themselves have no text.
func scopeText(s string) string {
	return map[string]string{
		"openid": "Know who you are", "profile": "See your name and username", "email": "See your email address", "phone": "See your phone number",
		"groups": "See the groups you belong to", "roles": "See your roles", "offline_access": "Keep this access while you are away, until you withdraw it",
		"admin": "Manage this organization with all the rights you have", "account.manage": "Change how you sign in: password, passkeys, authenticator apps and connected accounts", "account": "See your account and its activity, change your name, and end your sessions", "authz.check": "Ask what people may do", "authz.write": "Change who has access to its objects",
	}[s]
}

// ---------------------------------------------------------------- static files

// Fixed here, because Windows takes types from the registry, where they may be wrong.
var types = map[string]string{".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2"}

func asset(w http.ResponseWriter, r *http.Request, _ oauth.Site) {
	b, err := fs.ReadFile(static, r.PathValue("file"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	send(w, r, types[path.Ext(r.PathValue("file"))], b)
}

// spoken serves the texts of the console and the account page in one language.
func spoken(w http.ResponseWriter, r *http.Request, _ oauth.Site) {
	name, _ := strings.CutSuffix(r.PathValue("file"), ".json")
	b, err := i18n.Console(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	send(w, r, "application/json", b)
}

var packed sync.Map // files by their type and name, compressed once

// send answers with a file of ours. These are the same for everybody, so compressing them tells nobody anything;
// answers with secrets in them are never compressed, as their length could give those away.
func send(w http.ResponseWriter, r *http.Request, typ string, b []byte) {
	h := w.Header()
	h.Set("Content-Type", typ)
	h.Set("Cache-Control", "no-cache")
	if r.PathValue("build") == build {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	if typ != types[".woff2"] {
		h.Add("Vary", "Accept-Encoding")
		if gzips(r.Header.Get("Accept-Encoding")) {
			key := typ + " " + r.PathValue("file")
			z, ok := packed.Load(key)
			if !ok {
				var out bytes.Buffer
				zw, _ := gzip.NewWriterLevel(&out, gzip.BestCompression)
				zw.Write(b)
				zw.Close()
				z, _ = packed.LoadOrStore(key, out.Bytes())
			}
			b = z.([]byte)
			h.Set("Content-Encoding", "gzip")
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(b)))
	w.Write(b)
}

// gzips reports whether somebody takes gzip, by an Accept-Encoding header.
func gzips(accept string) bool {
	for one := range strings.SplitSeq(accept, ",") {
		name, q, _ := strings.Cut(one, ";")
		if strings.EqualFold(strings.TrimSpace(name), "gzip") {
			n, err := strconv.ParseFloat(strings.TrimPrefix(strings.ReplaceAll(q, " ", ""), "q="), 64)
			return q == "" || err == nil && n > 0
		}
	}
	return false
}

func languages(site oauth.Site) (out []i18n.Language) {
	for _, c := range i18n.Offered(site.Tenant.Settings.Languages.Offered) {
		out = append(out, i18n.Of(c))
	}
	return out
}

// brand carries the tenant's color, because the policy allows no styles inside a page.
func brand(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	w.Header().Set("Content-Type", types[".css"])
	w.Header().Set("Cache-Control", "max-age=300")
	c := site.Tenant.Settings.Branding.Color
	n, err := strconv.ParseUint(strings.TrimPrefix(c, "#"), 16, 32)
	if len(c) != 7 || err != nil {
		return
	}
	on := "#fff"
	if luminance(n) > 0.179 { // from here on, black has the better contrast
		on = "#000"
	}
	fmt.Fprintf(w, ":root{--brand:#%06x;--on-brand:%s}\n", n, on)
}

func (p *Pages) logo(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	var kind string
	var data []byte
	if err := p.in(r, site, func(tx *db.Tx) (err error) {
		kind, data, err = tenant.Logo(r.Context(), tx, r.PathValue("hash"))
		return err
	}); err != nil {
		p.fail(w, r, site, err)
		return
	}
	headers(w, "default-src 'none'; sandbox")
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(data)
}

// luminance as WCAG defines it.
func luminance(rgb uint64) float64 {
	lin := func(v uint64) float64 {
		x := float64(v&255) / 255
		if x <= 0.04045 {
			return x / 12.92
		}
		return math.Pow((x+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(rgb>>16) + 0.7152*lin(rgb>>8) + 0.0722*lin(rgb)
}

// console is for those who manage something. Everybody else has an account page, which old links of
// applications (?from=) mean too; the browser keeps the fragment.
func (p *Pages) console(w http.ResponseWriter, r *http.Request, site oauth.Site) {
	from, other := r.URL.Query()["from"]
	if !other {
		if err := p.in(r, site, func(tx *db.Tx) error {
			sess, err := p.Session(r, tx)
			if err != nil || sess == nil {
				return err // the page itself leads to the sign-in
			}
			admin, err := authn.Administers(r.Context(), tx, sess.UserID)
			other = !admin
			return err
		}); err != nil {
			p.fail(w, r, site, err)
			return
		}
	}
	if other {
		to := site.Base + "/account/"
		if len(from) > 0 {
			to += "?" + url.Values{"from": from[:1]}.Encode()
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	app(w, r, site, "console")
}

// app shows one of the two programs that use the API: console or account.
func app(w http.ResponseWriter, r *http.Request, site oauth.Site, name string) {
	lang := langOf(r, site)
	v := view{Title: site.Name, Base: site.Base, Assets: site.Base + "/assets/" + build, App: name, Languages: languages(site)}
	if lang != "en" {
		v.Texts = v.Assets + "/texts/" + lang + ".json"
	}
	if logo := site.Tenant.Settings.Branding.Logo; logo != "" {
		v.Logo = site.Base + "/logo/" + logo
	}
	headers(w, "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types 'none'")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin") // a page that opened this one has no hold of its window
	w.Header().Set("Content-Language", lang)
	pages[lang].ExecuteTemplate(w, "program", v)
}

func answerJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

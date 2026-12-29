package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/crewjam/saml"
	"github.com/go-jose/go-jose/v4"
)

// This file is the way in: a small OpenID provider for the tenant, whose people sign in at a SAML
// identity provider.

func (b *bridge) addUpstream(slug string, u upstream, read func(string) ([]byte, error), word func(string) (string, error)) error {
	if !slugRE.MatchString(slug) {
		return errors.New("the name must be lower-case letters, digits and hyphens")
	}
	raw, err := read(u.MetadataFile)
	if err != nil {
		return err
	}
	meta, err := metadata(raw)
	if err != nil {
		return err
	}
	if len(meta.IDPSSODescriptors) == 0 {
		return errors.New("metadata_file: it does not describe an identity provider")
	}
	if u.secret, err = word(u.ClientSecretFile); err != nil {
		return err
	}
	if u.ClientID == "" || len(u.secret) < 32 || len(u.RedirectURIs) == 0 {
		return errors.New("client_id, a client secret of at least 32 characters and redirect_uris are needed")
	}
	if u.MFA == nil {
		u.MFA = []string{refedsMFA, microsoftMFA}
	}
	u.slug = slug
	at := "/idp/" + slug
	u.sp = &saml.ServiceProvider{
		EntityID: b.URL + at + "/metadata", MetadataURL: b.at(at + "/metadata"), AcsURL: b.at(at + "/acs"),
		Key: b.key, Certificate: b.cert, SignatureMethod: rsaSHA256, IDPMetadata: meta,
		AuthnNameIDFormat:                saml.UnspecifiedNameIDFormat, // the provider's administrator chooses
		AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding},
		// One key decrypts for all, so with several providers one could attack another's CBC ciphertext.
		RequireSignedResponseForCBC: true, RejectCBCEncryption: len(b.Upstreams) > 1,
		RejectSHA1Signatures: !u.AllowSHA1, RejectExpiredIDPMetadata: true, ReplayCache: b.once,
		ClientAddress: func(*http.Request) string { return "" }, // people move between networks
	}
	b.ups[slug] = &u
	return nil
}

func (b *bridge) up(fn func(http.ResponseWriter, *http.Request, *upstream)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := b.ups[r.PathValue("up")]
		if u == nil {
			http.NotFound(w, r)
			return
		}
		fn(w, r, u)
	}
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (b *bridge) discovery(w http.ResponseWriter, r *http.Request, u *upstream) {
	at := b.URL + "/idp/" + u.slug
	reply(w, http.StatusOK, map[string]any{"issuer": at, "authorization_endpoint": at + "/authorize", "token_endpoint": at + "/token", "jwks_uri": at + "/jwks",
		"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"EdDSA"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic"}, "code_challenge_methods_supported": []string{"S256"}, "scopes_supported": []string{"openid"},
		"authorization_response_iss_parameter_supported": true})
}

func (b *bridge) jwk() jose.JSONWebKey {
	k := jose.JSONWebKey{Key: b.sign.Public(), Algorithm: "EdDSA", Use: "sig"}
	sum, _ := k.Thumbprint(crypto256)
	k.KeyID = base64.RawURLEncoding.EncodeToString(sum[:12])
	return k
}

func (b *bridge) jwks(w http.ResponseWriter, r *http.Request, u *upstream) {
	reply(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{b.jwk()}})
}

func (b *bridge) spMetadata(w http.ResponseWriter, r *http.Request, u *upstream) {
	raw, err := xmlOf(u.sp.Metadata())
	if err != nil {
		b.problem(w, r, http.StatusInternalServerError, "The metadata cannot be made.", err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Write(raw)
}

// asked is a sign-in on its way through the identity provider.
type asked struct {
	Up, Request, Redirect, State, Nonce, Challenge string
	Fresh                                          time.Time `json:",omitzero"`
}

const kindUp = "saml-in"

func (b *bridge) authorize(w http.ResponseWriter, r *http.Request, u *upstream) {
	q := r.URL.Query()
	a := asked{Up: u.slug, Redirect: q.Get("redirect_uri"), State: q.Get("state"), Nonce: q.Get("nonce"), Challenge: q.Get("code_challenge")}
	if q.Get("client_id") != u.ClientID || !slices.Contains(u.RedirectURIs, a.Redirect) {
		b.problem(w, r, http.StatusBadRequest, "This client or its address is not known here.", errors.New("client_id or redirect_uri"))
		return
	}
	if q.Get("response_type") != "code" || !slices.Contains(strings.Fields(q.Get("scope")), "openid") || len(a.Challenge) != 43 || q.Get("code_challenge_method") != "S256" || len(a.State) > 500 || len(a.Nonce) > 500 {
		b.back(w, r, u, a, url.Values{"error": {"invalid_request"}})
		return
	}
	sp := *u.sp
	if q.Get("prompt") == "login" {
		sp.ForceAuthn, a.Fresh = new(true), time.Now()
	}
	binding := saml.HTTPRedirectBinding
	if sp.GetSSOBindingLocation(binding) == "" {
		binding = saml.HTTPPostBinding
	}
	req, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(binding), binding, saml.HTTPPostBinding)
	if err != nil {
		b.problem(w, r, http.StatusInternalServerError, "The request cannot be made.", err)
		return
	}
	id := secret.Token()
	a.Request = req.ID
	// The answer is posted from the provider's site, so the cookie must come along with that.
	if err := b.keep(w, kindUp, id, a, http.SameSiteNoneMode); err != nil {
		b.problem(w, r, http.StatusBadRequest, "The request is too long.", err)
		return
	}
	if binding == saml.HTTPPostBinding {
		form(w, req.Post(id))
		return
	}
	to, err := req.Redirect(id, &sp)
	if err != nil {
		b.problem(w, r, http.StatusInternalServerError, "The request cannot be made.", err)
		return
	}
	http.Redirect(w, r, to.String(), http.StatusFound)
}

// back leads to the tenant with a code or an error.
func (b *bridge) back(w http.ResponseWriter, r *http.Request, u *upstream, a asked, v url.Values) {
	v.Set("state", a.State)
	v.Set("iss", b.URL+"/idp/"+u.slug)
	sep := "?"
	if strings.Contains(a.Redirect, "?") {
		sep = "&"
	}
	http.Redirect(w, r, a.Redirect+sep+v.Encode(), http.StatusSeeOther)
}

// acs takes the provider's answer.
func (b *bridge) acs(w http.ResponseWriter, r *http.Request, u *upstream) {
	var a asked
	if err := b.take(w, r, kindUp, r.PostFormValue("RelayState"), &a, http.SameSiteNoneMode); err != nil || a.Up != u.slug {
		b.problem(w, r, http.StatusBadRequest, "This answer belongs to no sign-in of this browser. Please go back to the application and start again.", errors.Join(err, errors.New("no state")))
		return
	}
	as, err := u.sp.ParseResponse(r, []string{a.Request})
	var claims map[string]any
	if err == nil {
		claims, err = u.claims(as, a.Fresh)
	}
	if err != nil {
		var bad *saml.InvalidResponseError
		if errors.As(err, &bad) {
			err = bad.PrivateErr
		}
		b.log.Warn("refused", "upstream", u.slug, "error", err)
		b.back(w, r, u, a, url.Values{"error": {"server_error"}, "error_description": {"The SAML answer was refused; the log of the bridge has the reason."}})
		return
	}
	if a.Nonce != "" {
		claims["nonce"] = a.Nonce
	}
	b.back(w, r, u, a, url.Values{"code": {b.once.put(answer{a, claims})}})
}

const (
	refedsMFA    = "https://refeds.org/profile/mfa"
	microsoftMFA = "http://schemas.microsoft.com/claims/multipleauthn"
	classPPT     = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
)

// usual are the names under which identity providers send things.
var usual = map[string][]string{
	"email":              {"urn:oid:0.9.2342.19200300.100.1.3", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "mail", "email"},
	"name":               {"urn:oid:2.16.840.1.113730.3.1.241", "http://schemas.microsoft.com/identity/claims/displayname", "displayName", "name", "urn:oid:2.5.4.3", "cn"},
	"preferred_username": {"urn:oid:1.3.6.1.4.1.5923.1.1.1.6", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", "urn:oid:0.9.2342.19200300.100.1.1", "uid", "username"},
	"groups":             {"http://schemas.microsoft.com/ws/2008/06/identity/claims/groups", "http://schemas.xmlsoap.org/claims/Group", "urn:oid:1.3.6.1.4.1.5923.1.5.1.1", "groups", "memberOf"},
}

// claims turns an assertion, which was checked, into claims.
func (u *upstream) claims(as *saml.Assertion, after time.Time) (map[string]any, error) {
	have := map[string][]string{}
	for _, s := range as.AttributeStatements {
		for _, at := range s.Attributes {
			var vs []string
			for _, v := range at.Values {
				if s := strings.TrimSpace(v.Value); s != "" {
					vs = append(vs, s)
				}
			}
			if at.Name != "" && len(vs) > 0 {
				have[at.Name] = append(have[at.Name], vs...)
			}
		}
	}
	out := map[string]any{}
	set := func(claim string, vs []string) {
		if claim == "groups" || len(vs) > 1 && usual[claim] == nil {
			out[claim] = vs
		} else {
			out[claim] = vs[0]
		}
	}
	for claim, names := range usual {
		for _, n := range names {
			if vs := have[n]; vs != nil {
				set(claim, vs)
				break
			}
		}
	}
	for claim, n := range u.Claims {
		delete(out, claim)
		if vs := have[n]; vs != nil {
			set(claim, vs)
		}
	}
	var id *saml.NameID
	if as.Subject != nil {
		id = as.Subject.NameID
	}
	if id != nil && id.Format == string(saml.EmailAddressNameIDFormat) && out["email"] == nil && u.Claims["email"] == "" {
		out["email"] = id.Value
	}
	switch {
	case u.Subject != "":
		if len(have[u.Subject]) != 1 {
			return nil, errors.New("the assertion must have exactly one value of the attribute " + u.Subject)
		}
		out["sub"] = have[u.Subject][0]
	case id == nil || id.Value == "":
		return nil, errors.New("the assertion does not name a person")
	case id.Format == string(saml.TransientNameIDFormat):
		return nil, errors.New("the name of the person changes each time (transient): set subject to an attribute that does not")
	default:
		out["sub"] = id.Value
	}
	if len(as.AuthnStatements) == 0 {
		return nil, errors.New("the assertion does not say when the person signed in")
	}
	st := as.AuthnStatements[0]
	if st.AuthnInstant.Before(after.Add(-time.Minute)) {
		return nil, errors.New("the person did not sign in again")
	}
	out["auth_time"] = st.AuthnInstant.Unix()
	how := have["http://schemas.microsoft.com/claims/authnmethodsreferences"] // where Entra ID says it
	if c := st.AuthnContext.AuthnContextClassRef; c != nil {
		how = append(how, c.Value)
	}
	if slices.ContainsFunc(how, func(c string) bool { return slices.Contains(u.MFA, c) }) {
		out["amr"] = []string{"mfa"}
	}
	return out, nil
}

// token exchanges a code.
func (b *bridge) token(w http.ResponseWriter, r *http.Request, u *upstream) {
	fail := func(status int, code string) { reply(w, status, map[string]string{"error": code}) }
	id, pass, _ := r.BasicAuth()
	id, err1 := url.QueryUnescape(id)
	pass, err2 := url.QueryUnescape(pass)
	if err1 != nil || err2 != nil || id != u.ClientID || subtle.ConstantTimeCompare([]byte(pass), []byte(u.secret)) != 1 {
		w.Header().Set("WWW-Authenticate", "Basic")
		fail(http.StatusUnauthorized, "invalid_client")
		return
	}
	if r.PostFormValue("grant_type") != "authorization_code" {
		fail(http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	x, ok := b.once.get(r.PostFormValue("code"))
	h := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	if !ok || x.Up != u.slug || x.Redirect != r.PostFormValue("redirect_uri") || base64.RawURLEncoding.EncodeToString(h[:]) != x.Challenge {
		fail(http.StatusBadRequest, "invalid_grant")
		return
	}
	now := time.Now()
	x.claims["iss"], x.claims["aud"], x.claims["iat"], x.claims["exp"] = b.URL+"/idp/"+u.slug, u.ClientID, now.Unix(), now.Add(5*time.Minute).Unix()
	raw, err := json.Marshal(x.claims)
	if err != nil {
		fail(http.StatusInternalServerError, "server_error")
		return
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: b.sign}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", b.jwk().KeyID))
	if err == nil {
		var j *jose.JSONWebSignature
		if j, err = s.Sign(raw); err == nil {
			var t string
			if t, err = j.CompactSerialize(); err == nil {
				reply(w, http.StatusOK, map[string]any{"access_token": secret.Token(), "token_type": "Bearer", "expires_in": 60, "id_token": t})
				return
			}
		}
	}
	b.log.Error("signing", "error", err)
	fail(http.StatusInternalServerError, "server_error")
}

// ---------------------------------------------------------------- things that work once

type answer struct {
	asked
	claims map[string]any
}

// once holds codes until they are used, and the IDs of assertions that were.
//
// shortcut: it lives in memory, so run one bridge (a second one on standby is fine); when one is
// not enough, move both maps into the database.
type once struct {
	mu    sync.Mutex
	codes map[string]answer
	until map[string]time.Time // of codes and of assertion IDs
	swept time.Time
}

func newOnce() *once { return &once{codes: map[string]answer{}, until: map[string]time.Time{}} }

func (o *once) sweep() {
	if time.Since(o.swept) < time.Minute {
		return
	}
	o.swept = time.Now()
	for k, t := range o.until {
		if o.swept.After(t) {
			delete(o.until, k)
			delete(o.codes, k)
		}
	}
}

func (o *once) put(x answer) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sweep()
	code := secret.Token()
	o.codes[code], o.until[code] = x, time.Now().Add(time.Minute)
	return code
}

func (o *once) get(code string) (answer, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	x, ok := o.codes[code]
	ok = ok && time.Now().Before(o.until[code])
	delete(o.codes, code)
	return x, ok
}

// Consume implements saml.AssertionReplayCache.
func (o *once) Consume(id string, until time.Time) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sweep()
	if t, ok := o.until["saml "+id]; ok && time.Now().Before(t) {
		return saml.ErrAssertionReplayed
	}
	o.until["saml "+id] = until
	return nil
}

package main

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/client"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

// This file is the way out: a SAML identity provider for applications, whose people sign in at the
// tenant. Who may use an application is decided there, by its client.

const (
	crypto256 = crypto.SHA256
	rsaSHA256 = dsig.RSASHA256SignatureMethod
	basic     = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
	uri       = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
)

func xmlOf(v any) ([]byte, error) {
	raw, err := xml.MarshalIndent(v, "", " ")
	return append([]byte(xml.Header), raw...), err
}

func (b *bridge) addApp(a app, read func(string) ([]byte, error), word func(string) (string, error)) error {
	raw, err := read(a.MetadataFile)
	if err != nil {
		return err
	}
	if a.meta, err = metadata(raw); err != nil {
		return err
	}
	if len(a.meta.SPSSODescriptors) == 0 {
		return errors.New("metadata_file: it does not describe a service provider")
	}
	if b.bySP[a.meta.EntityID] != nil {
		return errors.New("metadata_file: another application has the same entity ID")
	}
	if !slices.Contains([]string{"", "persistent", "email", "username"}, a.NameID) {
		return errors.New("name_id must be persistent, email or username")
	}
	if a.Attributes == nil {
		a.Attributes = map[string]string{"email": "email", "name": "name", "username": "preferred_username", "groups": "groups"}
	}
	pass, err := word(a.ClientSecretFile)
	if err != nil {
		return err
	}
	if a.ClientID == "" || pass == "" {
		return errors.New("client_id and client_secret_file are needed")
	}
	if a.oidc, err = client.New(b.Issuer, client.Options{ClientID: a.ClientID, ClientSecret: pass}); err != nil {
		return err
	}
	b.bySP[a.meta.EntityID] = &a
	return nil
}

var answerForm = template.Must(template.New("").Parse(`<form method="post" action="{{.URL}}" id="f">
<input type="hidden" name="SAMLResponse" value="{{.SAMLResponse}}">
<input type="hidden" name="RelayState" value="{{.RelayState}}">
<button>Continue</button>
</form><script>document.getElementById('f').submit();</script>`))

func (b *bridge) identityProvider() *saml.IdentityProvider {
	strengths := saml.DefaultAuthnContextClassStrengths()
	top := 0
	for _, n := range strengths {
		top = max(top, n)
	}
	strengths[refedsMFA], strengths[microsoftMFA] = top+1, top+1
	return &saml.IdentityProvider{
		Key: b.key, Certificate: b.cert, SignatureMethod: rsaSHA256, Logger: slog.NewLogLogger(b.log.Handler(), slog.LevelWarn),
		MetadataURL: b.at("/saml/metadata"), SSOURL: b.at("/saml/sso"),
		ServiceProviderProvider: b, SessionProvider: b, AssertionMaker: b, ResponseWriter: b, ResponseFormTemplate: answerForm,
		OnError: func(w http.ResponseWriter, r *http.Request, status int, err error) {
			b.problem(w, r, status, "The application's request cannot be answered. Please go back to it and start again.", err)
		},
		SendErrorResponses: true, EnforceNameIDPolicy: true, EnforceRequestedAuthnContext: true, AuthnContextClassStrengths: strengths,
		RejectExpiredSPMetadata: true, NameIDFormats: []saml.NameIDFormat{saml.PersistentNameIDFormat, saml.EmailAddressNameIDFormat, saml.TransientNameIDFormat},
	}
}

// GetServiceProvider implements saml.ServiceProviderProvider.
func (b *bridge) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	if a := b.bySP[id]; a != nil {
		return a.meta, nil
	}
	return nil, os.ErrNotExist
}

func (b *bridge) sso(w http.ResponseWriter, r *http.Request) {
	idp := *b.idp
	idp.RejectSHA1Signatures = true
	for _, a := range b.bySP {
		if a.AllowSHA1 {
			idp.RejectSHA1Signatures = false // the request does not say which application it is before it is read
		}
	}
	idp.ServeSSO(w, r)
}

// start signs a person in to an application that did not ask, from a link on a start page.
func (b *bridge) start(w http.ResponseWriter, r *http.Request) {
	for id, a := range b.bySP {
		if a.slug == r.PathValue("app") {
			b.idp.ServeIDPInitiated(w, r, id, a.RelayState)
			return
		}
	}
	http.NotFound(w, r)
}

// waiting is an application's request while the person signs in.
type waiting struct {
	App     string // entity ID
	Login   client.Login
	Relay   string
	Request string // its ID; empty if the application did not ask
	Issued  time.Time
	Format  *string                     // of the name that the application wants
	Context *saml.RequestedAuthnContext `json:",omitempty"`
	ACS     saml.IndexedEndpoint
}

type finished struct {
	waiting
	id  client.Identity
	err error
}

type finishedKey struct{}

const kindOut = "saml-out"

// GetSession implements saml.SessionProvider: it sends the person to the tenant, and the second
// time, from callback, says who they are.
func (b *bridge) GetSession(w http.ResponseWriter, r *http.Request, req *saml.IdpAuthnRequest) *saml.Session {
	refuse := func(second, why string) *saml.Session {
		if req.Request.ID == "" { // nobody expects an answer
			b.problem(w, r, http.StatusForbidden, "You cannot be signed in to this application: "+why, errors.New(why))
			return nil
		}
		b.log.Info("refused", "app", req.ServiceProviderMetadata.EntityID, "why", why)
		if err := b.idp.SendErrorResponse(w, req, &saml.StatusError{TopLevel: saml.StatusResponder, SecondLevel: second, Message: why}); err != nil {
			b.problem(w, r, http.StatusInternalServerError, "The answer cannot be sent.", err)
		}
		return nil
	}
	f, done := r.Context().Value(finishedKey{}).(finished)
	if !done {
		q := req.Request
		if q.Subject != nil {
			return refuse(saml.StatusRequestUnsupported, "naming a person in the request is not supported")
		}
		a := b.bySP[req.ServiceProviderMetadata.EntityID]
		strong := q.RequestedAuthnContext != nil && slices.ContainsFunc(q.RequestedAuthnContext.AuthnContextClassRefs, func(c string) bool { return c == refedsMFA || c == microsoftMFA })
		if strong && slices.Contains(q.RequestedAuthnContext.AuthnContextClassRefs, classPPT) {
			strong = false // either will do
		}
		to, login := a.oidc.Begin(client.LoginOptions{Redirect: b.URL + "/saml/callback", Scope: "openid profile email phone groups roles", Strong: strong,
			Fresh: q.ForceAuthn != nil && *q.ForceAuthn, Silent: q.IsPassive != nil && *q.IsPassive})
		x := waiting{App: req.ServiceProviderMetadata.EntityID, Login: login, Relay: req.RelayState, Request: q.ID, Issued: q.IssueInstant, Context: q.RequestedAuthnContext, ACS: *req.ACSEndpoint}
		if q.NameIDPolicy != nil {
			x.Format = q.NameIDPolicy.Format
		}
		if err := b.keep(w, kindOut, login.State, x, http.SameSiteLaxMode); err != nil {
			b.problem(w, r, http.StatusBadRequest, "The application's request is too long.", err)
			return nil
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
		return nil
	}

	req.Request.ID, req.Request.IssueInstant, req.Request.RequestedAuthnContext, req.ACSEndpoint = f.Request, f.Issued, f.Context, &f.ACS
	if f.Format != nil {
		req.Request.NameIDPolicy = &saml.NameIDPolicy{Format: f.Format}
	}
	var e *client.OAuthError
	switch {
	case errors.As(f.err, &e) && slices.Contains([]string{"login_required", "consent_required", "interaction_required"}, e.Code):
		return refuse(saml.StatusNoPassive, "the person has to sign in")
	case errors.As(f.err, &e):
		return refuse(saml.StatusRequestDenied, e.Detail)
	case f.err != nil:
		b.log.Warn("signing in at the tenant", "error", f.err)
		return refuse(saml.StatusAuthnFailed, "signing in did not work")
	}
	s := &saml.Session{ID: secret.Token(), Index: f.id.Session, CreateTime: time.Unix(f.id.AuthTime, 0), AuthnContextClassRef: class(f.Context, f.id.ACR == "aal2")}
	if err := b.bySP[f.App].name(s, f.id, f.Format); err != nil {
		return refuse(saml.StatusInvalidNameIDPolicy, err.Error())
	}
	return s
}

// class picks what to say about how the person signed in: what was asked for, if it is true.
func class(want *saml.RequestedAuthnContext, strong bool) string {
	is := []string{classPPT, "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified"}
	if strong {
		is = append(is, refedsMFA, microsoftMFA)
	}
	if want != nil {
		if want.Comparison == "" || want.Comparison == "exact" {
			for _, c := range want.AuthnContextClassRefs {
				if slices.Contains(is, c) {
					return c
				}
			}
		} else if strong {
			return refedsMFA
		}
	}
	return classPPT
}

// name chooses the name of the person for the application. An address that nobody has proven is
// never one: the application would let them in to somebody else's account.
func (a *app) name(s *saml.Session, id client.Identity, want *string) error {
	kind := a.NameID
	if kind == "" && want != nil {
		switch *want {
		case string(saml.EmailAddressNameIDFormat):
			kind = "email"
		case string(saml.TransientNameIDFormat):
			s.NameID, s.NameIDFormat = secret.Token(), *want
			return nil
		}
	}
	switch kind {
	case "email":
		if id.Email == "" || !id.EmailVerified {
			return errors.New("the person has no verified email address")
		}
		s.NameID, s.NameIDFormat = id.Email, string(saml.EmailAddressNameIDFormat)
	case "username":
		s.NameID, s.NameIDFormat = id.Username, string(saml.UnspecifiedNameIDFormat)
	default:
		s.NameID, s.NameIDFormat = id.Subject, string(saml.PersistentNameIDFormat)
	}
	return nil
}

func (b *bridge) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var x waiting
	if err := b.take(w, r, kindOut, q.Get("state"), &x, http.SameSiteLaxMode); err != nil {
		b.problem(w, r, http.StatusBadRequest, "This answer belongs to no request of this browser. Please go back to the application and start again.", err)
		return
	}
	a := b.bySP[x.App]
	if a == nil {
		b.problem(w, r, http.StatusBadRequest, "This application is not known here.", errors.New(x.App))
		return
	}
	f := finished{waiting: x}
	f.id, _, f.err = a.oidc.Finish(r.Context(), x.Login, q)
	b.idp.ServeIDPInitiated(w, r.WithContext(context.WithValue(r.Context(), finishedKey{}, f)), x.App, x.Relay)
}

// MakeAssertion implements saml.AssertionMaker.
func (b *bridge) MakeAssertion(req *saml.IdpAuthnRequest, s *saml.Session) error {
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(req, s); err != nil {
		return err
	}
	f, ok := req.HTTPRequest.Context().Value(finishedKey{}).(finished)
	if !ok {
		return errors.New("nobody has signed in")
	}
	// Behind a proxy the address is not the person's, and people move between networks.
	req.Assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.Address = ""
	req.Assertion.AuthnStatements[0].SubjectLocality = nil
	if !f.id.EmailVerified {
		f.id.Email = ""
	}
	raw, _ := json.Marshal(f.id)
	var claims map[string]any
	json.Unmarshal(raw, &claims)
	var st saml.AttributeStatement
	for name, claim := range b.bySP[f.App].Attributes {
		var vs []saml.AttributeValue
		list, ok := claims[claim].([]any)
		if !ok && claims[claim] != nil && claims[claim] != "" {
			list = []any{claims[claim]}
		}
		for _, v := range list {
			vs = append(vs, saml.AttributeValue{Type: "xs:string", Value: fmt.Sprint(v)})
		}
		if vs == nil {
			continue
		}
		at := saml.Attribute{Name: name, NameFormat: basic, Values: vs}
		if strings.Contains(name, ":") {
			at.NameFormat = uri
		}
		st.Attributes = append(st.Attributes, at)
	}
	slices.SortFunc(st.Attributes, func(x, y saml.Attribute) int { return strings.Compare(x.Name, y.Name) })
	req.Assertion.AttributeStatements = nil
	if st.Attributes != nil {
		req.Assertion.AttributeStatements = []saml.AttributeStatement{st}
	}
	b.log.Info("signed in", "app", f.App, "user", f.id.Subject, "acr", f.id.ACR)
	return nil
}

type page struct {
	bytes.Buffer
	h http.Header
}

func (p *page) Header() http.Header { return p.h }
func (p *page) WriteHeader(int)     {}

// WriteResponse implements saml.ResponseWriter.
func (b *bridge) WriteResponse(w http.ResponseWriter, req *saml.IdpAuthnRequest) error {
	p := &page{h: http.Header{}}
	if err := req.WriteResponse(p); err != nil {
		return err
	}
	form(w, p.Bytes())
	return nil
}

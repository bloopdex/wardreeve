package federation

import (
	"regexp"
	"slices"
	"strings"
)

// How far a provider has been tried.
const (
	Tested      = "tested"      // against real software, in this project's tests
	Untested    = "untested"    // supported, but only tried with a stand-in
	Generic     = "generic"     // follows the standard; nothing here is made for it
	Unavailable = "unavailable" // cannot be connected directly
)

// Offer describes a provider that can be connected, for a form that asks only for what it needs.
type Offer struct {
	Key         string   `json:"key"`
	Name        string   `json:"name" say:"yes"`
	Description string   `json:"description" say:"yes"`
	Kind        string   `json:"kind"` // of the connection; empty: cannot be connected
	Status      string   `json:"status"`
	Note        string   `json:"note" say:"yes"` // what the status means here
	Issuer      string   `json:"issuer"`         // with the parts in braces that a field fills in; empty: a field asks for all of it
	Scopes      []string `json:"scopes"`
	Console     string   `json:"console"`         // where the provider is set up
	Steps       []string `json:"steps" say:"yes"` // what to do there
	Fields      []Field  `json:"fields"`
	LDAP        *LDAP    `json:"ldap,omitempty"` // what usually fits
	match       *regexp.Regexp
}

// Field is one question of the form.
type Field struct {
	Key         string `json:"key"`  // client_id, secret, issuer, a setting of ldap, or a part of the issuer
	Goes        string `json:"goes"` // to: settings, secret, issuer (as a part of it) or ldap
	Label       string `json:"label" say:"yes"`
	Help        string `json:"help" say:"yes"`
	Placeholder string `json:"placeholder"`
	Type        string `json:"type"` // text, secret, url, long or yes
	Required    bool   `json:"required"`
	Advanced    bool   `json:"advanced"`
	Pattern     string `json:"pattern"` // of a part of the issuer
}

const host = `[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?`

func clientID(label, help, like string) Field {
	return Field{Key: "client_id", Goes: "settings", Label: label, Help: help, Placeholder: like, Type: "text", Required: true}
}

func clientSecret(label, help string) Field {
	return Field{Key: "secret", Goes: "secret", Label: label, Help: help, Type: "secret", Required: true}
}

func part(key, label, help, like, pattern string) Field {
	return Field{Key: key, Goes: "issuer", Label: label, Help: help, Placeholder: like, Type: "text", Required: true, Pattern: pattern}
}

func directoryFields(url, bind, base, filter string) []Field {
	return []Field{
		{Key: "url", Goes: "ldap", Label: "Server", Help: "ldaps:// for an encrypted connection from the start, or ldap:// together with “Switch to encryption” below.", Placeholder: url, Type: "url", Required: true},
		{Key: "bind_dn", Goes: "ldap", Label: "Search account", Help: "The distinguished name of an account that may only read. Wardreeve looks people up with it.", Placeholder: bind, Type: "text", Required: true},
		{Key: "secret", Goes: "secret", Label: "Password of the search account", Type: "secret", Required: true},
		{Key: "base_dn", Goes: "ldap", Label: "Where people are", Help: "The part of the directory to search.", Placeholder: base, Type: "text", Required: true},
		{Key: "start_tls", Goes: "ldap", Label: "Switch to encryption after connecting (StartTLS)", Type: "yes", Advanced: true},
		{Key: "ca", Goes: "ldap", Label: "Certificate of your own authority", Help: "PEM text, if the server's certificate comes from a private authority.", Type: "long", Advanced: true},
		{Key: "filter", Goes: "ldap", Label: "How to find a person", Help: "A search filter. {login} stands for what somebody typed.", Placeholder: filter, Type: "text", Advanced: true},
		{Key: "id", Goes: "ldap", Label: "Attribute that never changes", Help: "It recognizes a person after a change of name.", Type: "text", Advanced: true},
		{Key: "username", Goes: "ldap", Label: "Attribute with the username", Type: "text", Advanced: true},
		{Key: "group_base", Goes: "ldap", Label: "Where groups are", Help: "Leave it empty if the entry of a person lists their groups.", Type: "text", Advanced: true},
		{Key: "nested", Goes: "ldap", Label: "Count groups inside groups (Active Directory)", Type: "yes", Advanced: true},
	}
}

const standIn = "Written to the provider's documentation and tried with a stand-in. Nobody has run it against the real service for this project yet: try it with your own account before you rely on it."
const standard = "Uses standard OpenID Connect. This project has not tried it with the real service: test it with your own account before you rely on it."

var callbackStep = "Enter the redirect URI from below exactly as it is."
var oidcScopes = []string{"openid", "profile", "email"}

// Offers is the catalog, in the order in which people look for them.
var Offers = []Offer{
	{Key: "google", Name: "Google", Description: "Google accounts and Google Workspace.", Kind: "oidc", Status: Untested, Note: standIn, Issuer: "https://accounts.google.com", Scopes: oidcScopes,
		Console: "https://console.cloud.google.com/auth/clients", Steps: []string{"Create a client of the type “Web application”.", callbackStep, "Copy the client ID and the client secret."},
		Fields: []Field{clientID("Client ID", "It ends with .apps.googleusercontent.com.", "1234-abc.apps.googleusercontent.com"), clientSecret("Client secret", "Google shows it when the client is created.")}},
	{Key: "github", Name: "GitHub", Description: "GitHub accounts, also of a GitHub Enterprise server.", Kind: "github", Status: Untested, Note: standIn, Issuer: "https://github.com", Scopes: []string{},
		Console: "https://github.com/settings/developers", Steps: []string{"Create an OAuth app under “Developer settings”, for an organization in its own settings.", callbackStep, "Copy the client ID, then generate a client secret."},
		Fields: []Field{clientID("Client ID", "Shown at the top of the OAuth app.", "Ov23li…"), clientSecret("Client secret", "GitHub shows it once, right after it was generated."),
			{Key: "issuer", Goes: "settings", Label: "Address of your GitHub Enterprise server", Help: "Leave it as it is for github.com.", Placeholder: "https://github.com", Type: "url", Advanced: true}}},
	{Key: "microsoft", Name: "Microsoft", Description: "Personal Microsoft accounts, such as Outlook.com and Xbox.", Kind: "oidc", Status: Untested, Note: standIn, Issuer: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0", Scopes: oidcScopes,
		Console: "https://entra.microsoft.com", Steps: []string{"Register an application under “App registrations”, for personal Microsoft accounts.", "Add a platform of the type “Web”. " + callbackStep, "Create a client secret under “Certificates & secrets”."},
		Fields: []Field{clientID("Application (client) ID", "From the overview of the application.", "00000000-0000-0000-0000-000000000000"), clientSecret("Client secret", "The value, not the ID beside it. It has an end: note when to renew it.")}},
	{Key: "entra", Name: "Microsoft Entra ID", Description: "Work and school accounts of one Microsoft 365 or Azure organization.", Kind: "oidc", Status: Untested, Note: standIn, Issuer: "https://login.microsoftonline.com/{directory}/v2.0", Scopes: oidcScopes,
		Console: "https://entra.microsoft.com", Steps: []string{"Register an application under “App registrations”, for accounts in this directory only.", "Add a platform of the type “Web”. " + callbackStep, "Create a client secret under “Certificates & secrets”.", "Copy both IDs from the overview of the application."},
		Fields: []Field{part("directory", "Directory (tenant) ID", "From the overview of the application.", "00000000-0000-0000-0000-000000000000", `[0-9a-fA-F-]{36}`), clientID("Application (client) ID", "From the same overview.", "00000000-0000-0000-0000-000000000000"),
			clientSecret("Client secret", "The value, not the ID beside it. It has an end: note when to renew it.")}},
	{Key: "apple", Name: "Apple", Description: "Sign in with Apple.", Kind: "oidc", Status: Generic, Note: "Works without a name or an address of the person, because Apple gives those only in a way that Wardreeve does not take. The client secret has to be made anew at least every six months. Not tried with the real service.",
		Issuer: "https://appleid.apple.com", Scopes: []string{"openid"},
		Console: "https://developer.apple.com/account/resources/identifiers", Steps: []string{"Create a Services ID and switch on “Sign in with Apple” for it.", callbackStep, "Make a key for “Sign in with Apple”, and sign a client secret with it as Apple's documentation describes."},
		Fields: []Field{clientID("Services ID", "The identifier of the Services ID, not of the app.", "com.example.signin"), clientSecret("Client secret", "The signed token that you made with your key, not the key itself.")}},
	{Key: "gitlab", Name: "GitLab", Description: "GitLab.com or your own GitLab server.", Kind: "oidc", Status: Generic, Note: standard, Issuer: "https://{server}", Scopes: oidcScopes,
		Console: "https://gitlab.com/-/user_settings/applications", Steps: []string{"Add an application, in your settings or those of a group, that is confidential and has the scopes openid, profile and email.", callbackStep, "Copy the application ID and the secret."},
		Fields: []Field{part("server", "Server", "gitlab.com, or the host name of your own server.", "gitlab.com", host), clientID("Application ID", "", ""), clientSecret("Secret", "GitLab shows it once.")}},
	{Key: "linkedin", Name: "LinkedIn", Description: "LinkedIn members.", Kind: "oidc", Status: Generic, Note: "LinkedIn's own description does not mention the nonce, with which Wardreeve makes sure that an answer belongs to the sign-in it began. If LinkedIn leaves it out, every sign-in is refused. Try it with your own account first.",
		Issuer: "https://www.linkedin.com/oauth", Scopes: oidcScopes,
		Console: "https://www.linkedin.com/developers/apps", Steps: []string{"Create an app and request the product “Sign In with LinkedIn using OpenID Connect”.", "On the tab “Auth”: " + callbackStep, "Copy the client ID and the client secret."},
		Fields: []Field{clientID("Client ID", "On the tab “Auth”.", ""), clientSecret("Client secret", "On the same tab.")}},
	{Key: "discord", Name: "Discord", Description: "Discord accounts.", Kind: "oidc", Status: Generic, Note: standard, Issuer: "https://discord.com", Scopes: []string{"openid", "identify", "email"},
		Console: "https://discord.com/developers/applications", Steps: []string{"Create an application and open “OAuth2”.", callbackStep, "Copy the client ID, then reset the client secret to see it."},
		Fields: []Field{clientID("Client ID", "", ""), clientSecret("Client secret", "Discord shows it once.")}},
	{Key: "facebook", Name: "Facebook", Description: "Facebook accounts.", Status: Unavailable, Note: "Facebook has no complete OpenID Connect service for websites, and Wardreeve has nothing made for it. If you need it, connect a service that takes Facebook accounts, such as Auth0 or Keycloak, and connect that here.", Scopes: []string{}, Steps: []string{}, Fields: []Field{}},
	{Key: "okta", Name: "Okta", Description: "Your Okta organization.", Kind: "oidc", Status: Generic, Note: standard, Issuer: "https://{server}", Scopes: oidcScopes,
		Console: "https://login.okta.com", Steps: []string{"Create an app integration: OpenID Connect, web application.", "Under “Sign-in redirect URIs”: " + callbackStep, "Assign the people or groups who may use it.", "Copy the client ID and the client secret."},
		Fields: []Field{part("server", "Okta domain", "Without -admin. For an authorization server of your own, use “Another provider” with its full address.", "example.okta.com", host), clientID("Client ID", "", "0oa…"), clientSecret("Client secret", "")}},
	{Key: "auth0", Name: "Auth0", Description: "Your Auth0 tenant.", Kind: "oidc", Status: Generic, Note: standard, Issuer: "https://{server}/", Scopes: oidcScopes,
		Console: "https://manage.auth0.com", Steps: []string{"Create an application of the type “Regular Web Application”.", "Under “Allowed Callback URLs”: " + callbackStep, "Copy domain, client ID and client secret from its settings."},
		Fields: []Field{part("server", "Domain", "From the settings of the application, or your custom domain.", "example.eu.auth0.com", host), clientID("Client ID", "", ""), clientSecret("Client secret", "")}},
	{Key: "oidc", Name: "Another provider", Description: "Everything that speaks OpenID Connect, such as Keycloak, Authentik, Ping or another Wardreeve.", Kind: "oidc", Status: Tested, Note: "Tested with Keycloak in this project's tests.", Scopes: oidcScopes,
		Steps: []string{"Register a confidential web application (authorization code flow) at the provider.", callbackStep, "Copy its issuer address, client ID and client secret."},
		Fields: []Field{{Key: "issuer", Goes: "settings", Label: "Issuer address", Help: "What the provider calls itself. Its description must be at this address followed by /.well-known/openid-configuration.", Placeholder: "https://login.example.com/realms/main", Type: "url", Required: true},
			clientID("Client ID", "", ""), clientSecret("Client secret", "")}},
	{Key: "saml", Name: "SAML 2.0", Description: "Providers that speak only SAML, through the SAML bridge that comes with Wardreeve.", Kind: "oidc", Status: Tested, Note: "Tested with the bridge on both sides. Products of other makers were not tried. The bridge is a program of its own that you run beside Wardreeve.", Scopes: []string{"openid"},
		Steps: []string{"Run wardreeve-saml and give it the metadata of the provider.", "Enter there the redirect URI from below, and a client ID and secret of your choice.", "Give the provider the metadata of the bridge."},
		Fields: []Field{{Key: "issuer", Goes: "settings", Label: "Address of the bridge for this provider", Help: "The bridge's own address, followed by /idp/ and the name you gave the provider there.", Placeholder: "https://saml.example.com/idp/partner", Type: "url", Required: true},
			clientID("Client ID", "As in the configuration of the bridge.", ""), clientSecret("Client secret", "As in the configuration of the bridge.")}},
	{Key: "ldap", Name: "LDAP directory", Description: "People sign in with their directory password. Those who leave the directory are suspended here.", Kind: "ldap", Status: Tested, Note: "Tested with an UnboundID directory server in this project's tests.", Scopes: []string{},
		Steps: []string{"Create an account in the directory that may only read.", "Make sure that Wardreeve can reach the server."}, LDAP: &LDAP{Filter: "(uid={login})", ID: "entryUUID", Username: "uid"},
		Fields: directoryFields("ldaps://ldap.example.com", "cn=wardreeve,dc=example,dc=com", "ou=people,dc=example,dc=com", "(uid={login})")},
	{Key: "ad", Name: "Active Directory", Description: "A Windows domain, over LDAP.", Kind: "ldap", Status: Untested, Note: "The settings follow Microsoft's documentation. They were not tried with a real domain controller: look a person up before you rely on it.", Scopes: []string{},
		Steps: []string{"Create a domain user without special rights.", "Make sure that the domain controller has a certificate, so that ldaps:// works."}, LDAP: &LDAP{Filter: "(sAMAccountName={login})", ID: "objectGUID", Username: "sAMAccountName", Nested: true},
		Fields: directoryFields("ldaps://dc1.example.com", "CN=Wardreeve,CN=Users,DC=example,DC=com", "DC=example,DC=com", "(sAMAccountName={login})")},
}

func init() {
	for i := range Offers {
		o := &Offers[i]
		if o.Issuer == "" || o.Key == "okta" || o.Key == "gitlab" || o.Key == "auth0" {
			continue // many hosts: only what was chosen can tell
		}
		p := regexp.QuoteMeta(o.Issuer)
		for _, f := range o.Fields {
			if f.Goes == "issuer" {
				p = strings.Replace(p, regexp.QuoteMeta("{"+f.Key+"}"), f.Pattern, 1)
			}
		}
		o.match = regexp.MustCompile("^" + p + "$")
	}
}

// Provider says which offer a connection was made from. Older ones do not say, so look at what they are.
func (c Connection) Provider() string {
	if c.Settings.Provider != "" {
		return c.Settings.Provider
	}
	for _, o := range Offers {
		if o.Kind == c.Kind && o.match != nil && o.match.MatchString(c.Settings.Issuer) {
			return o.Key
		}
	}
	if c.Kind == "ldap" && c.Settings.LDAP != nil && strings.EqualFold(c.Settings.LDAP.ID, "objectGUID") {
		return "ad"
	}
	return c.Kind
}

func offered(key, kind string) bool {
	return slices.ContainsFunc(Offers, func(o Offer) bool { return o.Key == key && o.Kind == kind && kind != "" })
}

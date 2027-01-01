# Identity providers

Let people sign in with an account that they have elsewhere. Console: *Identity providers*, *Connect provider*. You choose the provider, and the next steps ask only
for what that one needs, tell what to do in its own console, and show the **redirect address** to copy there.

## Which ones, and how far they were tried

The console says the same beside each. Take it seriously: whoever depends on a provider that nobody tried has to try it first.

| | Status | What it means |
|---|---|---|
| Another provider (OpenID Connect) | **Tested** | With Keycloak, in this project's tests |
| SAML 2.0 | **Tested** | With [our own bridge](../deployment/README.md#the-saml-bridge) on both sides; products of other makers were not tried |
| LDAP directory | **Tested** | With an UnboundID directory server |
| Google, GitHub, Microsoft, Microsoft Entra ID, Active Directory | Not tried with the real service | Written to the provider's documentation and tried with a stand-in |
| GitLab, Discord, Okta, Auth0 | Over a general standard | OpenID Connect with their addresses filled in |
| Apple | Over a general standard | No name and no address of the person, and a client secret that you must make anew every six months: Apple gives the rest only in a way that Wardreeve does not take |
| LinkedIn | Over a general standard | Its description does not mention the nonce. If it leaves that out, every sign-in is refused |
| Facebook | Not available | It has no complete OpenID Connect service for websites. Connect it through Auth0 or Keycloak |

## Steps

1. **Prepare.** Give the button a name. The short name becomes part of the redirect address and cannot be changed later. Register that address at the provider, exactly as it stands.
2. **Credentials.** Client ID and secret, and what else this provider needs, such as the directory ID of Entra. For LDAP: server, search account, where people are.
3. **People.**

   | Question | Think about |
   |---|---|
   | Who gets an account? | Everybody who can sign in there, or only people who have an account here already |
   | Which mail domains does it speak for? | For these it may join somebody to an existing account with the same confirmed address. Only owners decide this: whoever controls the provider controls those accounts. Without a domain it joins nobody |
   | Is its second factor enough? | Wardreeve asks for its own, believes what the provider says about the sign-in, or you know that it always asks |

4. **Check and save.** *Test connection* asks the provider with your settings, before anything is saved: whether it can be found, its keys, what it supports, and, as far as this can
   be told without a person, whether it takes the ID and secret. Then connect it, or save it disabled.

Then sign in with your own account in a private window. No check replaces that.

## Signing in again

Some things need a recent sign-in: an application that sends `prompt=login` or `max_age`, and changes of one's own account. Somebody who is still signed in at the provider would come back from there without having been asked anything. So
Wardreeve sends `max_age=0` along, and looks at `auth_time` in the answer (OpenID Connect Core, sections 2 and 3.1.2.1):

| The provider says | Then |
|---|---|
| that the person signed in just now | It counts as a sign-in of now |
| that it was earlier, although it was to ask | The sign-in is refused, and the audit log says why |
| that it was earlier, and nobody wanted it to ask | The person is in. What needs a recent sign-in asks for one |
| nothing | **It is believed.** GitHub never says it. If you depend on a fresh sign-in, ask for a second factor here |

The SAML bridge does both.

## When somebody signs out there

An OpenID provider that sends *back-channel logout* messages can end sessions here. Copy the **back-channel logout URI** from the page of the connection into the provider's client, and have it include the
session (in Keycloak: *Backchannel logout URL* and *Backchannel logout session required*). Then a sign-out there, by the person or an administrator, ends what they began here through this provider, and applications are told as after
[any end](../adr/033-ends-reach-everybody.md). Access that an application was given for when nobody is there (`offline_access`) goes on, as the standard says. This is not the way to remove people who left: suspend them here, or let SCIM do it.

## When a provider was taken over

Whoever controls a provider can sign in as everybody who comes through it. *Identity providers*, the provider, *Switch off*, and tick *Sign out everybody who came through it*. In a script, in this order:

```sh
wardreeve api PATCH connections/ID '{"enabled": false}'
wardreeve api DELETE connections/ID/sessions
```

Switched off, it vouches for nobody: a sign-in through it that is under way does not finish. The second call ends the sessions that came from it, and the tokens applications got in them, also those for when nobody is there, except
your own. Passkeys, passwords and API tokens that somebody added to an account meanwhile stay: the audit log lists them (`credential.passkey_added`, `token.created` and others) for the time in question.

## The secret

It is encrypted when you save it, and never shown again, not to you and not over the API: only whether there is one. *New client secret* replaces it. Change the address of the
provider, and the secret has to be given again, so that nobody can point the connection at a server of their own and collect it. Every change is in the audit log, without the secret, and on the
page of the provider under *History*.

Some providers let secrets end: Microsoft Entra ID [after two years at most](https://learn.microsoft.com/entra/identity-platform/how-to-add-credentials). Wardreeve cannot ask when. Enter the **last day of the secret** (`secret_expires_on`) together with it: in the month before, whoever may
change providers gets a mail each week, the overview says it, and webhooks get `connection.secret_expiring`. Without that day the first sign is that nobody can sign in.

### A key instead of a secret

Many OpenID providers, Keycloak and Okta among them, also take a signature (`private_key_jwt`). Then there is no secret that could be copied or run out. Choose *How Wardreeve proves itself*, *With a key of its own* under *Advanced* (`client_auth: "key"`). Wardreeve makes a key for this connection
alone, never shows the private half, and gives the public one at the address `jwks_uri` on the page of the connection. Register that address at the provider, or what it shows. *New key*, or `PATCH` with an empty `secret`, replaces it.

The signature is RS256, lasts a minute and names the provider's issuer ([RFC 10070](https://www.rfc-editor.org/rfc/rfc10070)); if an older provider refuses that, its token endpoint. Tried with Keycloak and with Wardreeve as the provider. Microsoft Entra ID wants a certificate or a federated credential instead, which this is not.

## With a script

The same data drives the console and the API, so nothing is missing in either:

```sh
wardreeve api GET connections/catalog                 # every provider, its fields and steps
wardreeve api POST connections/check @google.json     # tries it and saves nothing
wardreeve api POST connections @google.json
```

```json
{"slug": "google", "kind": "oidc", "name": "Google", "enabled": true, "secret": "…",
 "settings": {"issuer": "https://accounts.google.com", "client_id": "1234-abc.apps.googleusercontent.com", "provider": "google", "existing_only": true}}
```

Settings that few need, such as extra scopes, stand under *Advanced* in the console.

## On your own sign-in pages

The provider's buttons are yours to draw; `providers` in the first [stage](own-pages.md#providers) lists them. The redirect address at the provider stays Wardreeve's, also then: one registration serves all applications.

## When it does not work

| What you see | Why |
|---|---|
| The provider says that the redirect address is wrong | It must be equal to the last character. Copy it from the page of the provider |
| "Signing in with … did not work" | It took longer than 15 minutes, was opened in another browser, or the provider's answer was refused. The log of the server says which, under the ID on the page |
| "There is already an account with this email address" | The provider does not speak for their domain, so it is not joined to the account. They sign in as usual and connect the provider on their account page |
| New people have no address, and get a mail that asks for it | The provider does not say that it has checked the address (Microsoft Entra ID does not). Name the domains of your organization and switch on the trust for their addresses (`domains`, `trust_email`): then no question is asked |
| "There is no account for you here" | *Only people who have an account* is on, and nobody with this identity is known |
| It worked, and stopped | The secret has ended (Entra, Apple), or somebody withdrew it. *Check* on the provider's page tells most of it |
| Active Directory finds nobody | *Look up a person* tries it without a password. Look at the filter and at where people are |

# Authentication

How people and programs prove who they are, what your application gets, and how to set it up. Why each part is safe, with every number, is in
[security](../security/README.md#signing-in); what was tested against what is in [compatibility](../compatibility.md#signing-in).

## The ideas

| | |
|---|---|
| **Tenant** | An organization with its own people, keys and address, such as `https://id.example.com/t/acme`. That address is the **issuer** |
| **Client** | How one program of yours is known: its ID, how it proves itself, and where people may be sent back to |
| **Level** | 1: one factor. 2: two factors, or a passkey that checked the person. Tokens say it in `acr` as `aal1` or `aal2` |
| **Session** | One sign-in of one person in one browser at Wardreeve. Your application has a session of its own |
| **ID token** | Tells your application who signed in. Only for that moment, never for an API |
| **Access token** | Goes with requests to an API. 5 minutes by default |
| **Refresh token** | Gets new access tokens. Works once and is replaced |

## Whose pages?

| | People see | Where to read |
|---|---|---|
| **Your own pages** | Only your application. Its server does the steps with Wardreeve | [Pages of your own](own-pages.md) |
| **Hosted pages** | Your application, then a sign-in page of Wardreeve with your name and logo, then your application | Below |

The management console is for administrators. People who use your application are never sent there.

## Let people sign in to your application

This is the way over the hosted pages.

You need an application with a client. `wardreeve init` made one, or:

```sh
wardreeve client create docs "Website" --return-to https://docs.example.com/callback
```

Use the [client libraries](../../sdk/README.md) (`begin`, `finish`), or any certified OpenID Connect library with the issuer, the client and the code flow with
PKCE (`S256`). Wardreeve describes itself at `ISSUER/.well-known/openid-configuration`.

| Your program | Client | Notes |
|---|---|---|
| Website with a server | `--kind web` | Keep tokens on the server; give the browser a session cookie of your own |
| Only in the browser, mobile, desktop | `--kind spa` | No secret: whatever is shipped to people is not secret |
| Command line, television | `--kind device` | Shows a code that people confirm elsewhere |
| Job, service | `--kind service` | No person; its rights are roles of its service account |

**What you should get:** `sub`, the person's lasting ID, and with the scopes `profile` and `email` a name and address. Store `sub`. An
address can change hands.

**Try it:** the [example applications](../getting-started/README.md#let-people-sign-in-to-your-application) are complete.

### Ask for more

| You want | Send with the sign-in request | In the libraries |
|---|---|---|
| Two factors | `acr_values=aal2` | `strong` |
| A fresh sign-in, before something dangerous | `prompt=login`, or `max_age=300` | `fresh`, `maxAge` |
| No page, only an answer whether there is a session | `prompt=none` | `silent` |

The server does what you ask, and your application checks that it did: look at `acr` and `auth_time`. The libraries do. To demand it for
all people of an application, set the level in the client (*Two factors*), or write it into a [policy](../authorization/policies.md).

### Signing out

Send the browser to `end_session_endpoint` (`signOutURL`). Register a back-channel logout address in the client, so that your application
hears when the session ends elsewhere, for instance because an administrator ended it.

### What the application learns

The scopes `profile`, `email`, `phone`, `groups` (the first 500 by name) and `roles` give the usual claims, from `userinfo`, or in the ID token with `claims_in_id_token`. Attributes that you keep about people reach an application under names of your choice, with the scope
`profile`:

```sh
wardreeve api PATCH /api/v1/applications/docs/clients/CLIENT_ID '{"settings": {"claims": {"department": "department", "https://docs.example.com/site": "site"}, "claims_in_id_token": true}}'
```

`claims_in_access_token` puts them into access tokens too, for programs that decide from the token alone. They are as they were when the token was made. Whoever arranges this needs the right to see people, and the consent page names the attributes.

## Protect an API

```ts
const claims = await wardreeve.verify(token);      // signature, issuer, audience, time; without asking the server
```

A signed token counts until it expires, even if the person was suspended a minute ago. If that is too long: ask
[`check`](../api/README.md#asking-for-a-decision), which knows at once, or give the client opaque tokens and use introspection.

## Choose how people may sign in

Console, *Signing in*, or in a script:

```sh
wardreeve api PATCH tenant '{"settings": {"login": {"mfa": "all", "no_password": true}}}'
```

| Method | On by default | Level |
|---|---|---|
| Passkeys | Yes, always | 2 |
| Passwords | Yes; `no_password` turns them off | 1, or 2 with an authenticator app |
| Authenticator app, recovery codes | Yes | Second factor. Recovery codes have 15 characters; older ones with 10 work until they are replaced |
| Code by mail | No: `email_code` | 1 |
| Code by SMS | No: `sms_code`, and [a gateway](../extending.md) | Second factor of last resort: only for people without a passkey or an app |

A password may be shorter (8 characters instead of 15) where a second factor is asked for. If that factor is removed later, the next sign-in asks for a longer password.

`mfa` says who must have two factors: `admins` (default), `all`, or `optional`. All settings: [what a tenant decides](../security/README.md#what-a-tenant-decides).

**Without a mail server** ([`WARDREEVE_SMTP_URL`](../deployment/configuration.md)) nobody can recover an account alone; administrators get links to pass on. Nor can people change their own address, because it counts only when a link sent there was opened; administrators can.

## Mails

Under *Settings*, *Mails*, or with `PUT /api/v1/mail-texts/{name}`, an organization writes invitations, codes, notices and the rest in its own words: for everybody, or with `?language=fr` for those who read French. Without that, everybody gets ours [in their language](../languages.md). `{organization}`, `{username}`, `{link}` and
others stand for values; the console says which each text can have and needs. Mails are plain text. Addresses of web pages are refused, so that nobody can use the server to lead people to a page of their own.

## Sign in with another provider

Console, *Identity providers*, *Connect provider*: Google, GitHub, Microsoft, Entra ID, Apple, GitLab, Okta and others, any OpenID Connect provider, SAML 2.0 through a bridge, LDAP and Active Directory. The console
asks for what each needs, tells what to do there, and tries the connection before it is saved. [Setting up a provider](providers.md) has the steps, and says honestly which of them
were tried with the real service.

To create and remove accounts automatically, connect [SCIM](../api/README.md#scim).

## Sessions

The account page also lists, under *Applications*, where people can go: clients that are marked as *First-party* and have a *home page* or an address where a sign-in begins. An application only for people with a role is shown only to them. The address is opened as it was registered.

People see and end their own sessions on their [account page](own-pages.md#hosted-pages), or on yours. Administrators:

```sh
wardreeve session list
wardreeve session end ada all          # and all tokens
wardreeve user suspend ada             # and no new ones
```

Signing out leaves access that an application was given for when nobody is there (`offline_access`). Ending a session from a list, a new password, and *End all other sessions* take it back, too.

A session ends after 12 hours without use and after 7 days at most, unless the tenant decides otherwise.

## Programs without people

```sh
curl -u "$CLIENT_ID:$CLIENT_SECRET" https://id.example.com/t/acme/oauth/token \
  -d grant_type=client_credentials -d resource=https://api.example.com
```

Better than a secret: the token that your platform already gives the program (Kubernetes, GitHub Actions, GitLab, SPIFFE), a key of its own,
or a client certificate: [programs without a secret](../integrations/workloads.md). Bind tokens to the program with DPoP or mutual TLS where a stolen one would
hurt. An **API token** (`agt_...`) belongs to a person or service account and is for scripts that manage Wardreeve.

## What can go wrong

| What you see | Why |
|---|---|
| A page of Wardreeve instead of a return to your application, `invalid_request` | The return address is not registered exactly like that. The page says what was sent |
| `invalid_client` | Wrong ID or secret, or the client is disabled |
| `invalid_grant` | The code was used twice or is older than a minute; or a refresh token was used twice, which ends all of its family |
| The library says that the answer does not belong to this sign-in | The cookie of your application was lost: `SameSite=Lax` is right, `Strict` is not |
| Passkeys are not offered | The page is not HTTPS or `localhost`, or the host name differs from the one where they were made |
| `login_required` | You asked with `silent`, and there is no session. Send the person to a normal sign-in |

`wardreeve token inspect < token.txt` explains a token. More in [troubleshooting](../troubleshooting/README.md).

## Limits of the beta

No implicit or hybrid flow, no password grant, no request objects, no pairwise IDs, no attestation of keys, and no hardware key,
phone or commercial identity provider was tried with a real account. The [list](../limitations.md#signing-in) is complete.

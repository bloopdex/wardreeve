# Plan: sign-in that belongs to the application, and a console that people understand

Written on 2026-12-30, before the work, on branch `app-owned-auth`. The baseline is `1.0.0-beta.3`. This is a new
milestone in the stage *Evolution* of the lifecycle in the BloopLab Source of Truth. The decisions are in
[ADR-037](../adr/037-application-owned-sign-in.md) to [ADR-039](../adr/039-names-and-catalogs.md).

The brief names a document `BloopLab-Project-Lifecycle.md`. It does not exist. Section 11 of the Source of Truth
describes the lifecycle, and is what this plan follows.

## What is wrong today, and why

| What people meet | Root cause |
|---|---|
| Signing in to an application leads to pages of Wardreeve, and account management into the management console | ADR-031 decided that credentials are entered on Wardreeve's own pages only. The steps of a sign-in exist as functions that know nothing of browsers (`internal/authn/flow.go`), but only server-rendered pages call them. The account page is a part of the console program |
| After registration or recovery without an application, a person lands in the console | `home()` and `finish()` fall back to `/console/` |
| An application cannot let people change their password or passkeys | Every such endpoint takes only the session cookie of Wardreeve's own site (`browser` in the route table) |
| Passkeys work on Wardreeve's address only | One permitted origin, one relying party ID |
| Connections are edited as JSON | The interface describes no provider, so the console cannot know which fields one needs |
| Permissions, events and roles appear as `tenant:users.read`, `login.` | The names and descriptions exist only in Go tables or nowhere |
| Internal IDs are shown and asked for | Lists return IDs without names; application objects have no names at all in Wardreeve; the console has no component to find something by name |
| Webhook events are typed as prefixes | There is no list of what is emitted; no test delivery, no history, no rotation of the secret |

## What the console shows today (audit)

| Page | IDs or technical text where a person has to read or type |
|---|---|
| People | "ID", attributes as JSON, relationships as tuples, places as `type id`, a user picker that takes typed names |
| Access: roles, assignments | Place typed as `application:ID`, "only those of user ID", permission identifiers as labels, own permissions typed line by line |
| Access: analysis, reviews | Tuples |
| Explorer | Object ID typed, attributes and context as JSON, what-if typed as tuple lines, graph starts from a typed ID |
| Applications | Client IDs as the main column, service account ID, relationships typed by ID, decisions with IDs, "Edit as JSON" |
| Settings | Connections as JSON, events typed as prefixes, audit filter `user:ID`, key IDs, deliveries with target IDs |
| Account | "ID", delegation type and ID typed, request scope typed |
| Overview, developers | Agent client IDs, revision numbers |

## Design

### Two kinds of pages, three ways to sign in

- **Management console** (`/console/`): for administrators of the identity system. Nobody else is sent there.
- **A — the application's own pages.** The application draws every page. Its server talks to `POST /api/v1/login…`
  and gets an authorization code, which it redeems with PKCE at the token endpoint as before.
- **B — hosted pages.** `/login`, `/signup`, `/recover` as today, and a new `/account/`, apart from the console, with
  the brand of the tenant. Optional.
- **C — the libraries** hold the steps of A in Go, TypeScript, Python and Java, and a small module for passkeys in
  the browser. They draw nothing.

### Interface for A

| Endpoint | Does |
|---|---|
| `POST /api/v1/login` | Begins a sign-in, or a step-up of an existing session |
| `POST /api/v1/login/step` | Says what comes next |
| `POST /api/v1/login/prepare` | What a method needs first: passkey options, key of an authenticator app, a code by mail or SMS, the address of a provider |
| `POST /api/v1/login/answer` | The answer to a method. Ends with an authorization code |
| `POST /api/v1/login/register`, `/recover`, `/link` | Registration, recovery, and links in mail |
| `POST /api/v1/login/end` | Ends a session that this client began |
| `me/password`, `me/passkeys`, `me/totp`, `me/recovery-codes`, `me/email`, `me/identities` | Existing. They now take an access token with the scope `account.manage` too |

### Rules that keep it safe

1. Only a confidential client that the tenant marked as its own (`trusted`) can have the scope `login`, and only an
   owner can give it, change such a client, or make a new secret for it. Browser code never calls these endpoints.
2. The password passes through the application's server and is never stored there. This is a real cost compared with
   hosted pages, and the documentation says so. Third parties use B.
3. A sign-in is bound to the client that began it. Steps, throttles, risk rules, second factors and password rules
   are the same code as for the hosted pages.
4. What the application gets at the end is a code bound to PKCE, a nonce and the client's own authentication.
5. Passkeys: the origin of the application's pages has to be registered, and an answer made on another origin is
   refused. The relying party ID stays Wardreeve's host, or a parent domain that the tenant chooses.
6. Providers still answer to Wardreeve's callback address. The answer is passed on only to an address registered for
   the client, and counts only together with the sign-in that the application's own cookie holds.
7. `account.manage` works for one hour after a sign-in and needs the second factor if the account has one.

### Console

Shared components first (searchable selector, forms, tables), then each page. The server names things: a catalog of
providers, permissions and events, names of application objects, and names beside every ID in lists.

## Changes

| Area | Change | Compatibility |
|---|---|---|
| Database | Migration 005: names of application objects; what webhooks were sent stays in the outbox | Adds a table and columns |
| Client settings | `login_origins`, `link_uri`; scopes `login`, `account.manage` | Additions |
| Tenant settings | `login.application`, `login.passkey_domain` | Additions; the defaults behave as before |
| Interface | The endpoints above; catalogs; webhook test, history, retry, rotation; object names; test of a connection before saving | Additions |
| `/console/#account` | Moves to `/account/` and is forwarded | Old links work |
| Libraries | Additions; `accountURL` leads to `/account/` | Nothing removed |

## Tests

Go tests for every rule above, contract cases for all four libraries, component tests of the console, one test that
fails if an ID is visible in the console, and Fieldnote in a real browser with a virtual authenticator.

## Risks

| Risk | Answer |
|---|---|
| An application with the scope `login` is broken into and collects passwords | Owner-only scope, trusted confidential clients, documented; passkeys stay safe, because their answers are bound to the origin |
| An application lies about the browser's address and escapes the limits | Limits per account do not depend on it; the client is named in the audit log |
| Changing the relying party ID makes passkeys useless | Refused while the tenant has passkeys |
| The console changes everywhere at once | The interface stays compatible; existing tests stay |

## Stages

2 authentication · 3 components · 4 management pages · 5 review of every page · 6 Fieldnote and regression ·
7 documentation. There is no release in this plan: publishing needs the owner's word.

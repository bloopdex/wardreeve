# Security architecture

What protects what, and what a tenant or an operator decides. Threats with their tests are in the
[threat model](threat-model.md); what is not protected is in [limitations](../limitations.md). No external
party has examined this product ([policy](../../SECURITY.md)).

## Who may do what where

| Boundary | What crosses it |
|---|---|
| Browser → Wardreeve | Passwords, passkey answers, cookies. TLS ends at your proxy; Wardreeve believes only the proxies you name |
| Application → Wardreeve | Its own credential, and the tokens of people. It is trusted for the attributes it sends, for its own objects only |
| Wardreeve → PostgreSQL | Everything, encrypted where it is a secret. The server's role cannot change tables, turn off row-level security, edit the audit log or delete from its last year |
| Agent → Wardreeve | A client of its own with the scope `authz.sync`, for one application. The agent gets relationships and policies, and no secrets |
| Tenant → outside | Addresses that its administrators chose, through one [guarded client](#outgoing-requests) |
| Bridge → Wardreeve | An ordinary client, in a [program of its own](../adr/019-saml-in-a-separate-program.md), because XML signatures are the part most often broken |

## Principles

1. **When in doubt, no.** An error, a timeout, a limit or missing data never becomes access.
2. **One transaction.** A change, its audit event and its effect on sessions and rights commit together.
3. **One-time means once.** Every value that may be used once is used up by one conditional statement in the
   database, not by reading first and writing later.
4. **A tenant is an attacker of the others.** Its administrators can configure addresses, policies and
   providers; none of it may reach another tenant or the inside of the network.
5. **The server is not the owner of its database.** A flaw in a query meets row-level security as a second barrier.

## Signing in

| Method | Counts as | Notes |
|---|---|---|
| Passkey with verification by the device | Level 2 | WebAuthn. Bound to the host name, so it cannot be phished |
| Passkey or security key without verification | Second factor | |
| Password | Level 1 | Argon2id; refused if common, short, or similar to the name, and, [if the operator wants](../deployment/configuration.md), if known from a break-in |
| Authenticator app (TOTP) | Second factor | Each code once |
| Recovery code | Second factor | Ten; each once; stored as hashes |
| Code by email | Level 1 | Off by default |
| Code by SMS | Second factor | Off by default; only for people without a better one |
| Another provider, LDAP | Level 1; level 2 if the provider says so and the connection trusts it | Found by issuer and subject, never by email address |

- The answer and its duration are the same for known and unknown names. Where a tenant uses LDAP, a refusal comes on the next full second,
  because the directory needs its own time.
- Wrong attempts are counted before the secret is checked, so parallel guesses count too: 5 free ones, then a
  pause that doubles up to 15 minutes, and at 100 a day. A browser that the person has used before has its own count, so
  a stranger cannot lock them out. Addresses have their own count.
- A password that was short because there was a second factor has to be replaced once it is alone.
- A provider that is switched off or removed lets nobody in, also not in a sign-in that is under way. [Ending what came from it](../authentication/providers.md#when-a-provider-was-taken-over) is one more step.
- Adding or removing a method, a new password and API tokens need a sign-in as strong as the
  account allows. The person gets a message.
- Imported hashes (Argon2id, bcrypt, scrypt, PBKDF2) are replaced by Argon2id at the first sign-in. One may take at most 128 MiB and a bounded time; memory for hashing is shared out by size.
- A registration becomes an account when its password is typed in the browser that opened the link from the mail: neither the address nor the link alone is enough.
- When a passkey was removed, the pages tell the browser, so that it stops offering it. Not every browser listens.
- Recovery by mail replaces the password only. If the account has a second factor, it is still needed.
- An account that has a second factor always needs it. So does everybody who administers something, unless the tenant
  says otherwise.
- The risk score uses what Wardreeve has seen itself: a new browser (35), a new network (20), more than five wrong
  attempts (30). If the tenant wants, someone without a second factor confirms with a code by mail from 50, and is
  refused from 80. It never waives anything.

## Sessions and tokens

- A session is a row in the database; the cookie holds a random value, `__Host-`, `HttpOnly`, `Secure`,
  `SameSite=Lax`. Each sign-in and step-up makes a new one. It ends after 12 hours without use and 7 days at most, by default.
- Ending a session ends the tokens that came from it, and tells the applications by back-channel logout; so does its end for lack of use. [Who learns of it when](../adr/033-ends-reach-everybody.md). Suspending a person
  ends everything of theirs in the same transaction. Access for when nobody is there survives signing out, and nothing else: not the end of a session from a list, not a new password.
- **Authorization codes** live 60 seconds, once, bound to client, redirect address, PKCE challenge and tenant. A second
  use revokes what the first one got.
- **Access tokens** live 5 minutes by default, for one audience; signed (`at+jwt`) or opaque. `check`, introspection and Wardreeve itself refuse them in the next
  request after the session ended; an application that only checks the signature accepts a signed one until its end. Use opaque tokens or `check` where that is too long.
- **Refresh tokens** change with every use; using an old one ends the whole family.
- Tokens can be bound to a key of the client, by DPoP or a client certificate, and a client can require it.
- **API tokens** have a scope and an end, at most a year. An administrator's token cannot do more than its scope.

All of them, and links, are random values of 256 bits, stored only as SHA-256 hashes. Recovery codes are shorter, 74 bits (50 until 1.0.0-beta.5), and
stored as Argon2id hashes.

## Forms and browsers

- Requests from other sites that change something are refused by `Origin` and `Sec-Fetch-Site`; the console's API calls need a
  header that other sites cannot send.
- `Content-Security-Policy: default-src 'none'; script-src 'self'; font-src 'self'`, no inline code, no framing. A tenant can choose a colour and
  upload a logo, PNG or JPEG, never markup or an address to load from.
- Redirect addresses are compared exactly; only the port of `127.0.0.1` and `[::1]` may differ.

## Tenants

The tenant of a request comes from its address, or from the authenticated caller. Every key, unique constraint and
foreign key contains it; a test reads the source for queries that forget it; and PostgreSQL's row-level security, forced,
shows nothing without it. Each tenant has its own issuer and signing keys, so tokens of one mean nothing to another.
One tenant can take at most seven of eight of the connections to the database, and an operator can [limit](../administration/operations.md#limits-of-a-tenant) what it asks and keeps.
Tenants that share a host name also share a browser origin: give tenants that do not trust each other their own host names.

## Outgoing requests

All requests to addresses that a tenant can choose go through one client: only HTTPS, the address checked after name
resolution, no private or local networks, no redirects, 1 MiB, 10 seconds. An operator can open single private networks
with `WARDREEVE_OUTBOUND_ALLOW`, for all tenants.

## Secrets at rest

The master key is outside the database. From it a key is derived per tenant and purpose, and signing keys, TOTP secrets,
webhook secrets and passwords of connections are encrypted with AES-256-GCM, bound to their record: a value copied
to another row cannot be decrypted. A copy of the database alone gives no password, token or key; what it does
give is personal data. That is why `wardreeve backup` encrypts the whole file, with a key derived from the master key: whoever has both has
everything, so [keep them apart](../administration/operations.md#backup).

- Several master keys can be given; `wardreeve rekey` moves everything to the first.
- Signing keys change every 90 days, are published a day before use and verify for 7 more days. A leaked one can be
  withdrawn at once.

## Audit

Every security-relevant change writes an event in its own transaction. The server's database role can add events but
not change them, nor delete any of the last year; older ones only if the tenant has [said so](../adr/051-keeping-the-audit-log.md). Events hold IDs; names, addresses and IPs are apart and are erased with the person.
Each minute new events are sealed into a chain of hashes. Someone with full rights on the database could rewrite the chain,
which a **checkpoint** kept elsewhere reveals: `wardreeve api GET /api/v1/audit/checkpoint`, then `wardreeve audit verify SLUG
--checkpoint FILE`. Tamper-evident, not immutable.

## What a tenant decides

In the console under *Sign-in rules* and *Settings*, or `PATCH /api/v1/tenant`:

| Setting | Default | Meaning |
|---|---|---|
| `login.mfa` | `admins` | Who must have a second factor: whoever administers something (`admins`), everybody (`all`), or nobody (`optional`). It is asked at the next sign-in; *Sign out everybody* makes that now |
| `login.no_password` | `false` | Passwords cannot be used |
| `login.email_code`, `login.sms_code`, `login.sign_up` | `false` | Sign-in by mail; SMS as a second factor; registration by anybody |
| `login.application` | | The application whose [own pages](../authentication/own-pages.md) people arrive at who come from nowhere, such as those who were invited |
| `login.passkey_domain` | the server's host | A domain above it, so that passkeys work on the pages of applications too. Cannot be changed while there are passkeys |
| `login.risk` | `""` | `step_up`: confirm by mail at 50. `block`: also refuse at 80. Empty: only record the score |
| `password.min_length` | 15; 8 with a required second factor | |
| `password.max_age_days` | 0 | Forced change; NIST advises against it |
| `password.blocked` | | Words that may not occur, such as the name of the company |
| `session.idle_minutes`, `max_hours`, `max_concurrent` | 720, 168, no limit | |
| `decisions.log_permits`, `log_inputs` | `false` | Refusals are always logged. Inputs can hold personal data; they are needed for `impact` |
| `decisions.retention_days` | 30 | |
| `governance.stale_days` | 90 | When unused access is reported |
| `administration.networks` | from anywhere | Addresses and ranges from which the organization can be managed. Whoever sets it has to be inside |
| `lifecycle.suspend_inactive_days` | 0 (never) | Accounts of people that were not used for so long are suspended, a week after a warning |
| `lifecycle.self_delete` | `false` | People can delete their own account |
| `audit.personal_days` | 0 (as long as the person) | After this time names, addresses and IPs are erased from audit records |
| `audit.keep_days` | 0 (for ever) | After this time events leave the audit log. At least 365 |

Per client: second factor (`min_aal`), bound tokens, opaque tokens, pushed requests, lifetimes. Per role: whether it can be
requested, by how many approvals, for how long, and as an emergency.

## What the operator decides

The master key and its safe copy; TLS; the list of trusted proxies; private networks that may be called; who can run
`wardreeve` on the server, because whoever can has every right. The [checklist](../administration/operations.md#before-going-live) names each.

## How security is worked on

- Before each release: every test in [testing](../testing.md), the conformance suite, `govulncheck`, fuzzing; each month a day of fuzzing for every parser.
- Dependencies are pinned, the build uses no network code from npm, and releases come with checksums, an SBOM and
  a signed statement of how they were built.
- A defect gets a regression test, an entry in the changelog and, if it could be used by others, an advisory. [Step by step, with a rehearsal](incident-response.md).

# Initial threat model

- Status: Phase 0 draft of a design. No control below exists yet; each names the requirement that must implement and test it.
- Real cases and links for every class: [R3 §13](research/notes/R3-standards-security.md) and [R5 §2.7, §4.5](research/notes/R5-storage-distributed.md).

## Assets, most valuable first

1. Tenant signing keys and the wrapping key: with them, anyone can be anyone.
2. Administrator accounts and the policies they publish.
3. The correctness of decisions and of tenant separation.
4. Credentials, sessions and tokens.
5. The audit trail.
6. Personal data.

## Trust boundaries

```
 INTERNET                    │ B1            AEGIS PROCESS             │ B3
 browser, attacker, bots ────┼─► sign-in, OIDC  ─┐                     │
 applications (clients) ─────┼─► decision API   ─┼─► tenant context ───┼─► PostgreSQL
 tenant administrators ──────┼─► admin API      ─┘   B2: every tenant  │    (row security as
                             │                       is hostile to     │     second barrier)
 upstream provider, ◄────────┼── guarded client      every other       │
 webhooks, JWKS        B4    │                                         │ B5
                             │                      wrapping key ◄─────┼── operator, host, backups
```

| Boundary | Not trusted |
|---|---|
| B1 network | Every request, header and forwarded address |
| B2 between tenants | A tenant administrator is an attacker as far as other tenants are concerned |
| B3 database | A leaked dump must not reveal passwords, tokens or keys |
| B4 outgoing | URLs chosen by tenants; tokens and claims from other providers |
| B5 operator | Trusted to run the system. **Not** defended against, except that exported checkpoints reveal audit rewriting |

## Assumptions

- TLS is terminated correctly, by Aegis or by a listed proxy.
- The operating system, PostgreSQL superuser and wrapping-key holder are trusted.
- Client applications protect their keys and **enforce the decisions they receive**.
- Attributes sent by an authenticated client are true. A lying client can only harm its own application.
- Time is synchronized within 60 seconds.

## Attack surface

| Surface | Reachable by | Main risk | Release |
|---|---|---|---|
| Sign-in, registration, recovery | Anyone | Account takeover, resource exhaustion | 1.0 |
| Authorize, token, sign-out | Anyone | Code and token theft | 1.0 |
| Introspection, revocation, decision API | Clients | Disclosure, tenant escape | 1.0 |
| Management API, administration pages, CLI | Administrators | Escalation, tenant escape | 1.0 |
| Policy and schema editor | Administrators | Resource exhaustion, wrong rules | 1.0 |
| Upstream callback, outgoing calls | Outside providers | Forged identity, SSRF | 1.0 |
| Database, backups, wrapping key | Operator | Total loss | 1.0 |
| Build and dependencies | Maintainers of others | Malicious code | 1.0 |
| Bundles for remote evaluators | Network | Stale or forged policy | 2.0 |
| SCIM, SAML bridge, device flow | Outside | Each has its own threat review before it is built | later |

## Threats and controls

### Authentication

| # | Threat | Control | Req. |
|---|---|---|---|
| T1 | Credential stuffing, brute force, parallel guessing | Atomic counters per account and authenticator, growing delay, blocklist, passkeys | AN-02, AN-03 |
| T2 | Lockout used against a victim | Delay instead of permanent lock; passkey path unaffected | AN-03 |
| T3 | Memory exhaustion through hashing | Limit on simultaneous hashes, queue, 503 | AN-01 |
| T4 | Recovery or enrollment on a half-finished sign-in | Separate types; highest level required; notification | AN-06, AN-07 |
| T5 | OTP or recovery code replay | One conditional update per use | AN-05, AN-06 |
| T6 | Session fixation or theft | New ID at sign-in, `__Host-` cookie, short administrator sessions | SE-01 |
| T7 | CSRF, clickjacking on sign-in and consent | Token, SameSite, `frame-ancestors 'none'`, 303 redirects | OA-10, AD-02 |
| T8 | Account discovery | Same answer and similar time for known and unknown | AN-03 |

### OAuth, tokens and federation

| # | Threat | Control | Req. |
|---|---|---|---|
| T9 | Redirect manipulation | Exact match | OA-02 |
| T10 | Code interception, PKCE downgrade | PKCE for all, refused before a code exists | OA-01 |
| T11 | Same code or refresh token used twice at once | One conditional update; reuse revokes the family. Library sample storage failed this test (EXP-08) | OA-03, OA-04 |
| T12 | One token kind or tenant accepted as another | Separate `typ`, audience, issuer and key per tenant; one algorithm per key | OA-06, TN-04 |
| T13 | Mix-up between servers | `iss` in every response | OA-07 |
| T14 | Client assertion replay or wrong audience | Issuer-only audience, single-use ID | OA-05 |
| T15 | Takeover through an unverified email from another provider | Key by issuer and subject; no automatic linking | AN-10 |
| T16 | SSRF through configured URLs | One guarded client | OA-08 |
| T17 | Consent phishing | Client and tenant shown; no open registration | OA-10, OA-17 |

### Authorization

| # | Threat | Control | Req. |
|---|---|---|---|
| T18 | A failing denial rule disappears and access is granted | Strict combiner, schema checks. Reproduced with Cedar and OPA (EXP-01) | AZ-02 |
| T19 | Stale access after removal | One transaction, primary database, no decision cache, revision token | AZ-03, DA-02 |
| T20 | Timeout or limit read as "no relation found" | Incomplete slice is indeterminate | AZ-02, AZ-05 |
| T21 | Malformed policy, or policy built from user input | Typed publication, no string building, size limits; parser fuzzing | AZ-06 |
| T22 | Expensive relationships or policies | Depth, node and time limits, per-tenant rate limit | AZ-05 |
| T23 | List shows more than check allows | Every listed item is checked | AZ-11 |
| T24 | Delegating more than one holds | Delegator checked at decision time | AZ-13, AD-01 |
| T25 | Explanation reveals confidential facts | Separate permission; reason codes only by default | AZ-08 |
| T26 | Two valid changes jointly break a rule (last administrator) | Serializable transaction. Reproduced at default isolation (EXP-03) | AD-01, AZ-15 |

### Tenants

| # | Threat | Control | Req. |
|---|---|---|---|
| T27 | Lookup or uniqueness check without the tenant | Composite keys, tenant-required functions, two-tenant test per endpoint, row-level security | TN-01, 02, 03 |
| T28 | Tenant taken from a header | URL or authenticated caller only | TN-04 |
| T29 | One tenant's token used in another | Own issuer and keys | TN-04 |
| T30 | One tenant starves the others | Rate, size and hash limits per tenant | AZ-05, AN-01 |
| T31 | Script on the shared origin | No tenant HTML or scripts; strict CSP | AD-02 |

### Platform

| # | Threat | Control | Req. |
|---|---|---|---|
| T32 | Signing key stolen | Wrapped keys, automatic rotation, practised emergency rotation | KY-01 |
| T33 | Backup stolen | Wrapping key kept apart; tokens stored as hashes | OP-02 |
| T34 | Audit records changed or deleted | Insert-only role, chain, exported checkpoint | AU-01, AU-02 |
| T35 | Administrator account taken over | Passkey required, short session, alert on new identity provider or administrator | AD-01 |
| T36 | Malicious dependency or build step | Few dependencies, pinned versions, no npm in the product, signed releases, SBOM | OP-05 |
| T37 | Secrets in logs or diagnostics | Redaction, tested over the full suite | OP-04 |
| T38 | Forged `Host` in reset links | Configured public address | OP-03 |
| T39 | Restore revives revoked access or repeats revisions | New epoch; sessions and refresh tokens invalidated on restore | OP-02, DA-02 |

## Cryptographic requirements

| Use | Requirement |
|---|---|
| Passwords | Argon2id, default 64 MiB, t=3, p=1 where memory allows; never below 19 MiB, t=2, p=1. Optional HMAC with a key outside the database |
| Signatures | ES256 by default, RS256 available for clients that need it. One algorithm per key. `none` and symmetric signatures refused |
| Random values | 256 bits from the operating system |
| Stored tokens, codes, recovery codes | Hash only. SHA-256 suffices because the values are random |
| Data at rest (TOTP secrets, private keys) | AES-256-GCM with a data key wrapped by an outside key; tenant and record ID bound in |
| Rotation | Signing keys every 90 days by default, always overlapping |
| Post-quantum | Not now. Algorithm and key-size fields must not assume today's sizes |

## Token requirements

1. Codes: 60 s, one use, bound to client, redirect, challenge and tenant.
2. Access tokens: 5 min default, 15 min maximum, one audience.
3. Refresh tokens: rotated for public clients, family revoked on reuse, idle and absolute expiry.
4. ID tokens are never accepted as access tokens.
5. Every issuing path checks that user, client, provider and tenant are active.
6. Revocation delay is stated for each way of validating (NF-10).

## Operational requirements

1. Refuse to start with a missing wrapping key, an unset public address, an owner database role at run time, or an old database version.
2. No default password. The first administrator is created with a one-time command on the server.
3. PostgreSQL minor updates promptly: row-level security had five published flaws from 2024 to 2026.
4. Restore, emergency key rotation and administrator recovery are rehearsed before 1.0.
5. Private vulnerability reporting and an advisory process exist before the first public release.

## Validation strategy

| Layer | What | When |
|---|---|---|
| Unit, fuzz | Parsers, redirect matching, token validation | Every build |
| Property-based | Optimized against naive evaluator; list against check; five model properties | Every build |
| Concurrency | Codes, tokens, counters, last administrator, with a real PostgreSQL | Every build |
| Two tenants | Every endpoint, wrong tenant and no tenant | Every build |
| Fault injection | Stop at each step of a change and of a check | Every build |
| OpenID conformance suite | Basic, Config, sign-out profiles | Nightly from Phase 3 |
| Dependency and code scanning | govulncheck, CodeQL | Every build |
| Threat review | Each new endpoint or protocol updates this file | Every phase |
| **Outside review** | Penetration test by someone who did not write it | **Before 1.0. Not optional** |

## Remaining risks

- The operator and the database superuser can read and change everything except already exported checkpoints.
- Self-contained access tokens work until they expire.
- Aegis cannot see whether an application enforces a decision or an obligation.
- One maintainer means one person writes and reviews most security code. The outside review reduces this; it does not remove it.

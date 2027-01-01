# Research

Read on 2026-12-31 and 2027-01-01. What is here decided something; the basis from before is in the [notes of phase 0](../research/notes/R2-authorization-engines.md).

## Defects of others, and whether we have them

Products that do what Wardreeve does publish their mistakes. Each was turned into a question to our own code.

| Theirs | The mistake behind it | Here |
|---|---|---|
| Keycloak, CVE-2026-3009 and CVE-2026-1486 | A provider or grant that was switched off went on working | **Partly the same.** A sign-in that had begun through a provider could finish after it was switched off. Fixed ([AUG-01](AUTHENTICATION-SECURITY-GAP-REGISTER.md)) |
| Keycloak, CVE-2026-2603 | Answer of a broker accepted without all checks | No. Signature, audience, issuer and time are checked for each connection (`TestFederation`) |
| OpenFGA, CVE-2026-33729, 48096, 34972, 24851 | Cached answers mixed up between questions; conditions and wildcards combined wrongly | No cache of decisions. Wildcards and conditions are compared with a naive evaluator on random worlds (`TestDatabaseAgreesWithReference`) |
| SpiceDB, [GHSA-4342-4fvm-jj66](https://github.com/authzed/spicedb/security/advisories), GHSA-6qhq-x5q6-h5cm, GHSA-4vrg-r928-h5vv, GHSA-w278-32qg-48q5 | Exclusion and intersection over several paths; limits that hide a denial | Relations only add up; a limit that is reached refuses (`TestLimitsAndFailuresRefuse`) |
| Cedar, [GHSA-c33x-vcv4-vg3g](https://github.com/cedar-policy/cedar/security/advisories), GHSA-m84h-6f26-p3p7 | Rare errors in comparing or printing expressions | We use the Go implementation, compile the text that was reviewed, and never print it back to decide |
| authentik, CVE-2026-57580 | A step of a sign-in could be left out | Steps are derived from the state each time, not followed (`TestStepsOutOfOrder`) |

## Standards

| Source | What it changed |
|---|---|
| [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/) (final, 2025) | Recovery codes of 64 bits, a notice when they are replaced, no short password alone. The whole comparison, with what differs: [conformance](../security/conformance.md#nist-sp-800-63b-4) |
| [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) and the [draft that extends it](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics-update-03) | Nothing to change: one audience for client assertions, return addresses for each connection, agreement each time for clients that nobody registered, `state` bound to the browser in all six libraries |
| [AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html) (final, January 2026) | Supported already. Drafts for obligations and for asking for approvals exist; ours have the same parts under other names. Too early to follow |
| OWASP: broken object and function level authorization | The catalogue of [attacks](ATTACK-SCENARIO-CATALOG.md) |

## Engines compared again

| | Strong in | Why it was not taken |
|---|---|---|
| **Cedar** (in use) | Typed, always ends, can be analysed; forbid beats permit | – |
| OPA, Rego | Any rule over any data; large ecosystem | No types for the model, a rule can be undefined without anybody noticing, and no answer to who-can-do-what. Nobody asked for what it can do more |
| Casbin | Small, in many languages | A matcher in text, without types; the order of policies can matter; each library decides for itself |
| OpenFGA, SpiceDB | Relationships at a size far beyond one PostgreSQL; consistency by tokens | A second database to keep in step with accounts. The moment a person is suspended would no longer be the moment they lose access. Conditions are weaker than Cedar's |
| Zanzibar itself | Worldwide, with bounded staleness | Solves distance and size that our limits exclude: one writable region |

**What would change the answer:** more than about fifty million relationships in an organization, or decisions needed on several continents while the connection between them is down. Neither is claimed today.

## What people ask for

In issues and comparisons of identity products the same wishes come up: approvals in the application and not only for administrators; owners who decide instead of a central team; finding what is not used; rules over amounts and times; masking that does not have to be written again for each application.
The first five batches are these.

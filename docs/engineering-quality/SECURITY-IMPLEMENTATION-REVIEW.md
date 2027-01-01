# Security of the implementation

How the code keeps what the [threat model](../security/threat-model.md) promises. By its authors: this is no examination by others, and replaces none. Findings have the numbers of the [audit](CODE-QUALITY-AUDIT.md).

**Findings of high or critical weight are not listed in public documents before a version corrects them**, by the [incident policy](../security/incident-response.md). That this page names none says nothing either way.

## What was looked at, and what came of it

| Subject | How | Result |
|---|---|---|
| Passwords, recovery codes, links, codes by mail | Read; each thing that may be used once, used twice at the same moment | Once. Attempts for unknown names told who exists (AU-3): corrected |
| Passkeys and apps | Read; the last way to sign in removed twice at the same time | AU-8: corrected, with a lock on the person |
| Sessions | What ends them, and what ends with them | One place. A sign-in that is under way when access ends is refused |
| Codes, refresh tokens, devices, pushed requests | Read; redeemed in parallel; the database gone before each query | One token for each. AU-5, AU-7 corrected |
| PKCE, redirect addresses, DPoP, certificates | Read against the standards, and the suite of the OpenID Foundation in the pipeline | As described in [conformance](../security/conformance.md) |
| Other providers | `state`, `nonce`, the right provider's answer, joining accounts by address | Hold. Freshness did not (AU-2): corrected, also through the SAML bridge |
| Directories (LDAP) | What an administrator of one organization can send into the library | AU-1: corrected. Names of attributes are bounded, as filters were |
| SAML bridge | One use of an assertion, request IDs, encryption, `prompt=login` | Holds |
| Calls to chosen addresses | One guarded client; redirects; addresses that resolve to inside | Holds |
| Keys | Withdrawn, retired, unknown; another organization's | Hold. The reason is told apart now: *wrong* and *gone* (AU-6) |
| Who may do what in the API | Each route names a right or the program does not build it; two organizations, every route | `TestEveryRouteHasAPermission`, `TestTwoTenants` |
| An error is no answer | The database gone before each query, for tokens, sign-in, requests, decisions | DB-16: 20 places answered *no* or *invalid* instead of *ask again*. None said *yes* |
| Secrets | In logs, metrics, addresses, answers, the browser's storage | None found |
| Tokens in libraries | Redirects, addresses in paths, keys that are unknown, a server that says nothing | CL-4 to CL-8 corrected |
| Pages and console | Content policy, trusted types, text of people in mails and pages | Holds |

## Kinds of mistakes, and what now notices them

| Kind | Before | Now |
|---|---|---|
| An error is taken for a *no* | A test for decisions only | `TestABrokenDatabaseRefusesNobody`, `TestABrokenDatabaseRefusesNoToken`, `TestEveryQueryForTokensMayBeTheLast` break every query in turn, and the kit no longer leaves one out |
| `err == x` | Eyes | `TestErrorsAreNotCompared` |
| Something from outside without a limit | A list in the threat model | The same, one entry longer. **No tool finds this**; the next one will be found by reading |
| A time is *now* because nobody asked when | Eyes | `TestSignedInLongAgo` |

## What remains

- Limits that [were known](../security-evolution/DEFERRED-SECURITY-FINDINGS.md) are as they were.
- A provider that says nothing about `auth_time`, such as GitHub, cannot be held to a fresh sign-in ([which](../authentication/providers.md#signing-in-again)).
- No person outside the project has examined any of this ([ADR-025](../adr/025-beta-until-examined.md)).

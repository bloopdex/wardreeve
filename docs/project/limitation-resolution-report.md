# What became of the limitations

As of 1.0.0-beta.3. The numbers are those of the [plan](limitation-resolution-plan.md), which says what each limitation cost and what was turned down. What is left is in the
[limitations](../limitations.md).

| Outcome | How many | Which |
|---|---|---|
| **Solved**, with a test that fails without the change | 18 | L9, L11, L16, L17, L23, L26, L28, L29, L31, L37, L38, L41, L44–L49 |
| **Solved in part** | 5 | L5, L7, L33, L36, L39 |
| **Blocked:** needs accounts, devices or people from outside | 5 | L1, L2, L3, L4, L6 |
| **Needs a decision of the owner** | 1 | L27 |
| **Kept on purpose**, because changing it would be the greater risk or nobody needs it | 20 | L8, L10, L12–L15, L18–L22, L24, L25, L30, L32, L34, L35, L40, L42, L43 |

## Solved

| # | Now | Evidence |
|---|---|---|
| L9 | An agent refers the tokens of an ended session to the server, which refuses them. Connected agents hear of it in less than a second | `TestAgentAndEndedSessions`, `TestReplicaFollows` |
| L11 | An agent can answer over HTTPS, and picks up a renewed certificate by itself | `TestAgentHTTPS` |
| L16 | Attributes need `tenant:users.attributes`, in the API, the console and SCIM | `TestAttributesNeedTheirOwnPermission` |
| L17 | Nobody who wrote a part of a version can approve it | `TestPolicyLifecycle` |
| L23 | Where a tenant uses LDAP, every wrong password is answered on a full second. A directory slower than that still shows whole seconds; this rest stays in the list | `TestRefusalsTakeEquallyLong` |
| L26 | A session that ends unused ends its refresh tokens and tells the applications, within a minute | `TestIdleSession` |
| L28 | A username or a confirmed address is enough to delegate. There is no search | `TestDelegateByName` |
| L29 | A tenant holds at most seven of eight connections of a server. The operator can limit requests, people, applications and relationships | `TestOneTenantLeavesRoom`, `TestNoisyTenant`, `TestTenantLimits` |
| L31 | Logos are uploaded and kept here; the sign-in page loads nothing from elsewhere | `TestLogo`, `TestLogoUpload` |
| L37 | Bridges share their memory in PostgreSQL. If it does not answer, nobody signs in through SAML | `TestSeveralBridges`, `TestStoreAddress` |
| L38 | `WARDREEVE_OUTBOUND_CA` | `TestPrivateAuthorityAndTrace` |
| L41 | Backups are encrypted, checked and rotated by one command. Recovery to a moment is a guide that a test carries out | `TestBackupAndRestore`, `TestFileFormatIsFrozen`, `FuzzOpenFile`, `TestPointInTime` |
| L44 | People can remove their passkeys. This was a security defect in both published versions: [GHSA-r9vr-5f3g-hjmf](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-r9vr-5f3g-hjmf) | `TestRemovePasskey` fails against beta.2; `TestKeyID` |
| L45 | An application can begin with the registration, and people come back to it | `TestArrivalFromAnApplication` |
| L46 | The scope `account` shows people their own things inside an application | `TestArrivalFromAnApplication`, `TestOwnAccount` |
| L47 | More scopes never mean less | `TestMoreScopesNeverMeanLess` |
| L48 | The first start in development works with a database of one's own | `TestMigrateGrantsInDevelopment` |
| L49 | A policy that permits everybody is marked in the console and by `wardreeve policy test`; the starting policy is tried with strangers | `TestStarterLetsNoStrangerIn`, `TestWhatIsMissingRefuses` |

## Solved in part

| # | Now | What is left, and for whom |
|---|---|---|
| L5 | A [whole application](../testing/local-full-stack-environment.md) runs on it, with registration, passkeys, roles and policies, tried in a real browser. Building it found L44 to L48. Load is measured on Linux too | A month with real people: the owner chooses an application |
| L7 | The packages are complete and signed by the pipeline, which publishes them and installs them again from the registry ([maintenance](../maintenance.md)). State of each: [release record](HANDOFF.md#release-record) | Accounts of the owner |
| L33 | Patroni promoted a standby by itself after 26 seconds, with no confirmed change lost and no wrong answer (`TestPatroni`, `TestFailover`) | It stays the single point, for half a minute. The operator sets it up |
| L36 | `wardreeve restored` ends sessions, tokens, links, API tokens and recovery codes, and says what else is as it was, until an administrator confirms (`TestRestored`) | Which roles and suspensions were changed after the backup, only an audit log kept elsewhere knows |
| L39 | The caller's trace is in the logs and goes on with the requests that Wardreeve makes for it (`TestTrace`, `TestPrivateAuthorityAndTrace`) | Spans: left out, [ADR-035](../adr/035-what-was-examined-and-left-out.md) |

## Blocked

Nothing here can be done by writing code. What was done instead makes the day shorter on which somebody can.

| # | Exactly what is missing | Prepared |
|---|---|---|
| L1 | Somebody from outside with experience in breaking identity systems; money or a volunteer | [Where to begin](security-readiness.md#where-an-examiner-should-begin), threats with their tests, private reporting, a [rehearsed](../security/incident-response.md#rehearsal) answer to reports, a day of fuzzing per parser each month |
| L2 | Accounts at Entra ID, Okta, Google and GitHub; an Active Directory; a SCIM client of another vendor. Asked on 30 December 2026: there are none | Stand-ins written from their documentation |
| L3 | A phone and hardware keys, with somebody who touches them | [What to try](../testing/passkey-testing.md), with a real browser and its virtual authenticator in the tests |
| L4 | An account at a provider of PostgreSQL 18 | Two roles, no extension |
| L6 | A lawyer's search for the name | [What a search on the web found](renaming-decision.md): nothing in the way |

## Needs a decision

| # | Question | What depends on it |
|---|---|---|
| L27 | Should pages and mail speak other languages, and who keeps the translations right? | A wrong word in a security message does harm. One language that is right was kept |

## Kept on purpose

The reasons are in the plan, and with the condition for looking again in [ADR-033](../adr/033-ends-reach-everybody.md) (L8), [ADR-026](../adr/026-exact-schema-version.md) (L35) and
[ADR-035](../adr/035-what-was-examined-and-left-out.md) (the others). New for L35: tests that an old server refuses new tables, that a migration gives up instead of making everybody wait, and that one
killed in the middle changes nothing (`TestUpgrade`).

## What the work found besides

- **The advisory (L44).** Tests removed passkeys by an ID that they knew, not by the one in the list. The rule is now: a test uses what the previous answer gave it.
- `wardreeve tenant limits` without options removed all limits in an early form, never released. Without options it shows them.
- The share per tenant shortens the queue under too much load: refusals come after three seconds instead of six, and fewer of the waiting are answered. In ordinary use nothing changed
  ([measured](../performance.md#100-beta3-against-beta2)).

- **The change was read once more before the release**, by a second AI agent that had not written it. It found five defects in what was new, none of them ever released: a role without the permission for
  attributes could change them by writing the field as `Attributes`; a malformed trace header ended the connection; whoever runs one application could have sent the sign-ins of a client with
  the scope `account` elsewhere; the update would have signed people out whose client keeps its refresh token; `backup --check` called a dump complete whose end was missing. Each has a test now.

This is a report of the authors about their own work. It is not an audit, and nothing here is certified.

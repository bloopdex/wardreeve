# Security readiness

What supports trusting 1.0.0-beta.3, what does not, and what an examination should look at first. As of 2026-12-30.

**Verdict: ready to be read, tried and attacked by others. Not ready to hold accounts that matter.** What is missing cannot be supplied by its authors.

## Evidence

| Claim | Evidence | Strength |
|---|---|---|
| Speaks OpenID Connect correctly | Conformance suite of the OpenID Foundation, run by us ([results](../security/conformance.md)); Keycloak; token libraries of three languages | Strong, except that nobody else ran it |
| One-time values work once | Used in parallel in each run | Strong |
| Tenants cannot reach each other | Every route called with the IDs of another tenant; every query read for the tenant; row-level security that a query cannot turn off | Strong for the known ways |
| Decisions follow the documented rules | A second evaluator, written separately, on random worlds | Good; both by the same authors |
| Errors and gaps refuse | Broken policies, limits, lost, slow and silent databases, agents without a server, forged answers to the libraries; each part of a question left out once | Good |
| Nothing confirmed is lost when the database moves | [Failover test](../reliability.md) with a synchronous standby, also with Patroni | Good for this setup |
| Inputs do not crash or confuse it | Fuzzing of seven parsers, half an hour each per week and a day each per month ([how](../testing.md#fuzzing)) | Good for crashes; it does not find wrong rules |
| The console adds no rights | It uses the public API; strict content security policy, Trusted Types, no inline code; nothing secret in the browser's storage | Good |
| Known vulnerabilities are noticed | govulncheck, `npm audit`, a scan of the image from *medium*, CodeQL, Dependabot | Good for known ones. The first run of CodeQL, on 2026-12-29, had 14 findings: one was corrected (a slow pattern in the TypeScript library, only reachable with the application's own settings), 12 were wrong and one is about an example. Each was read, and closed with its reason |
| Releases are what the source says | Checksums, SBOM, statement of origin by GitHub, tried on four systems after publication | Good |

## Not shown

| Gap | Why it matters | Needs |
|---|---|---|
| **No independent penetration test or audit** | All tests come from the imagination of the authors | Money, or a volunteer with experience |
| Entra ID, Okta, Google, GitHub, Active Directory only from their documentation | Providers differ from standards, and mistakes there are mistakes about identity | Accounts |
| Hardware keys and phones | Their software differs from the virtual authenticator | Devices |
| Months of operation | Some defects need time and people | A first application |
| Answering reports when the maintainer is away | R1, R7 in the [risk register](risk-register.md). The procedure was [rehearsed](../security/incident-response.md#rehearsal), by the one person there is | A second person |

## Where an examiner should begin

By damage, most first:

1. **Sessions and tokens:** `internal/authn`, `internal/oauth`. Mixing up a half-finished sign-in with a session; binding of codes, refresh tokens and DPoP keys;
   what a step-up changes.
2. **Accounts from other providers:** `internal/federation`, `cmd/wardreeve-saml`. Finding an account by issuer and subject; linking; XML signatures.
3. **Tenants:** `internal/db`, the platform's routes in `internal/api`; host names of tenants; one browser origin for tenants without their own.
4. **The combination of rules:** `internal/authz`. Denials over permits, incomplete facts, limits, obligations; the agent's copy.
5. **Raising one's own rights:** roles, delegation, requests, emergency access, groups that another system manages.
6. **Outgoing requests:** `internal/safehttp`, against addresses inside the network.

The [threat model](../security/threat-model.md) names the threats with their tests. To try it: the [development setup](../deployment/docker.md#development).

## What the authors missed

Both published versions had a defect in security that no test saw: people could not remove their own passkey ([advisory](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-r9vr-5f3g-hjmf)).
It was found by building an application on Wardreeve and using it. That is the best argument here for having somebody else look.

## Plan

| # | What | Done when | State |
|---|---|---|---|
| 1 | A day of fuzzing per parser | A run without a crash, monthly | [Workflow](../../.github/workflows/fuzz.yml); results in the [release record](HANDOFF.md#release-record) |
| 2 | Answering a report | Rehearsed with a real defect | [Done](../security/incident-response.md#rehearsal) |
| 3 | Refusal by default, shown for each missing part | `TestWhatIsMissingRefuses` | Done |
| 4 | An outside examination | Report received, serious findings closed | **Open: the owner** |
| 5 | A second maintainer who can publish a fix | Has done it once | **Open: the owner** |
| 6 | Real providers and devices | Entries in [conformance](../security/conformance.md) | **Open: accounts and devices** |

## Audit before publication

The repository was examined before it became public:

| Looked at | Result |
|---|---|
| All 49 commits and the tree, with gitleaks 8 and by eye for addresses, paths, names and keys | Three findings, all made-up test values in `internal/ops/ops_test.go` |
| Files of the published release | None |
| Logs of all 46 runs of the pipeline, which become public with it | Links and passwords of servers that lived for minutes inside the run |
| Personal data | The commits carry the public address of the project's owner. Phase 0 names other products of the owner, without any of their data |
| Settings that would be unsafe if copied | No password or key in any file; the development setup listens on the own machine only |
| Licences | Apache-2.0; every library in the program and the console allows it ([list](../../scripts/licenses.sh) checked in each release) |
| Rights of the pipeline | Read-only by default; actions pinned by hash; requests from forks get no secrets |

No secret was ever committed, so none had to be changed.

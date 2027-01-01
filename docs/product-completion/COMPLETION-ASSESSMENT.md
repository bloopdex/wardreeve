# Completion assessment

Where Wardreeve stands after the search for what is missing, as of 2026-12-31, on the branch `product-completion`. Since then it was merged and, on 2027-01-01, released with 1.0.0-beta.5; what follows is as it was written before.

**Verdict.** Against its [requirements](../requirements.md#state) and the [matrix](MASTER-CAPABILITY-MATRIX.md) it is complete: nothing of high weight is missing, and what is missing of medium weight waits for the owner, a device, an account or a machine. It stays a
**beta for evaluation**, since nobody outside has examined it and it has not run anywhere for real. That cannot be made up for by writing code.

## The criteria

| | Criterion | State |
|---|---|---|
| A | Every capability classified, with an outcome | Met: [matrix](MASTER-CAPABILITY-MATRIX.md) |
| B | High and medium gaps built or justified | Met: [roadmap](IMPLEMENTATION-ROADMAP.md) |
| C | Security gaps corrected or recorded, threat model up to date | Met: [register](SECURITY-GAP-REGISTER.md), T83 to T100 in the [threat model](../security/threat-model.md) |
| D | Edge cases listed and tested | Met: [catalogue](EDGE-CASE-CATALOG.md) |
| E | Tests pass, results kept | [Below](#tests) |
| F | Documents say what is there | Met: checked by `TestDocuments`; updating from beta.4 in the [guide](../deployment/upgrading.md#from-100-beta4) |
| G | Three passes in a row without a material gap | Met: [26, 27 and 28](DISCOVERY-LOG.md). It had seemed met at 18, and the final tests showed that it was not: four more faults came to light. All passes are by the author of the code, with the same blind spots, so expect that somebody else finds more |

## Each part

| Part | Changed? | Why |
|---|---|---|
| Server | Yes | Its [gaps in security](SECURITY-GAP-REGISTER.md#corrected-since-100-beta4) and features of the [roadmap](IMPLEMENTATION-ROADMAP.md#built) |
| Database | Yes | Migrations 6 to 12: columns, one table, indexes. No data is rewritten |
| API and its description | Yes | 11 new operations, `ETag` and `If-Match`, `next` in lists. Not removed: any. Changed: [updating](../deployment/upgrading.md#from-100-beta4) |
| Go, TypeScript, Python, Java libraries | Yes | `describe` (RFC 9728) in all four, `keepPasskeys` in the browser part. No versions published; everything else works through `do` |
| Command line | Yes | `state`, `user import`, `tenant delete` and `keep`, `session end --everybody` |
| Console | Yes | Import, mails, networks, sign out everybody, what was done with which token, end of accounts, two people at once. No new layout |
| Agent | Little | It knows the end of an account |
| SAML bridge | No | Its gaps (single logout) are of low weight and written down |
| Fieldnote | Yes, on its own branch | It shows import, ends of accounts and sign-out of everybody against a server newer than beta.4, so it can only be merged after a release |
| Ways to run it | No | Nothing found; manifests and images are the same |
| Metrics | Little | End of the TLS certificate |
| Tests | Yes | About 3,400 lines more |

## Tests

On the final code, 2026-12-31. The commands are in [testing](../testing.md).

| Kind | What | Result |
|---|---|---|
| Unit and integration | `go test ./...` on Windows, against a real PostgreSQL 18, one package after the other | Passed |
| Integration | The contract that all four libraries must meet | Go, TypeScript (81), Python (9), Java: passed |
| Integration | Console: types, rules, 12 tests | Passed |
| End to end | Browser tests with passkeys and axe, against a running server | Passed, part of `go test` |
| End to end | Fieldnote against this build: access 29, browser 12, reliability 6 | 47 of 47 |
| End to end | Update from each of the four published versions, also killed in the middle | Passed, `TestUpgrade` |
| With the software of others | Keycloak 26 as provider, `TestKeycloak`; LDAP server of UnboundID, `TestLDAP`; the official MCP client, `TestMCPClient` (before the last four changes) | Passed |
| On request | Failover, recovery to a moment, large tenant, strange input | Passed. `TestFailover` failed once before `dc3ee19`: the machine had no ports left, which is how pass 23 found its fault |
| On request | Load against 1.0.0-beta.4, [measured](../performance.md) | No operation slower; before the last changes |
| Analysis | `go vet`, `staticcheck`, `govulncheck`, `npm audit` | Nothing found |
| Pipeline | `ci`, all of it: Linux with the race detector, Windows, macOS, containers, Kubernetes, OpenID conformance, Keycloak, failover with Patroni, load, fuzzing | Passed, but for a race in one test, corrected since: [#10](https://github.com/bloopdex/wardreeve/pull/10) |
| Pipeline | CodeQL | One alarm, a false one: the list of leaked passwords is sorted by SHA-1. Nothing is protected by it, and five characters leave the server. Open for the owner to dismiss |
| Dependencies | Dependabot on `main`, 31 December 2026 | 14 moderate alarms, all about OpenTelemetry in two old experiments, `experiments/exp01-policy-engines` and `experiments/exp08-oidc-libraries`. They are modules of their own; Wardreeve does not contain OpenTelemetry. Their versions stay as they were measured |
| Not tested | A real Entra ID, Okta, Google, GitHub, Active Directory; hardware keys and phones; a real full disk; a week under load | Blocked: accounts, devices, a machine |
| Not tested | Examination by others | Blocked: the owner decides |

## What stays

| Limitation | Why | Impact | Risk | Depends on | Recommended |
|---|---|---|---|---|---|
| No examination by others | Costs money or a volunteer | Unknown mistakes | High | Owner | Before accounts that matter |
| Vendors, hardware keys and phones only from their documents and stand-ins | No accounts, no devices | A provider may not work at first | Medium | Owner | [Phase 4](../project/feature-roadmap.md) |
| No week under load, no real operation | No machine, no user | What needs time to show | Medium | Owner | A first application for a month |
| Hosted pages in English only | A choice of languages, and who keeps them right | People who do not read English | Medium | Owner | Name two languages |
| The audit log is never shortened by the product | How long it must be kept is a duty of the operator | The table grows by about 0.5 GB for each million events | Low | Owner | Decide, then a setting |
| Master key in a file or variable, no KMS | Nothing to build against | Whoever reads both it and the database | Medium | Account | Protect it as [described](../administration/operations.md#keys) |
| A search in the audit log by request or rare type reads all of it | An index would cost each write | 0.8 s for 3 million events | Low | | Say since when |
| Lists of access stop at 5,000 candidates, and say so | Bounded work for each question | Very large lists are incomplete | Low | | Ask about single objects, or by parent |
| Drafts and standards nobody asked for | [Roadmap](IMPLEMENTATION-ROADMAP.md#next-in-this-order) | None now | Low | | Look again twice a year |

The rest is in [limitations](../limitations.md).

## Ready to be released?

The branch can become 1.0.0-beta.5 once the owner agrees: the [release steps](../project/HANDOFF.md) are the same as before. **It should not wait long**, since the published versions have the [gaps in security](SECURITY-GAP-REGISTER.md#corrected-since-100-beta4) that it corrects. It is not 1.0.0: that needs the first two rows above.
Open for the owner: merge, release, publishing the libraries, advisories for the corrected gaps, merging Fieldnote afterwards.

## Direction

Fewer features, more evidence: an examination, a first real application, real providers. Then what people who use it miss.

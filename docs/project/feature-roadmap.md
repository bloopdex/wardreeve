# Plan

What was looked for after beta.4, built for beta.5, and put off: [product completion](../product-completion/IMPLEMENTATION-ROADMAP.md), then [product evolution](../product-evolution/EVOLUTION-PLAN.md), then, after beta.5, [security and authorization](../security-evolution/SECURITY-EVOLUTION-PLAN.md). What comes after 1.0.0-beta.3, in phases, each with an end that can be checked. The state of the capability groups is in the [roadmap](roadmap.md); why some things
are not planned is there too. Order: security, correctness, reliability, ease of use, then features.

An idea gets in when somebody needs it and it fits one graph, one engine, one database. Counting features is not a goal.

## Judged, and what became of it

| Idea | Decision | Why |
|---|---|---|
| Trying a change of rights or policy before it happens | **Done in beta.2** | The question before every change; the engine could answer it already |
| Overview of what needs attention | **Done** | Nobody reads five lists every morning |
| Everybody's sessions; token inspector; audit export | **Done** | Needed at the first incident |
| Settings and first policy for a project by one command | **Done** | The first hour decides whether somebody stays |
| Unused, redundant, conflicting and dangerous access | Was there; now in the overview | |
| Going back to an earlier policy; comparison | Was there; now visible in the studio | |
| Temporary and emergency access, approvals, separation of duties, reviews | Was there | Several stages of approval: when somebody has two |
| SCIM: bulk, sorting, ETags | Not now | No known client needs them |
| Reputation of addresses, detection of bots | Not here | Needs data that a self-hosted server does not have; a proxy in front does this |
| Test identities that sign in without a factor | No | It would reach production one day; use a separate tenant |
| Attestation of security keys, level 3 | Phase 5 | Somebody has to demand it |

## Phase 1: examined by others

- **Objective:** somebody from outside has tried to break it.
- **Needs first:** publication; money or a volunteer. **The owner decides.**
- **Tasks:** agree on scope along the [list for examiners](security-readiness.md#where-an-examiner-should-begin); fix; publish the report.
- **Tests:** each finding gets a test that fails without its fix.
- **Documents:** threat model, [SECURITY](../../SECURITY.md), advisories.
- **Security:** private until fixed. **Performance:** measured again if the fix touches checks.
- **Done when** no serious finding is open and the examiner has seen the fixes.

## Phase 2: used for something

- **Objective:** one real application of the owner runs on it for a month.
- **Needs first:** phase 1 for anything with other people's accounts; the owner names the application.
- **Tasks:** connect it with `wardreeve init`; write down everything that hurts; one restore and one update for real.
- **Tests:** what broke gets one. **Documents:** what was missing.
- **Security:** two owners, an alarm for each [metric](../administration/operations.md#what-to-watch). **Performance:** compare with [measurements](../performance.md).
- **Done when** the month is over and its list is empty or in the issues. Then **1.0.0**.

## Phase 3: easy to install (Python and Java: beta.3)

- **Objective:** the usual command of each language installs its library.
- **State:** the [workflow](../../.github/workflows/publish.yml) published 1.0.0-beta.3 to PyPI and Maven Central and installed it from there.
- **Needs first, for npm:** an account that belongs to the owner. The name has not been looked at by a lawyer.
- **Tasks:** npm in the same workflow (trusted publishing); a Helm chart if somebody asks; the first adapter that somebody asks for.
- **Tests:** the release check installs from the registries. **Documents:** two lines in [client libraries](../../sdk/README.md#installing).
- **Security:** only the workflow may publish; two-factor on the accounts. **Performance:** none.
- **Done when** `npm install wardreeve-client` works on a new machine.

## Phase 4: works with the others

- **Objective:** entries in the [compatibility matrix](../compatibility.md) become *supported*.
- **Needs first:** test accounts at Entra ID, Okta, Google and GitHub; an Active Directory; a phone; two hardware keys; a managed PostgreSQL.
- **Tasks:** try each by the guide; correct guide and code; self-certification at the OpenID Foundation (a fee; the owner decides).
- **Tests:** a stand-in for each difference found. **Documents:** a dated entry each.
- **Security:** confusion of accounts between providers first. **Performance:** none.
- **Done when** each has an entry with a date and a version.

## Phase 5: when somebody needs it

Each with its own decision record: signing keys in a KMS or HSM; the FAPI 2.0 profile; a library for Rust; importers for OpenFGA and
Casbin; several stages of approval; other languages for the pages.

- **Objective:** one user's named need. **Needs first:** that user.
- **Tests, documents, security, performance:** as for everything in [contributing](../../CONTRIBUTING.md); a feature that touches decisions goes through the second evaluator, and
  through `TestLoad` before and after.
- **Done when** that user uses it.

## Reliability

In [reliability](../reliability.md#what-comes-next), because it depends on none of these phases.

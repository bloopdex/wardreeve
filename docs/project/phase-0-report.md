# Phase 0 report

> **Historical.** This is what was known and recommended before anything was built. On 2026-12-29 the
> owner decided to build the complete platform ([ADR-017](../adr/017-complete-platform.md)). The current
> state is in the [handoff](HANDOFF.md).

- Date: 2026-12-29. **Phase 0 is finished. Work has stopped and waits for the owner's approval.**
- Labels: **[E]** supported by a linked source or a measurement, **[J]** my judgement, **[A]** assumption not verified.

## 1. Executive summary

Aegis was to be a comprehensive identity and access platform. The research does not support building that with one person. It supports a **narrow** version, and even that one misses two of BloopLab's gates for "Build".

- **Verdict: CONSIDER, narrowed.** Average 6.7, Usefulness 6 (needs 7), Feasibility 5 (needs 6). [J]
- **Possible gap:** identity, membership and access in one graph, changed in one transaction, with every decision explained and policy changes previewed. I did not find that in a mature open-source product. [E for the search, J for its meaning]
- **Proposed technology:** Go only, its standard HTTP server, one PostgreSQL 18+, Cedar for policies. All are proposals.
- **What matters most now:** name one real application that would use it. Without one I advise against starting.

## 2. Research completed

Five studies with sources, covering all 16 topics of the brief ([index](../research/phase-0-research.md#topic-index)), and seven experiments ([results](../../experiments/README.md)). No product code was written.

## 3. Major findings

1. The headline idea exists already: Authorizer embeds OpenFGA; FusionAuth bought Permify. [E]
2. Two joined systems drift apart. Auth0 documents that a lost event leaves access in place. [E]
3. Cedar and OPA answered **Allow** when a denial rule lacked its data. A strict combining rule closes this; it cost 4.6 µs per decision in Go. [E]
4. PostgreSQL's default isolation let one code be redeemed twice in 39 of 40 rounds, and two administrators remove each other in 30 of 30. A single conditional update fixed the first and serializable transactions the second: both zero. [E]
5. Sample storage of both Go OIDC libraries redeemed codes more than once under load. Correct storage is Aegis's duty with either. [E]
6. A graph database is unnecessary at the intended size: p99 0.5 ms on 990,029 relationships. [E, one desktop]
7. OAuth 2.1 is still a draft. [E]

## 4. Competitive conclusions

Keycloak is out of reach in protocol breadth. Authorizer is the closest open-source rival. Explanation and preview exist elsewhere, but only within one layer in the products examined. No individual Aegis feature is new. Demand is **unverified**. [Matrix](../research/competitive-matrix.md)

## 5. Product boundaries

Aegis answers "who is this?" and "may they do this?", and says why. It does not hold business data, enforce decisions inside applications, parse SAML in its main process, act as a key vault, or score risk. Each half can be used alone. [Overview](overview.md)

## 6. Proposed architecture

One Go program with separate modules and one PostgreSQL. Any number of identical instances. No message broker, no cache server, no plugins. Applications connect through OIDC and an HTTP decision API, and keep their own databases. [Architecture](../architecture.md)

## 7. Language

**Go**, for everything (you asked for one language only).

| | Score of 60 [J] | Decisive point |
|---|---|---|
| **Go** | 49 | The only one with both a proven OIDC provider library and a native Cedar engine |
| Rust | 46 | Safest language and BloopLab's own, but most of the OIDC provider would be hand-written |
| Java | 44 | Strongest protocol libraries, but Cedar for Java is Rust underneath, so in effect two languages |

The margin over Rust is small. If you prefer to stay with BloopLab's Rust, that is defensible; the price is more security-critical protocol code of our own. [ADR-002](../adr/002-language-go.md)

## 8. Framework

**None: Go's `net/http`.** Alternatives: chi, echo, gin, fiber; axum for Rust; Spring Boot for Java. [ADR-003](../adr/003-http-standard-library.md)

## 9. Database

**PostgreSQL 18+.** Alternatives tested: MySQL, MariaDB, CockroachDB, SQLite. This departs from BloopLab's habit of embedded SQLite. SQLite would mean a simpler install, one host and no second tenant barrier. [ADR-004](../adr/004-postgresql-single-store.md)

## 10. Authorization engine

**Cedar through `cedar-go`,** with Aegis's own relationship store and stricter combining rule. `cedar-go` passed all 747,738 of its conformance subtests here. Alternatives: OPA, Casbin, OpenFGA, SpiceDB, own engine. [ADR-005](../adr/005-cedar-policy-engine.md), [ADR-007](../adr/007-deny-overrides-and-indeterminate.md)

## 11. Policy language

**Standard Cedar, no own language.** Funded teams still publish wrong-decision flaws in theirs. The brief's questions about a grammar and compiler therefore do not arise.

## 12. Storage architecture

Ordinary tables are the truth, and the audit record is written in the same transaction. Relationships are rows followed by one bounded query. The tenant is part of every key, with row-level security as a second barrier. No event sourcing and no second store. [ADR-006](../adr/006-relationships-in-sql.md), [ADR-010](../adr/010-outbox-without-broker.md), [ADR-011](../adr/011-tenants-and-organizations.md)

## 13. Security findings

- The most dangerous flaws of 2026 in this field were logic errors: tenant not checked, code used twice, accounts joined by email, second factor skipped. [E]
- Critical SAML signature bypasses recur across libraries, so SAML is postponed and kept out of the main process.
- A database administrator can rewrite an audit log. Aegis can make that detectable, not impossible.
- Self-contained tokens stay valid until they expire (5 minutes proposed).
- An **outside penetration test before 1.0 is mandatory** in this plan. [Threat model](../threat-model.md)

## 14. Major risks

1. One person, ten other projects, and a product that attracts constant security reports.
2. Nobody uses it.
3. A sign-in or tenant flaw affects every connected application.
4. Incomplete facts hide a denial.
5. Losing the wrapping key loses all signing keys.

[Register with 27 risks](risk-register.md)

## 15. Initial release (1.0)

Users, organizations, groups, service accounts; passwords, passkeys, TOTP, recovery; OIDC provider and upstream OIDC; sessions and revocation; tenants; one decision over roles, relationships and policies; explanation; versions, tests and preview; REST API, CLI, administration pages; audit; backup and restore. [Requirements](../requirements.md)

## 16. Deferred

| When | What |
|---|---|
| 1.x | SCIM, DPoP and PAR, workload federation, webhooks, key services |
| 2.0 | Remote evaluators, delegation, just-in-time access, approvals, separation of duties, device flow |
| Only for a committed user | SAML bridge, LDAP |
| Rejected | Implicit and password grants, SMS codes, own policy language, several databases, open client registration |

## 17. Roadmap

All ten phases are kept, in the order 0, 1, 2, 3, 4, 7, 8, 9 (release 1.0), then 5 and 6 for 2.0. There are stop points after Phases 1, 3 and 4. There are no dates, because I have no measured basis for them. [Roadmap](roadmap.md)

## 18. Outstanding decisions

| # | Decision | My recommendation | Needed before |
|---|---|---|---|
| 1 | Build the narrow product, change it, or stop | Go on **only** if decision 2 has an answer | Phase 1 |
| 2 | Which real application uses it first | One of your own products, such as Taissir or ThornWA, if it must keep several customers apart. I do not know their needs | Phase 1 |
| 3 | Language | Go; Rust is the runner-up | Phase 1 |
| 4 | PostgreSQL, or no database server | PostgreSQL | Phase 2, best in Phase 1 |
| 5 | Product name | Not "Aegis": an identity vendor and a well-known 2FA app use it. `aegis-iam` is free on three registries but does not solve that | Any public code |
| 6 | Licence and business form | Apache-2.0 fits an open project. A paid edition may bring duties under the EU Cyber Resilience Act; take legal advice | Any public code |
| 7 | Budget for an outside security test | Decide early. Without it, call the release beta | Phase 8, best in Phase 1 |
| 8 | Own domains for tenants in 1.0 | Path only, unless the first application needs it. Passkeys tie users to the domain | Phase 1 |
| 9 | Docker on this machine or in a build service | Needed for the conformance suite | Phase 1 |
| 10 | Apply the [Source of Truth proposal](sot-change-proposal.md) | Yes, the candidate entry only | Any time |

The 15 [decision records](../adr/INDEX.md) also need approval, one by one or together.

## 19. Deliverables

| Brief §16 | Files |
|---|---|
| A Project | [overview](overview.md) |
| B Research | [phase-0-research](../research/phase-0-research.md) and five notes |
| C Architecture | [architecture](../architecture.md), [authorization-model](../authorization-model.md) |
| D Security | [threat-model](../threat-model.md) |
| E Requirements | [requirements](../requirements.md) |
| F Matrix | [competitive-matrix](../research/competitive-matrix.md) |
| G Risks | [risk-register](risk-register.md) |
| H Decisions | [adr/INDEX](../adr/INDEX.md), 15 records |
| I Roadmap | [roadmap](roadmap.md) |
| Also | [experiments](../../experiments/README.md), [Source of Truth proposal](sot-change-proposal.md), Logseq pages `Aegis*` |

## 20. Verification evidence

| Check (brief §21) | Result |
|---|---|
| Research documents exist | Yes; all 16 topics indexed |
| Competitive research sufficient | Yes for the products named in the brief. Commercial authorization suites and buyers were not studied |
| Requirements coherent | 104 IDs; every reference in the documents resolves; every 1.0 requirement of class Mandatory or Important appears in the roadmap (script) |
| Sign-in and authorization boundary clear | Yes: architecture §2, overview |
| Major security risks identified | 39 threats, 27 project risks |
| Alternatives compared, nothing arbitrary | Every technology record lists options and evidence |
| Storage requirements investigated | Per kind of data, plus EXP-02 and EXP-03 |
| Distributed consistency addressed | Model of five designs (EXP-05), ADR-009 |
| Architectural risks documented | Yes |
| Proposed decision records exist | 15, all "Proposed — awaiting approval", required sections present (script) |
| Roadmap realistic | Sequenced with stop points. "Realistic" is my judgement |
| Tasks have measurable acceptance | Yes, per task |
| BloopLab conventions | File layout, record format and lifecycle labels follow the Source of Truth |
| Logseq organized | Dashboard, ten phase pages, three topic pages |
| No production implementation | No file outside `experiments/` except Markdown |
| Claims traceable | Research notes carry URLs. Eight important ones were opened again: seven confirmed; the eighth page would not load as text, and my own test confirmed its content |

**Limits of the evidence**

- No competitor was installed.
- Every measurement comes from one desktop without a network. None is a service-level figure.
- The OpenID conformance suite was not run (no Docker).
- EXP-05 checks a model, not an implementation.
- Scores and probabilities are my judgement.

## 21. Next steps

Nothing starts without your approval. If you approve:

1. Answer decisions 1 to 3 above.
2. Phase 1 then begins with task 1.1: run the conformance suite against both OIDC libraries.

If decision 2 has no answer, the right next step is to leave Aegis as a recorded candidate.

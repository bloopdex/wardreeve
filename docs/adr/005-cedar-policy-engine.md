# ADR-005: Embed Cedar for policies; do not write a policy language

- Status: **Accepted.** Depends on ADR-002.
- Date: 2026-12-29

**Problem.** Integrate an engine, combine engines, or build an engine and language?

**Context.** [R2](../research/notes/R2-authorization-engines.md) compared Cedar, OPA/Rego, Casbin, OpenFGA, SpiceDB, Keto and others. No single feature Aegis wants is new. OpenFGA has published 34 advisories and SpiceDB 21, many about wrong decisions, by funded specialist teams.

**Options.**

| Option | For | Against |
|---|---|---|
| **Cedar inside, own relationship store** | Typed, no loops, denial always wins, machine-checked definition; native Go library | Aegis must supply complete facts |
| OPA/Rego | Mature, flexible | Conflict rules are up to each author; missing input silently disabled a denial (EXP-01); core maintainers all at one company |
| Casbin | Small, fastest here | Untyped text; no static policy type check found |
| OpenFGA or SpiceDB alone | Strong relationships | Weak on attributes and general denials; membership is copied into a second model |
| Own language | Full control | Grammar, types, tools, documentation and proofs for one person; Oso archived its open-source library |

**Proposed direction.** Cedar through `cedar-go`, fed by Aegis's own relationship store (ADR-006), with Aegis's own strict combiner (ADR-007). Policies are written in standard Cedar.

**Why.** Cedar has the strongest static checks of the engines compared and a machine-checked definition. Users get existing documentation. The Go version passed its full conformance corpus and my cases.

**Assessment.** Security: facts are built from typed values, not outside JSON, avoiding the parser flaws fixed in 1.9.0. Performance: 0.005 ms median; loading facts costs far more. Operations: nothing extra to run. Compatibility: open policy syntax, so policies can leave Aegis. Cost: fact loading is security-critical code Aegis must own and test.

**Trade-offs.** No templates, partial evaluation or stable validator. The validator is marked experimental; its API may change, and it does not catch arithmetic overflow.

**Consequences.** A pinned `cedar-go` version; the corpus and a naive reference evaluator in every build. Scenarios, versions and preview are Aegis features around Cedar. Because no language is proposed, the grammar and compiler questions in the brief do not arise.

**Revisit when** real policies cannot be expressed; or `cedar-go` goes six months without a release while the reference changes.

**As built (2026-12-29).** `cedar-go` 1.9.5 with its schema check at publication. Its verdict is not used: Aegis reads which policies applied or failed and combines them itself.

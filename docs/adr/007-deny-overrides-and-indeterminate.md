# ADR-007: A denial wins, and an error is never a permit

- Status: **Accepted.**
- Date: 2026-12-29

**Problem.** How are several matching rules combined, and what happens when a rule cannot be evaluated?

**Context.** Cedar skips a failing rule. Cerbos does so by default for denials. OPA treats missing input as undefined. XACML treats a failing denial as indeterminate, so not a permit.

**Options.** Deny overrides, permit overrides, priority, most specific; for errors: skip, refuse everything, or indeterminate. Consequences of each are in [authorization-model.md](../authorization/README.md#why-deny-wins).

**Proposed direction.** Deny overrides. A failing denial, incomplete facts or invalid input make the result **indeterminate**, which refuses and says why. A failing permit is recorded and otherwise ignored.

**Why.** Plain Cedar answered Allow when a legal-hold flag was missing (EXP-01). Of 210 modelled combinations, plain rules allowed 21 despite a failed denial; the strict rule allowed none, and stayed order-independent (EXP-05). Refusing on every error, including failing permits, would let one broken permit block everyone.

**Trade-offs.** A broken denial blocks the actions it covers until fixed. That is the intended direction of failure, but it can cause an outage, so scenarios run before publication and rollback is one step.

**Consequences.** No priorities. Exceptions, including emergency access, are written into the denial. Applications must handle "could not decide". A policy from another Cedar system may refuse here where it allowed there; this is documented.

**Revisit when** a real policy needs finer combination. "An error is not a permit" is not up for revision.

**As built (2026-12-29).** Extended by [ADR-018](018-obligations-aegis-can-settle.md).

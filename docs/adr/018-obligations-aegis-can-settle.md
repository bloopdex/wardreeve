# ADR-018: Aegis checks the obligations that it can check, and hands over the rest

- Status: **Accepted.** Extends [ADR-007](007-deny-overrides-and-indeterminate.md).
- Date: 2026-12-29

**Context.** "Permit, but only after a second factor" is neither yes nor no. Aegis knows the sign-in, the approvals and the audit log; it does not know whether an application hid a field.

**Requirements.** AZ-12; an application that knows nothing about obligations must not permit by accident.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Hand over all obligations | Simple server | Every application must check sign-in strength and approvals, and one that forgets permits |
| Handle all in Aegis | One place | Impossible: masking happens in the application |
| Split by who can know | A refusal wherever Aegis can tell | Two kinds to explain |

**Evaluation criteria.** What happens when an application does nothing; can Aegis know the truth.

**Evidence.** The AuthZEN drafts leave obligations open. The naive evaluator and the engine agree on random sets of obligations (`TestEngineAgreesWithReference`, `TestCombineObligationsIsOrderFree`).

**Decision.** `require_aal`, `reauthenticate`, `require_approval` and `audit` are settled in the decision: unmet means refused, with `required` saying what would help. The others are returned, and a caller that did not name the kind as supported gets a refusal. Of several obligations of one kind the strictest counts.

**Consequences.** An application that reads only `allowed` is safe. `required` lets it send the person to a stronger sign-in and ask again.

**Risks.** Aegis cannot prove that an application carries out its part, and says so.

**Reconsider when** AuthZEN finishes a standard for obligations: map ours to it in the AuthZEN endpoints.

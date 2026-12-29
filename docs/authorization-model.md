# Authorization model

Proposed. This is the formal decision model that ADR-005, ADR-006 and ADR-007 refer to. It specifies behaviour; no implementation exists.

## One graph, one evaluation

All six models in the brief reduce to two things: **facts** (relationships and attributes) and **policies** (Cedar permit and forbid rules over those facts).

| Model | Representation |
|---|---|
| RBAC | A role is a graph node. Assignment and role nesting are relationships. Scope (organization, application, resource) is part of the role's identity |
| ReBAC | Relationship tuples, followed transitively |
| ABAC | Typed attributes of principal, resource and action, checked against a schema |
| ACL | A direct tuple, such as `doc:1 viewer user:7`. A direct denial is a `denied` tuple read by one built-in forbid policy |
| PBAC | Policies themselves, in immutable numbered versions |
| Contextual | Request context: time, IP, device, sign-in strength, session age, business state |

Expiring access is a `valid_until` on the tuple, compared with the database clock when facts are loaded.

## Definitions

- **Tenant state** `S(r)`: tuples, attributes, policies and constraints of one tenant at revision `r`. Every authorization write increases `r` by one in the same transaction.
- **Request** `q = (principal, action, resource, context, min_revision?)`.
- **Slice**: the facts needed for `q`. It holds the principal's groups and roles (transitively), the resource's ancestors, the relationships declared to inherit along them, and the attributes.
- The slice and the policy version are read in **one database snapshot**.

## Decision procedure

```
1  tenant of principal, resource and caller differ      -> DENY(tenant_mismatch)
2  principal, client or tenant disabled                 -> DENY(disabled)
3  min_revision newer than available data               -> read primary, else INDETERMINATE
4  load slice; depth, size or time limit exceeded       -> mark slice INCOMPLETE
5  validate slice and context against the schema; fail  -> INDETERMINATE
6  evaluate every applicable policy                     -> each is TRUE, FALSE or ERROR
7  combine:
     any forbid TRUE                                    -> DENY(forbidden, policies)
     any forbid ERROR, or slice INCOMPLETE              -> INDETERMINATE
     any permit TRUE                                    -> PERMIT(policies, obligations)
     otherwise                                          -> DENY(no_match)
8  caller cannot fulfil a returned obligation           -> DENY(unsupported_obligation)
```

On the wire, only `PERMIT` is `decision: true`. `INDETERMINATE` is `false` with its own reason code, so callers can tell "no" from "could not tell".

**Required properties.** These must be tested against the implementation; the combining rule was already checked exhaustively as a model ([EXP-05](../experiments/README.md#exp-05-consistency-and-combining-rules)).

1. The result does not depend on policy order or duplicates.
2. Adding a forbid never turns a refusal into a permit.
3. No error, timeout, limit or missing fact ever produces a permit.
4. An empty policy set refuses everything.
5. The optimized evaluator agrees with a naive reference evaluator.

## Why deny wins

| Strategy | Consequence | Verdict |
|---|---|---|
| **Deny overrides** | Order-free; a prohibition is a promise. An emergency cannot bypass a forbid unless that forbid names the exception | **Proposed** |
| Permit overrides | One careless grant defeats every prohibition | Rejected |
| Priority or first match | Meaning depends on position; inserting a rule changes others | Rejected |
| Most specific wins | "Specific" is undefined when a role, a relationship and an attribute all match | Rejected |

Two results of this choice:

- **Policy priority is not offered**, although the brief lists it. An exception is written into the forbid with `unless`.
- **Break-glass access cannot silently beat a forbid.** A forbid that should yield says `unless { context.breakGlass }`. One that should never yield does not.

**Difference from Cedar.** Cedar skips a policy that fails to evaluate, so a broken forbid can end in Allow. This was reproduced in [EXP-01](../experiments/README.md#exp-01-policy-engines). Aegis follows the XACML rule instead: a failing forbid makes the result indeterminate, and indeterminate refuses.

## Inheritance across objects

Each object type declares its relationships and which ones inherit through `parent`. Example: `folder.viewer` inherits to documents inside it, `folder.owner` does not. This declaration lives in the tenant's schema and is versioned with the policies. Only union along `parent` is offered. Intersection and exclusion belong in policies, because relationship engines have had repeated errors where those meet caching and reverse lookup ([R2 §6–7](research/notes/R2-authorization-engines.md)).

## Levels of granularity

| Level | How |
|---|---|
| Application, API, service, endpoint, function | Action and resource type |
| Record, business operation | Resource instance plus business state in context |
| Subset of data | List query (below) |
| Field | Obligation `mask_fields`, applied by the application |

**List queries.** Find candidate objects from relationships, then run the normal check on each. Slower than a dedicated reverse index, but it cannot disagree with the check. An incomplete candidate list is reported as incomplete, never as complete.

## Obligations

An obligation is something the application must do for the permit to hold: mask fields, reauthenticate, get approval, write an audit entry, limit an export.

- They come from **all** permits that applied, sorted, so the set does not depend on evaluation order.
- The caller states which kinds it supports. If a required one is missing, the answer is a refusal. This follows the AuthZEN obligations draft.
- **Aegis cannot know whether an obligation was carried out** and never claims so. Audit records say "obligation returned".
- 1.0 ships the contract and two kinds: `reauthenticate` and `mask_fields`.

## Delegation (after 1.0)

A delegation says: B may use part of A's authority until a time.

```
effective(B on behalf of A) = grant(A→B) ∩ A's permission now
```

- Checked **at decision time**, so B loses access when A does. Kubernetes and Grafana check only when the grant is written.
- In a chain, every delegator must still hold the permission. Chain length is limited; re-delegation is off unless allowed.
- Delegated authority can never include the right to manage delegations unless granted explicitly.
- The decision and audit record name both the actor and the person represented.
- Administrative delegation uses the same rule: an administrator can assign only roles whose permissions they hold.
- Emergency access is a time-limited role with a required reason, immediate notification and later review.

## Separation of duties

| Form | When checked | Release |
|---|---|---|
| Static: two roles never held together | In the assignment transaction, over nested groups | 2.0 |
| Dynamic: the submitter cannot approve | In a forbid policy using facts from the request | 1.0 (just a policy) |
| Two-person and multi-stage approval | Approval records, counted by policy | 2.0 |

The static check must run under serializable isolation or a lock. At default isolation PostgreSQL let two concurrent changes each pass the check and jointly break the rule in 30 of 30 attempts ([EXP-03](../experiments/README.md#exp-03-database-guarantees)).

## Explanation

Each decision can return: the result and reason code; determining policies and their version; the relationship path used; the missing facts for a refusal, where they can be stated; delegation chain; revision and time.

Explanations can leak data ("denied because the document is under legal hold"). Applications get reason codes. The full explanation requires a separate permission.

## Preview and access analysis

**Preview** evaluates a draft policy version beside the active one over:

1. scenarios saved with the policy (these are also its regression tests);
2. recorded decisions, where the input was recorded.

It reports newly granted and newly removed access. It is a sample, not a proof, and must say how many requests it covered. Replay without the recorded input would use today's attributes, so such records are excluded and counted.

**Access questions in 1.0:** who can do X to this object; what can this principal do; which path grants it.
**Later:** unused roles, redundant grants, unreachable policies. These are suggestions with their evidence. Nothing changes automatically.

## Consistency

| Mode | Guarantee | Cost |
|---|---|---|
| Default | Evaluated on the primary database, in one snapshot. A committed revoke is seen by the next check | One query |
| `min_revision` | At least as new as the given revision, or refused | None on the primary |
| Remote evaluator (after 1.0) | May be stale by at most the configured maximum age; refuses beyond it. With `min_revision`, never older than asked | Availability during partitions |

A revision token contains tenant, restore epoch and counter. The epoch changes after a restore, because the counter would otherwise repeat for different data.

**Remote evaluation is not equivalent to central evaluation.** It trades revocation delay for latency and survival during an outage. Operations that cannot tolerate the delay must ask the center or pass `min_revision`.

## When something fails

| Situation | Aegis answers | The application should |
|---|---|---|
| Rule, schema or data error | Refuse, `indeterminate` | Refuse, show "try again" |
| Database unreachable | HTTP 503, no decision | **Refuse.** Treat no answer as no |
| Timeout | 503 | Refuse. Never cache |
| Remote evaluator past maximum age | Refuse, `stale` | Refuse, or call the center |
| Limit exceeded | Refuse, `indeterminate` | Report to the administrator |

Failing open is an application decision. Aegis documents it only for low-risk reads, requires it to be written per operation, and never offers it as a client default.

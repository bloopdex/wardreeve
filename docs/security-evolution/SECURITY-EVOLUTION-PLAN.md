# Security evolution: plan

The engineering cycle after 1.0.0-beta.5: a fresh look at authorization, then at authentication, by the authors. It began on 2027-01-01 at commit `6f2e75a`, the released version, on the branch `security-authorization-evolution`.

**This is internal work. Nobody outside the project has examined Wardreeve**, and nothing in this folder replaces that.

| Document | Answers |
|---|---|
| [Research](SECURITY-RESEARCH.md) | What others published, and what follows for us |
| [Threat model expansion](THREAT-MODEL-EXPANSION.md) | What is new in the threat model, with severity and state |
| [Architecture review](AUTHORIZATION-ARCHITECTURE-REVIEW.md) | Is the way decisions are made still right? |
| [Capability matrix](AUTHORIZATION-CAPABILITY-MATRIX.md) | What can be expressed, how, and what not |
| [Authorization gaps](AUTHORIZATION-GAP-REGISTER.md), [authentication gaps](AUTHENTICATION-SECURITY-GAP-REGISTER.md) | What was missing, and what became of it |
| [Attack scenarios](ATTACK-SCENARIO-CATALOG.md) | What was tried, and what stopped it |
| [Test strategy](SECURITY-TEST-STRATEGY.md), [evidence](SECURITY-TEST-EVIDENCE.md) | How it is tested, and what came out |
| [Log](SECURITY-IMPLEMENTATION-LOG.md) | What was changed, in order |
| [Deferred](DEFERRED-SECURITY-FINDINGS.md) | What was found and not solved |
| [Assessment](COMPLETION-ASSESSMENT.md) | Where this leaves the product |

The records of the two cycles before stay as they are: [completion](../product-completion/COMPLETION-ASSESSMENT.md), [evolution](../product-evolution/COMPLETION-ASSESSMENT.md).

## How the work was chosen

Each finding went the same way: found, repeated against the code, weighed, designed, built with a test that fails without it, read once more, written down. Weighed by:

1. Does somebody get in who should not? Fixed at once.
2. Does a rule that people write not do what they think? Next.
3. Can an organization not say what it needs, and does it therefore give too much? Then.
4. Everything else: only if it is small, or deferred with a reason.

## What was decided before looking

- **The engine is not replaced without a reason that can be measured.** Comparing it with others is part of the work; changing it for fashion is not.
- No refusal becomes a permit to keep something available.
- What only the application can do is said so, and made easy to do right, instead of promised.
- No claim of conformance with a standard that was only read.
- No version is published from this work without the owner's word.

## Batches

| # | Subject | State |
|---|---|---|
| 1 | Attributes that are amounts, times and addresses; approvals for exact values | Done |
| 2 | Applications ask for approvals and use them up; hiding fields in every library | Done |
| 3 | What a version leaves unproven; what no longer fits | Done |
| 4 | Authentication: providers that are switched off, recovery codes, short passwords | Done |
| 5 | Clients nobody uses, permissions that wait; random lives of requests; a database that dies before every query | Done |
| 6 | Whoever is in charge of an object decides about requests for it | Done |
| 7 | The same fault test for sign-in and tokens; an approval needs approvers whose accounts work until it is used | Done |
| 8 | Input without end: policies, directories, passkeys, signatures | Done |
| 9 | One organization against the others on the same server: memory, connections, places for passwords, the log | Done |
| 10 | Reviews of everything new from several sides, two by readers without our assumptions; what they found | Done |
| 11 | Lists: everything that a policy denies, also to those who act for others | Done |
| 12 | The ends of access: a password, a session, an invitation, an application, in every combination | Done |
| 13 | What five more readers found in sign-in, administration, clients, operation and libraries | Done |
| 14 | Pages, mails and questions: do they say what happens? | Done |
| 15 | Three readers more, one of them against our own corrections; documents | Done |

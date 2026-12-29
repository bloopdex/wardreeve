# ADR-020: Decisions beside the application from signed copies with a maximum age

- Status: **Accepted.** Extends [ADR-009](009-central-decisions-first.md).
- Date: 2026-12-29

**Context.** A central check costs a round trip and fails with the server. Some applications check many times per request, or must keep working in a short outage.

**Requirements.** DA-01, DA-02, NF-11; never older than a stated age; never a permit when in doubt; the same answers as the center.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Cache decisions in the client library | Easy | Nobody can say which change invalidates which decision |
| Read replicas of the database | No code | Lag is invisible; applications get database access |
| Push changes to agents | Fast | The server must know and reach every agent |
| Agent pulls a signed copy, then changes by long poll | Works through firewalls; staleness is known to the agent itself | Each agent holds the state of its application in memory |

**Evaluation criteria.** Can the agent itself tell how old its data is; what an attacker in the network gains; equal answers.

**Evidence.** The rules were checked as a model first ([EXP-05](../../experiments/README.md#exp-05-consistency-and-combining-rules)). `TestReplicaFollows` compares agent and server on random worlds and changes; `TestAgent` stops the server and waits for the refusal.

**Decision.** `aegis agent` is the same program with the same decision function. The copy is signed by the tenant's key, names its application, revision and time, and is accepted only if it follows on the state the agent has. Past `AEGIS_AGENT_MAX_AGE` the answer is `stale`. What the agent cannot know it asks the server: approvals, risk, delegation tokens, explanations, permits that must be audited.

**Consequences.** Access that was taken away can last until the maximum age while the server is unreachable. `min_revision` closes that window for single questions. The agent needs memory for its application's relationships.

**Risks.** Operators set the maximum age too high; the configuration text says what it means.

**Reconsider when** one application has more relationships than fit into memory: send only what a policy can reach.

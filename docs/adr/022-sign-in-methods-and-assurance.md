# ADR-022: Two levels of assurance, and weak methods never count as strong

- Status: **Accepted.**
- Date: 2026-12-29

**Context.** The mandate asks for all common methods, SMS and email codes among them. NIST SP 800-63B-4 restricts SMS and does not accept email as a second factor.

**Requirements.** AN-04 to AN-09; levels never rise silently; no way from a weak method to a strong one.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Leave SMS and email codes out | Simplest | Some organizations cannot do without |
| Offer them as equals | Convenient | A stolen number or mailbox opens accounts with passkeys |
| Offer them off by default, with limits on what they count for | Honest | More rules to explain |

**Evaluation criteria.** What an attacker with a phone number or a mailbox can reach.

**Evidence.** [Notes](../research/notes/R3-standards-security.md). `TestSecondFactorCodesWorkOnce`, `TestRecovery`, `TestRiskAsksForMore`, `TestPolicyRequiresSecondFactor`.

**Decision.** Level 1 is one factor, level 2 is a passkey with verification, or a password with a second factor. A code by email is level 1. SMS counts only as a second factor, only where the tenant allows it, and only for people without a better one. Recovery replaces one method, needs a remaining second factor if there is one, tells the person, and ends all sessions. The risk score uses only what Aegis has seen itself; it can ask for more or refuse, never waive anything. Level 3 is not claimed: Aegis does not check attestation.

**Consequences.** Someone who loses all methods needs an administrator.

**Risks.** SMS costs money and can be abused; it needs a gateway that the operator configures, and is throttled.

**Reconsider when** attestation of hardware keys is needed: then level 3 with a list of accepted models.

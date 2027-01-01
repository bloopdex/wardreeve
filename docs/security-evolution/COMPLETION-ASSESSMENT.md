# Completion assessment

Where Wardreeve stands after this cycle, as of 2027-01-01, on the branch `security-authorization-evolution`. Nothing of it is in a published version.

**Verdict.** The way decisions are made held: the engine, the one graph and the one language stay. Around it there was more to correct than we expected after two cycles that ended with *only small gaps left*. Most of it was found by readers who did not know our reasons, in code that we had read ourselves more than once. So the honest reading
is not *now it is complete*, but *an outside examination will find something*. It stays a **beta for evaluation**.

## The criteria

| Criterion | State |
|---|---|
| Authorization looked at anew, compared with others | [Review](AUTHORIZATION-ARCHITECTURE-REVIEW.md), [what can be expressed](AUTHORIZATION-CAPABILITY-MATRIX.md) |
| What was missing is built | Amounts, times and addresses in policies; approvals for exact values, used once; whoever is in charge of an object decides about it; lists that name their exceptions |
| Gaps corrected, each with a test that fails without the correction | [45 in authorization](AUTHORIZATION-GAP-REGISTER.md), [41 in authentication](AUTHENTICATION-SECURITY-GAP-REGISTER.md), a few of them only put down with a reason |
| Threats and attacks written down | T108 to T158 in the [threat model](../security/threat-model.md), [scenarios](ATTACK-SCENARIO-CATALOG.md) |
| Governance, machine identity, decisions away from the server | In the same registers; agents refuse what they cannot know |
| Nothing breaks unannounced | [What behaves otherwise](../deployment/upgrading.md#from-100-beta5), `TestUpgrade` from all five versions. Nothing was removed from the API |
| At least three different passes after the last large change without a gap of high weight | Met: [22 to 26](SECURITY-IMPLEMENTATION-LOG.md#passes), five of them, two about authorization and security by readers of their own. They found two gaps of medium weight in published versions, and faults in our newest corrections |
| Prepared for an examination | [For examiners](../security/examination.md). **It has not taken place** |

Findings that the [policy](../security/incident-response.md) keeps back until a version corrects them are not in this folder.

## How sure is what

| State | What |
|---|---|
| Built and tested | Everything in the registers that is called corrected |
| Built, not fully tested | Behaviour between organizations that attack each other for weeks; timing of recovery |
| Tested with stand-ins only | [Providers, devices, directories, proxies](SECURITY-TEST-EVIDENCE.md#what-is-proven-by-stand-ins-only) |
| Blocked from outside | Accounts at NuGet, Packagist and npm; provider accounts; devices; an examination |
| Left out on purpose | [Deferred](DEFERRED-SECURITY-FINDINGS.md) |
| Waiting for the owner | Below |

## What the owner decides

1. **When the next version is released. It should be soon**: published versions have gaps of medium weight that are corrected only here. It would be 1.0.0-beta.6. Migrations 16 to 20 only add.
2. Advisories for these gaps, with that version, and whether CVE numbers are asked for.
3. Who examines the security. After this cycle it is worth more than another one of our own.
4. Accounts at NuGet, Packagist and npm.

## Next

1. The release, and the advisories.
2. An [examination](../security/examination.md), with the client libraries and the newest code first.
3. A first application for a month.
4. Then what people who use it miss. Of what is known: [wishes that wait](DEFERRED-SECURITY-FINDINGS.md#wishes-that-wait).

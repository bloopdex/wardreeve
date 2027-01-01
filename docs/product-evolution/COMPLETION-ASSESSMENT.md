# Completion assessment

Where Wardreeve stands after this cycle, as of 2027-01-01, on the branch `product-evolution`. Since then it was merged and, on the same day, released with 1.0.0-beta.5; what follows is as it was written before. The [assessment before](../product-completion/COMPLETION-ASSESSMENT.md) stays as it was written.

**Verdict.** The gaps of high weight that were found are closed, and the last passes found only small ones. It stays a **beta for evaluation**: nobody outside has examined it, it has not run anywhere for real, and six of its seven languages have been read by nobody who speaks them. More code does not change that.

## The criteria

| Criterion | State |
|---|---|
| Interface, mails and reasons in several languages, right to left included | Built and [tested](INTERNATIONALIZATION-ROADMAP.md#coverage). **Translations unchecked**, and the product says so |
| More libraries and frameworks | C#, PHP and eleven more frameworks, [built and tested](SDK-AND-INTEGRATION-ROADMAP.md). **Not published** |
| Authentication, authorization, governance, machine identity, privacy, operations looked at again | [Passes 3 to 24](IMPLEMENTATION-LOG.md#passes) |
| Gaps in security corrected, with a test that fails without the correction | [Register](SECURITY-AND-RELIABILITY-REGISTER.md); T101 to T107 in the [threat model](../security/threat-model.md) |
| Nothing breaks for those who have beta.4 | Nothing removed from the API, `TestUpgrade` from all four versions. What behaves otherwise: [updating](../deployment/upgrading.md#from-100-beta4) |
| At least three different passes after the last substantial change without a gap of high weight | Met: 21 to 24. They still found three small faults, so expect that somebody else finds more |
| Prepared for an examination | [For examiners](../security/examination.md). **It has not taken place** |

## How sure is what

| State | What |
|---|---|
| Built and tested | Languages as software, six libraries, frameworks, audit retention, reminders, applications list, reviews with names, notices, GitHub Actions as proof, key instead of secret with Keycloak |
| Built, not fully tested | The sentences of six languages; Arabic with a screen reader |
| Tested with stand-ins only | [Providers, GitLab, Kubernetes, phones, directories](TEST-EVIDENCE.md#what-is-proven-by-stand-ins-only) |
| Blocked from outside | Registries, provider accounts, devices, a key service, an examination |
| Left out on purpose | [Deferred and rejected](DEFERRED-AND-REJECTED.md) |
| Waiting for the owner | Below |

## What the owner decides

1. Merge pull request 10, then 11, and release 1.0.0-beta.5. **It should not wait long:** the published versions have gaps that are corrected here and in the cycle before.
2. Whether [advisories](../security/incident-response.md) are published for them, with the release.
3. Accounts at NuGet, Packagist (which wants a repository of its own for PHP) and npm.
4. ~~Dismissing CodeQL alert 15~~: [done, with reasons](DEFERRED-AND-REJECTED.md#checked-and-left-as-it-is), and a leak beside it corrected.
5. Merging Fieldnote's pull request 1, after the release.
6. Who reads the translations, and who examines the security.

## Next

[Evidence before features](../project/feature-roadmap.md): an examination, a first application for a month, a reader for each language, real providers. Then what people who use it miss; of what is known, writing accounts into other applications is asked for most.

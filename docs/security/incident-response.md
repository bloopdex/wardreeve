# When a vulnerability is reported

What the maintainers do, in this order. It was [rehearsed](#rehearsal) with a real defect.

| Step | Within | What | Done when |
|---|---|---|---|
| **1. Receive** | 1 day | Reports come through GitHub, *Security*, *Report a vulnerability*. If one arrives as a public issue: thank, move what it says to a private advisory, and take the details out of the issue | The reporter has an answer, at the latest after 7 days |
| **2. Confirm** | 3 days | Repeat it against the newest release, not against `main`. No guess: a script or test that shows it | It can be repeated, or the reporter was asked for what is missing |
| **3. Assess** | the same day | Who can do it, what they gain, which versions, whether there is a way around it. CVSS 4.0 as a common language. Is somebody using it already? | Severity and affected versions are in the draft of the advisory |
| **4. Fix** | critical 2 days, high 7, others with the next release | A test that fails first. Look for the same mistake elsewhere. For high and critical: in the private fork of the advisory, so that the change does not tell the world before there is a release | The test passes, and the whole pipeline |
| **5. Release** | the same day | An ordinary [release](../maintenance.md): changelog under *Fixed*, all checks, all published files tried again | The new version can be downloaded |
| **6. Tell** | the same hour | Publish the advisory: what, who is affected, what to do, a way around it for those who cannot update. Ask GitHub for a CVE from medium upwards. Credit the reporter if they like | Dependabot and `govulncheck` of users can find it |
| **7. Learn** | 1 week | Why did no test find it? Add that kind of test, a line in the [threat model](threat-model.md) | It is in the repository |

**If a key or credential of the project leaked:** withdraw it first, ask questions later. Signing keys of a tenant: [operations](../administration/operations.md#keys). Accounts at GitHub, PyPI and
Maven Central: end all tokens and sessions, change the password, look at what was published since, and withdraw false versions there.

**If somebody's installation was attacked:** the [audit log](../administration/README.md#audit-log) and its checkpoints tell what was done; suspend the account, end its sessions, rotate the signing
keys and client secrets that it could read, and keep a copy of the database before cleaning up. If nobody knows whose sessions or tokens were taken, sign out everybody: *Sessions*, *Sign out everybody*, or `wardreeve session end --everybody --api-tokens`.
If it was an identity provider, [switch it off and sign out those who came through it](../authentication/providers.md#when-a-provider-was-taken-over).
It holds at once here. Applications and agents are told in the background, up to 10,000 sessions a minute, and what checks access tokens by itself believes one until it runs out, after five minutes unless a client was set to more; so do agents for what an application got without its person, if their session was over before. Passwords, passkeys and
client secrets stay as they are: change those that were taken as well.

## Severity, with examples from this product

| | Example |
|---|---|
| Critical | Signing in as somebody else; reading another tenant; a permit where the rules refuse |
| High | More rights than one was given; a withdrawn credential that goes on working beyond its stated limit |
| Medium | A protection that does not do what the page says; learning who has an account |
| Low | Needs the rights that it gives; a message that says too much to an administrator |

## Rehearsal

On 30 December 2026, with a defect that was really there: nobody could remove their own passkey in 1.0.0-beta.1 and beta.2. The maintainers had found it themselves the same night, so the
report was a made-up message with what a user would know: "I lost my phone, removed its passkey, got an error, and it is still in the list."

| Step | What was done | Result |
|---|---|---|
| Receive | Checked that private reporting is switched on for the repository | It is. The message itself was not sent through the form: that needs a second GitHub account |
| Confirm | A test that removes a listed passkey, run against the source of the tag `v1.0.0-beta.2` | Failed as reported, within a minute: "There is no such endpoint" |
| Assess | Needs the lost device and its PIN or finger, and the owner has seen an error. Everybody's passkeys, both versions. Way around it: an administrator removes the sign-in methods | Medium, CVSS 4.0: 5.3 |
| Fix | `TestRemovePasskey` and `TestKeyID`, which fail without the fix. Looked for other IDs that are bytes and stand in addresses: none | On the branch of the next release |
| Release | With 1.0.0-beta.3 | [Release record](../project/HANDOFF.md#release-record) |
| Tell | Advisory drafted privately at GitHub, [GHSA-r9vr-5f3g-hjmf](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-r9vr-5f3g-hjmf), with a way around it, and published with the release | In the changelog too |
| Learn | The tests removed passkeys by an ID that they knew, not by the one in the list. The rule is now: a test uses what the previous answer gave it | Written here |

**What the rehearsal changed:**

- The fix was visible on a public branch for hours before the release. For this severity that is acceptable, and now it is written down for which it is not (step 4).
- It happened again with 1.0.0-beta.5, and this time with three defects of weight *high* ([advisories](../product-completion/SECURITY-GAP-REGISTER.md#advisories)): their corrections were public for up to a day before the release. That is against step 4. Nobody is known to use the product yet, which is no excuse for the next time: a defect of this weight that
  is found while other work goes on leaves that work, and gets a release of its own.
- There was no list of who does what, only four lines in [maintenance](../maintenance.md). This page replaces them.
- **Still open:** one person does all of it. If they are away, nobody answers ([R1, R7](../project/risk-register.md)).

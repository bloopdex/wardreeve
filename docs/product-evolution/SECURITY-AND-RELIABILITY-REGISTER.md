# Security and reliability register

What was found in this cycle, and what became of it. Found by the authors, by comparing with others' published mistakes and with standards, and by programs that read the code without knowing our reasons. **No person outside has examined Wardreeve, and nothing here is a certificate.**
What was corrected before is in the [register of the last cycle](../product-completion/SECURITY-GAP-REGISTER.md).

## Corrected, and possible in published versions

Weight as in [incident response](../security/incident-response.md). Released with 1.0.0-beta.5, each with an [advisory](../product-completion/SECURITY-GAP-REGISTER.md#advisories) where it was a gap.

| Gap | Versions | Who could use it | Weight | Commit | Test, which fails without the correction |
|---|---|---|---|---|---|
| **One identity provider got the answer of another**, for applications with sign-in pages of their own: the short name of the provider was not compared when the answer was passed on (mix-up, [draft with new advice for OAuth](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics-update-03)) | beta.4 | A dishonest provider among several of one organization, and somebody who chooses it: it signs in as the person at the other | Medium | `2f6558b` | `TestOwnPagesProvider` |
| The secret name of a sign-in on own pages also opened it on the hosted pages, against [ADR-037](../adr/037-application-owned-sign-in.md) | beta.4 | Whoever already has that name. No more than the application itself could do | Low | `2f6558b` | `TestOwnPagesPassword` |
| After signing out, people were sent to an application that had been switched off | beta.1 to beta.4 | Whoever took over its address | Low | `15c63af` | `TestLogout` |
| No mail when a provider was connected, an API token made, or an administrator changed address or phone number | beta.1 to beta.4 | Whoever was in an account once stays in unnoticed | Medium | `a0e1544` | `TestOwnAccount`, `TestLinking` |
| **Old secrets of a client counted again** after it changed to a key and later back to a secret, also one given up because it had leaked | beta.1 to beta.4 | Whoever has an old secret, if somebody changes back | Medium | `1ef75b1` | `TestSecretOrProof` |
| A key or a trusted platform of a client, and another person's address, could be changed without a recent sign-in, unlike a secret or an invitation | beta.1 to beta.4 | Whoever finds an administrator's browser open | Low | `1ef75b1` | `TestSecretOrProof`, `TestCallers` |
| What was decided in a review while somebody closed it was stored and not carried out | beta.1 to beta.4 | Nobody on purpose | Low | `1ef75b1` | `TestReviewRules` |
| What a person downloads about themselves lacked the decisions about them | not published | – (duty to inform) | Low | `b57dc77` | `TestPersonalData` |

## Corrected before it was ever published

| Gap | Weight | Commit | Test |
|---|---|---|---|
| The check of the audit log did not notice a hole in the middle, once logs could be shortened | High | `b57dc77` | `TestShorten` |
| The library for C# took an audience with a slash at its end for the same as one without | Medium | `b57dc77` | Shared cases |
| After a new password or a registration, people were led to the home page that a client had written about itself: a place for a false page | Medium | `2f6558b` | `TestPublishedClient` |
| A key for providers named the token endpoint as its audience, which [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070) warns of; now the issuer comes first | Low | `2f6558b` | `TestKeyInsteadOfSecret`, `TestKeycloak` |
| The hourly look for unused accounts never finished with 50,000 people who have tokens; the reminders neither, if statistics were missing | Medium | `c3ba94f` | `TestLargeHousekeeping` |
| *Use a secret* in the console took the trust away first and made the secret second. If the second was refused, the program was locked out | Medium | `1ef75b1` | `TestSecretOrProof` |
| If the list of leaked passwords did not answer, the log held five characters of the SHA-1 of the password that somebody had just chosen | Low | `fbb6b0a` | `TestBreachedPasswords` |
| The notice about a new phone number went to the new address, if both changed together | Low | `1ef75b1` | `TestOwnAccount` |
| What was delegated or approved for an object outlived it, and counted for an object or application that got the same name later. Found after the cycle, while preparing 1.0.0-beta.5, like the next two | Low | `9e2d909` | `TestDeletedObjectsLeaveNoAuthority` |
| The approval of somebody who was suspended, or had lost the right to approve, still counted together with the next one; and a role was granted that could no longer be requested | Low | `9e2d909` | `TestApprovalsOfThisMoment` |
| The review of a group left out its managers, who have all that its members have | Low | `9e2d909` | `TestReviewAndAnalysis` |

## Reviewed and left

| Concern | Judgement |
|---|---|
| An application that does not pass on the browser's address: all its people count as one network, and one attacker makes them wait | [Written where the calls are described](../authentication/own-pages.md#what-your-application-has-to-do), and ADR-037 corrected, which had said it the other way round. Refusing such calls would break applications of beta.4; dropping the limit would help whoever tries one password with many accounts |
| The limit of requests for each address on hosted pages does not hold for `/api/v1/login` | The caller there is one server for many people. Limits for each account, for guesses from one network and for the rate of a tenant hold |
| A token bound with DPoP or mTLS is taken in `POST /api/v1/login` without its proof | Only from the client it was issued to, which has proven itself |
| Members of a group can be changed without a recent sign-in, although a group can hold a role | Daily work of many who only keep one group. Nobody can add somebody to a group that holds more than they hold themselves, and the audit log has it |
| CodeQL alert 15 | A false one, [and why](DEFERRED-AND-REJECTED.md#checked-and-left-as-it-is); dismissed on 1 January 2027 |

## Reliability

| What can break | State |
|---|---|
| Database away, restarted, a standby | Corrected and tested in the cycle before: [reliability](../reliability.md) |
| Update from each published version while the old one serves | `TestUpgrade`, all four, with migrations 13 to 15 |
| A large tenant | `TestLargeTenant`, and now the hourly work |
| Things that end in silence | Certificates (metric), secrets of providers, API tokens (mail, overview, event), signing keys (change by themselves) |

## Open, for the owner

Whether advisories are published for the first table and for the [thirteen before it](../product-completion/SECURITY-GAP-REGISTER.md#corrected-since-100-beta4); the release that contains the corrections; an examination by others, [prepared](../security/examination.md).

# Authentication security gap register

The comparison with NIST SP 800-63B-4, OAuth and WebAuthn, point by point, is in the [conformance record](../security/conformance.md#nist-sp-800-63b-4). It is a comparison by the authors. **Wardreeve is not evaluated against any of them.**

| ID | Gap | Since | Weight | What became of it | Test |
|---|---|---|---|---|---|
| AUG-01 | **A provider that was switched off or removed could finish sign-ins** for up to 15 minutes, and nothing ended the sessions it had opened | beta.1 | Low | Asked again when the answer comes and when the sign-in ends; one step ends its sessions | `TestSwitchedOff` |
| AUG-02 | A directory that was switched off while it checked a password still connected or created an account. It let nobody in | beta.1 | Low | The same question, in the one place where accounts come from | `TestSwitchedOff` |
| AUG-03 | **A passkey with a key of any size**: 20 seconds of a processor for each sign-in, for anybody with an account | beta.1 | Medium | 16 KiB for an answer | `TestPasskeys` |
| AUG-04 | **The filter of a directory could end the process**; a directory could send 2 GiB, or any number of smaller messages | beta.1 | Medium | 1000 bytes; 8 MiB and 20 seconds for an answer | `TestHostileDirectory`, `TestTalkativeDirectory` |
| AUG-05 | Recovery codes had 50 bits; the standard asks for 64 | beta.1 | Low: behind a slow hash and a limit | 74 bits | `TestSecondFactorCodesWorkOnce` |
| AUG-06 | No notice when recovery codes were replaced | beta.1 | Low | Mail | `TestOwnAccount` |
| AUG-07 | A password of 8 characters, allowed because of a second factor, stayed when the factor went | beta.1 | Medium | Replaced at the next sign-in | `TestShortPasswordAlone` |
| AUG-08 | Nobody saw which clients are unused and which secrets are old | beta.1 | Low | *Insights*, last use | `TestUnusedClients` |
| AUG-09 | **Keys and descriptions of others were kept without an end**: gigabytes for somebody who wants it | beta.1 | Medium | 2000 sets, 100 keys, only the keys | `TestKeysTakeLittleRoom` |
| AUG-10 | **A connection to the database waited for somebody else's server** when a client proved itself with a key at an address | beta.1 | Medium | Keys are read before the transaction | `TestClientAuthentication` |
| AUG-11 | One organization could take every place for comparing passwords | beta.1 | Medium | Three quarters at most | `TestHashesLeaveRoom` |
| AUG-12 | Failed proofs of clients were recorded without a limit | beta.1 | Low | A limit for each network | `TestClientAuthentication` |
| AUG-13 | A provider's notice of signing out was remembered until the end it named, also the year 9999 | beta.5 | Low | A day | `TestEndedAtTheProvider` |
| AUG-14 | The first limit for directories began anew whenever *we* wrote, and with TLS 1.3 the other side can make us write | Not published | Medium: 600 MiB in 2.7 seconds | Counted above the encryption, for each question | `TestLDAPEncrypted` |
| AUG-15 | The same limit, before that, counted for a connection. The regular comparison asks about everybody over one connection, and would have ended after some thousand people | Never published | High for who has so many: people who left would have kept their access | For each question | `TestTalkativeDirectory` |
| AUG-16 | The regular comparison with a directory kept what it says about everybody until the end | beta.1 | Medium: 4 MiB for each person, if the directory wants | One at a time | Measured by the reader, and no test of its own |
| AUG-17 | **A change of the password that the sign-in asks for left offline access and API tokens**: after a leak, a temporary password, or its age | beta.1 | Medium: this is the change after a leak | The same as on the account page: everything ends | `TestOldPasswordsEnd` |
| AUG-18 | **Ending a session from the list left the offline access that an application got in it.** The page says *End any you don’t recognize* | beta.1 | Medium | Everything from that session ends | `TestOwnAccount` |
| AUG-19 | Agents heard when a session ended, and not when only what an application had was taken back: a withdrawn consent, a refresh token used twice, a new password | beta.3 | Low: until the access token runs out | They hear of both. One function takes back, instead of five places | `TestTokensFollowTheRules` |
| AUG-20 | **What was given in the very moment in which everything ended stayed**: an API token, offline access, a token for a delegation | beta.1 | Medium | Whatever outlasts a session is made while that is held | `TestNothingIsGivenWhileItEnds`, `TestNothingIsLeftBehind` |
| AUG-21 | Tokens for delegations survived a new password, and nobody was told that one was made | beta.1 | Low | They end, and there is a mail | `TestNothingIsLeftBehind` |
| AUG-22 | Each use of a dead refresh token counted as a change of the organization: all changes waited for it, and agents asked what was new | Not published | Low | Only the first does | `TestNothingIsGivenWhileItEnds` |
| AUG-23 | **An invitation outlived the arrival of the person, and got past their second factor** | beta.1 | Medium: needs the mailbox, within 72 hours | It ends when the account becomes active, and asks for the second factor | `TestInvitationAfterArrival` |
| AUG-24 | Wrong codes by mail and wrong codes of an app had one count. A stranger could fill it, and a right code by mail emptied it | beta.1 | Medium where codes by mail are allowed | One for each kind | `TestStrangerCannotLockOut` |
| AUG-25 | A provider's unconfirmed address was written into the new account, and nobody else could have it | beta.1 | Medium where anybody can register at the provider | It waits for its link | `TestLinking` |
| AUG-26 | Connecting an account went on after the session had ended | beta.1 | Low | It needs the session to the end | `TestLinking` |
| AUG-27 | Each spelling of a name had guesses of its own, if the directory took them for one person | beta.1 | Medium if it does | The entry counts | `TestLDAP` |
| AUG-28 | A link for registering worked for a day after registration was closed | beta.1 | Low | It says that registration is closed | `TestInviteAndSignUp` |
| AUG-29 | The page for consent named the client's own application, also when the access was for another one; what was allowed for one counted for both | beta.1 | Low: an administrator has to allow the client both | It names the other one, which is asked about by itself | `TestLoginAndConsent` |
| AUG-30 | A refused change of a published client's description was forgotten after the answer, so the old one worked again for some seconds | beta.3 | Low | The refusal is kept | `TestPublishedClientRefusals` |
| AUG-31 | `..` as an ID led the library for Python to another address, in the worst case the one that deletes the account; the one for Go with a client of one's own | beta.1 | Medium where people may delete their accounts | Refused in all six | `TestNothingGoesElsewhere` and its like |
| AUG-32 | An account without a token acted as the application, in four libraries | beta.3 | Low | Refused | The same |
| AUG-33 | Secrets in what Python, Java and Go print of a sign-in or a question | beta.1 | Low | Left out | `TestNothingGoesElsewhere`, `ContractTest` |
| AUG-34 | Mail and page for confirming an address did not say for which account | beta.1 | Low, Medium where anybody can register | They name it | `TestChangeEmail` |
| AUG-35 | A port in the address of a request got into mailed links, for tenants with a host name of their own | beta.1 | Low | The port of the configuration | `TestRouting` |
| AUG-36 | The list of allowed applications said *see your account* for what also changes the name and ends sessions; two questions in the console promised that all tokens end at once | beta.1 | Low: untrue | The words of the page for consent; what stays valid, and how long | Read |
| AUG-37 | The name of an organization, and in new code the username, could carry a link into mails to strangers | beta.1 | Low: an administrator of a tenant, on a server for many | Such names are refused, or left out of the mail | `TestLeaving`, `TestChangeEmail` |
| AUG-38 | The download of one's own data had the network address and browser of administrators | beta.2 | Low | Without them, as on the page | `TestLeaving` |
| AUG-39 | **A file that is not encrypted was restored like an encrypted one.** Whoever can write where the backups are could put their own there | beta.3 | Low: that access, and an operator who overlooks a line | It needs `--plain` | `TestBackupAndRestore` |
| AUG-40 | The failure of a webhook said which inner address a name has | beta.1 | Low | Only that it is not allowed | `TestResolvedAddressIsChecked` |
| AUG-41 | A change through SCIM crossed the end of its token; a `PUT` without `active` brought a suspended person back | beta.1 | Low | As the API; the status stays | `TestSCIM` |

AUG-09 to AUG-14, AUG-16 and the rest of AUG-04 were found by a reader without our assumptions, in code that is older than this cycle and that our own passes had gone through more than once. So were AUG-20 to AUG-28, by two others.

## Looked at, and nothing found

| What | How |
|---|---|
| Every query of a sign-in and of a request for tokens fails once | `TestEveryQueryOfASignInMayBeTheLast`, `TestEveryQueryForTokensMayBeTheLast`. Without the line that stops at a failed count, the first one fails: the test notices |
| Keys of clients, providers and DPoP of any size | The JOSE library refuses large ones. A limit of our own was written, found to be unnecessary, and taken out again |
| SAML: comments in names, size, depth, inflated messages | Limits in the libraries, and 1 MiB for a message |
| The `state` in six libraries | Each compares it with the browser's own |
| Sessions that gave offline access | Ending what came through a provider reaches their tokens too |

## Where we differ from the standard, and stay

100 wrong passwords *a day*, not in total, because otherwise anybody could lock anybody out. One address for notices. Level 3 is not offered. Mail codes as the first factor, if an organization wants them. Reasons: [conformance](../security/conformance.md#nist-sp-800-63b-4).

## Machine identity

Nothing was wrong; the limits are written down in [workloads](../integrations/workloads.md): a platform's token can be shown again while it is valid, because platforms issue them so; certificates are not checked for revocation, so a lost one has to be taken from the client.

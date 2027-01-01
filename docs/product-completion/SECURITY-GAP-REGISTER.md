# Security gap register

What was found by comparing Wardreeve with the published mistakes of others and with OWASP ASVS 5.0, what was corrected, and what stays. Found by its authors: **no one outside has examined it, and nothing here is a certificate.**

## Corrected since 1.0.0-beta.4

All were possible in published versions, 1.0.0-beta.1 to beta.4, unless it says otherwise. Released with 1.0.0-beta.5. The threat is the row in the [threat model](../security/threat-model.md).

| Gap | Who could use it | Weight | Commit | Test |
|---|---|---|---|---|
| Refresh tokens went on after an assignment was taken away | Whoever lost access, for up to the life of the token | High | `91b5327` | `TestAssignmentCountsLater` |
| A code by SMS instead of a passkey or app, where SMS is on | Password and phone number stolen | High | `63f56d9` | `TestTextMessages` |
| A registration prepared for somebody else, where anybody may register | A stranger who knows an address | High | `9221a16` | `TestInviteAndSignUp` |
| A begun sign-in survived a new password, a recovery, the end of all sessions | Whoever knew the old password, 15 minutes | Medium | `94f8078` | `TestBegunSignInsEnd` |
| A database standby could answer decisions | Nobody on purpose; a wrong address in the setup | Medium | `c29a847` | `TestFailover` |
| Of two changes to one object at once, one was lost, also one that took something away | Chance | Medium | `9221a16` | `TestChangesAtTheSameTime` |
| One account stopped the comparison with the directory, so people who left stayed | Chance | Medium | `f8962f1` | `TestLDAP`, `TestLastOwnerComesWithoutTheGroup` |
| One tenant's webhook or directory that never answers kept all others waiting | An administrator of any tenant | Medium | `91641ef` | `TestSlowReceivers`, `TestSlowDirectory` |
| Nothing ended all sessions at once | The operator, at an incident | Medium | `d4fc2a5` | `TestSignOutEverybody` |
| The audit log named a stolen token's owner, not the token | The operator, at an incident | Medium | `a2d17d1` | `TestAuditSaysWithWhat` |
| Sessions went on after a sign-out at the provider | Whoever sits at the browser | Medium | `a2d17d1` | `TestEndedAtTheProvider` |
| Deleting a person fails or keeps all changes waiting, once the decision log is very large | Chance; a right of the person who wants to be forgotten | Medium | `34701de` | `TestLargeTenant` |
| Imported password hashes of any cost | In published versions only the operator, with a changed file for `wardreeve tenant import`; without the limits, with the import of users that is new in beta.5, an administrator of any tenant | Low | `9221a16` | `TestImportUsers` |
| Whoever hung up kept the keys of an outside client or provider from everybody | A stranger who knows the ID of a client with keys at an address | Medium | `368d62a` | `TestKeysOfSomebodyWhoLeft`, `TestKeysOfTheServer` |
| Codes by mail where they are off; old recovery links; codes to an old address; an address with a wide @ | Narrow | Low | `63f56d9`, `d7d1fbd` | `TestNoCodesByMail`, `TestRecoveryEndsOtherLinks`, `TestChangeEmail` |
| Compiled policies filled the memory | An administrator who publishes for months | Low | `f964664` | `TestFewVersionsAreKept` |
| Known keys of the server were accepted for longer than an hour while it was away, in the Go and Python libraries | Who has a withdrawn signing key, and the server is away | Low | `368d62a` | `TestKeysOfTheServer` |
| Somebody who may only edit accounts could mark a stronger person's phone number as confirmed | An administrator of accounts, where SMS is on | Low | `368d62a` | `TestConfirmedByOthers` |
| A claim named `ACR` was read like `acr` (never published) | An administrator of the tenant | Low | `e750daf` | `TestClaims` |

### Advisories

Published with 1.0.0-beta.5, for both registers. Older versions keep these gaps.

| Advisory | About | Severity | Versions |
|---|---|---|---|
| [GHSA-g2hq-hm2j-g6gp](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-g2hq-hm2j-g6gp) | Tokens after access to an application was taken away | High | beta.1 to beta.4 |
| [GHSA-69pf-39ff-4fpj](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-69pf-39ff-4fpj) | SMS instead of a passkey or an app | High | beta.1 to beta.4 |
| [GHSA-9hg8-xfff-hqj8](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-9hg8-xfff-hqj8) | Registration prepared for somebody else | High | beta.1 to beta.4 |
| [GHSA-c5g9-3cvc-3p55](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-c5g9-3cvc-3p55) | Begun sign-ins after a new password | Medium | beta.1 to beta.4 |
| [GHSA-mjcc-mxjc-8m92](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-mjcc-mxjc-8m92) | Mix-up of identity providers on own pages | Medium | beta.4 |
| [GHSA-fw5g-r49f-9ccm](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-fw5g-r49f-9ccm) | Old secrets of a client | Medium | beta.1 to beta.4 |
| [GHSA-q898-fv79-94px](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-q898-fv79-94px) | Receivers and directories that do not answer | Medium | beta.1 to beta.4 |
| [GHSA-54vj-2jrw-j99h](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-54vj-2jrw-j99h) | Keys of outside clients and providers | Medium | beta.1 to beta.4 |
| [GHSA-5w6w-4vxp-xg7q](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-5w6w-4vxp-xg7q) | Comparison with a directory that stopped | Medium | beta.1 to beta.4 |
| [GHSA-f38x-23xh-5q8j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-f38x-23xh-5q8j) | Two changes at once | Medium | beta.1 to beta.4 |
| [GHSA-rv8v-p38x-5hqw](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-rv8v-p38x-5hqw) | Answers from a standby | Medium | beta.1 to beta.4 |
| [GHSA-q97m-rxm9-g52r](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-q97m-rxm9-g52r) | Keys older than an hour in the Go and Python libraries | Low | beta.1 to beta.4 |
| [GHSA-76fg-8x2x-353j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-76fg-8x2x-353j) | Eleven smaller gaps together | Low | beta.1 to beta.4 |

Without an advisory, because nothing was broken that had been promised: signing everybody out at once, the token in the audit log, sign-out at a provider, and the mails about new ways into an account are protections that did not exist before. Also none:
the limits for imported hashes and for compiled policies, which only the operator or an administrator could reach to their own harm, and deleting a person in a very large log, which failed with an error that was seen.

## Mistakes of others, looked for here

Published advisories of 2026 of Keycloak, Zitadel, authentik, Ory, better-auth, Logto, OpenFGA and SpiceDB, by class.

| Class | Here |
|---|---|
| The answer of a provider is accepted in another browser or for another provider | Bound to the browser's own flow, by state, nonce and PKCE; an address per provider; `iss` is compared |
| An account is taken over by an address that the provider did not prove | Joining only with a trusted domain, proven on both sides, and never for people with administrative rights |
| Token exchange widens rights | Only access tokens, for the caller's own audience; scopes can only shrink; each application that is concerned is asked |
| Secrets of providers can be read or sent elsewhere | Never shown; another address needs the secret again |
| A one-time value works twice at the same moment | One statement decides: `TestParallelRedemption`, `TestLinksWorkOnceInParallel` |
| Unlimited work: imports, archives, documents, SAML | Limits before the work begins |
| Lists show what a check would refuse | Each candidate goes through the ordinary check |
| Another tenant is reached with its ID | `TestTwoTenants` calls every route; row-level security behind it |
| Inside addresses through webhooks or metadata | One client with a check of the address that is really connected to; receivers' answers are never shown, only their status |
| A device code is allowed without asking | The page always asks and shows the code |
| Groups of a provider give more than the rules allow | Separation of duties and the last owner count there too |
| An error or a timeout permits | 503, never a permit: `TestWhatIsMissingRefuses`, `TestLimitsAndFailuresRefuse` |
| The return address is not checked | Only addresses of this server or registered ones |

## ASVS 5.0, where it is not followed

All 17 chapters were read against the code. Level 1 and 2 are broadly met; we do not claim a level. What differs:

| Requirement | State | Why it stays |
|---|---|---|
| 6.2.10 No maximum age of passwords | Off by default; can be set | Some rules demand one |
| 11.1.2, 11.1.4 A list of cryptography in use | Said in [ADR-013](../adr/013-keys-and-cryptography.md) and [security](../security/README.md), not as an inventory | Few algorithms, in two places |
| 3.4.1 HSTS for subdomains | Two years, without `includeSubDomains` | Other hosts of the domain belong to the operator, who can add it in a proxy |
| 6.3.5 (level 3) Notice of failed attempts | Only of new devices and changes | Strangers could cause mails at will; the events are in the audit log |
| 6.3.6 (level 3) No mail as a factor | Off by default, never beside something better | For people without anything else |
| 6.4.6 (level 3) Administrators do not know passwords | They can set a temporary one, which has to be changed at once | Places without mail |
| 3.4.7, 12.1.4, 12.1.5 (level 3) Reports of the content policy, OCSP stapling, encrypted client hello | Not there | A proxy in front does them |
| 13.3 (level 3) Keys in hardware | Not there | Needs a KMS or HSM to build against |
| 10.4.12 (level 3) Response mode per client | Not there | `code` only; the modes do not differ in what they reveal to us |
| 3.4.8 A window of its own | Console and account pages | Applications may open the sign-in pages in a window and wait for it |

## Known, and open

| Gap | Impact | Risk | Needs | Recommended |
|---|---|---|---|---|
| Nobody outside has examined it | Mistakes that its authors do not see | High | Money or a volunteer | Before accounts that matter: [where to begin](../project/security-readiness.md#where-an-examiner-should-begin) |
| Signed access tokens work until they end, for whoever only checks the signature | 5 minutes after an end | Low, by design | | `check` or introspection where that is too long |
| The decision log drops entries under extreme load, of any tenant | Refusals missing in the log; a metric counts them. Decisions and the audit log are not affected | Low | | Alarm on the metric; limits per tenant |
| Master key in a file or variable | Whoever reads it and the database reads all secrets | Medium | A KMS | Build when an account is there |
| A policy cannot see a trusted address of the person | Rules by network only for administration | Low | | A gateway in front |
| Tenants on one host name share a browser origin | A flaw in one page would concern all | Low | | Host names of their own, [as recommended](../limitations.md#tenants) |

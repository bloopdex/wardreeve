# Discovery log

What was looked for, from which side, what came of it, and what was decided. Baseline: 1.0.0-beta.4. All of it happened on 2026-12-30 and 2026-12-31; commits are on the branch `product-completion`.
Each pass went through the [matrix](MASTER-CAPABILITY-MATRIX.md) again. "Material" means of high or medium weight.

| # | From which side | Material findings | Lesser findings | What was done |
|---|---|---|---|---|
| 1 | What comparable products can do, and the matrix of the mandate: life of accounts and tenants | Accounts could not end by themselves; tenants could not be deleted; people could not take their data with them | Remembered browsers for ever | `6c145c9`, [ADR-042](../adr/042-ends-of-accounts-and-tenants.md) |
| 2 | Standards of 2026: MCP, protected resource metadata, claims | Assistants could not sign in without registration; **an assignment that was taken away did not end refresh tokens** | Attributes in tokens; second factor asked again | `91b5327`, [ADR-043](../adr/043-clients-that-nobody-registers.md) |
| 3 | Moving in from elsewhere; many hands at once | No import; changes at the same time could be lost; **a registration could be prepared for somebody else**; imported hashes of any cost | Networks, known passwords, notices of dead receivers, WebAuthn signals | `9221a16`, [ADR-044](../adr/044-changes-at-the-same-time.md) to [046](../adr/046-networks-for-administration.md) |
| 4 | Security advisories that peers published in 2026, one class after the other | **A code by SMS could replace a passkey**; an address counted before it was proven; old recovery links lived on; lists ended in silence | Look-alike @ | `63f56d9`, [ADR-047](../adr/047-an-address-counts-when-proven.md) |
| 5 | What administrators do by hand | No setup in files; mails in fixed words | A taken username was a dead end | `8f43cde`, `6a6b3da`, [ADR-048](../adr/048-setup-in-files.md) |
| 6 | Each edge case of the mandate against a test | **A standby could answer decisions**; two first arrivals at once, one failed | | `c29a847` |
| 7 | State of half-finished sign-ins; amounts of data | **A begun sign-in survived a new password**; cleanup and export stopped at the statement limit | Codes to an old address | `94f8078`, `d7d1fbd` |
| 8 | Others' software and strange input: the official MCP client, every route with what nobody expects, fuzzing | None | A 503 that should be 400, paths with `%2F` | `6503fb6`, `ec8a30b` |
| 9 | The life of each thing: who may make, change, end it, and what ends with it | **One account could stop the directory sweep for all**; the last owner could be locked out by a group | | `f8962f1` |
| 10 | [OWASP ASVS 5.0](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0), all 17 chapters | Nobody could sign out everybody at once | Claims in another spelling; a parameter given twice; the policy for windows | `d4fc2a5`, `e750daf` |
| 11 | The [edge cases](EDGE-CASE-CATALOG.md), one scenario after the other | None | End of the TLS certificate as a metric; two missing tests | `8431174`, `944c6f8` |
| 12 | What others released lately, and the checklist of enterprise buyers | The log did not say with which token; a sign-out at the provider did not count here | | `a2d17d1` |
| 13 | OWASP API Top 10 and Non-Human Identities Top 10; the methods of the four libraries side by side; FAPI 2.0 | **None** | None | |
| 14 | A tenant of 100,000 people, 500,000 sessions, 3 million events | The overview took 7 s, and failed for 90 days; "what did this person do" read the whole log | | `86a3bbd` |
| 15 | Who can keep whom waiting | **A webhook that never answers delayed everybody's mails; a slow directory everybody's regular work** | Codes behind thousands of invitations | `91641ef` |
| 16 | What all tenants, servers and versions share: memory, locks, clocks, the time between two versions | **None** | Compiled policies were kept for ever; two notes for updating | `f964664`, `8c447ef` |
| 17 | An outsider's reading of everything changed since beta.4: about 4,000 lines of the server, by the questions of the threat model; every address of the API in the documents against the description | **None** | None | |
| 18 | A bad night: the runbooks against each failure in the [reliability](../reliability.md) table; known vulnerabilities in what is used; news of this month | **None** | Invisible characters in two tests | `16865d1` |

| 19 | The whole test suite on what was thought to be final | **After a restart of PostgreSQL, a server with more than four idle connections answered 503 although the database was back** | | `45525e9` |
| 20 | The same kind of mistake elsewhere: every limit, every second try, everything that is kept for all | **Whoever hung up kept the keys of an outside client or provider from everybody** | Directories waited an hour after an outage; libraries kept old keys too long | `368d62a` |
| 21 | What is new since beta.4, each thing together with each other: ends of accounts, deletion, import, networks, sign-out, files, tokens, delegation | **None** | A phone number could be marked as confirmed without control over the person | `368d62a` |
| 22 | A caller who hangs up at any moment: guesses, codes, refresh tokens, what is kept in memory, transactions | **None** | None | |
| 23 | The tests that only run when asked, on the final build | **The Go library opened a connection for nearly every question when more than two came at once, until the machine had no ports left** | | `dc3ee19` |
| 24 | What we rely on without having chosen it: defaults of the standard libraries, for time, size and number | **None** | An answer over 64 MiB was cut off instead of refused | `34701de` and before |
| 25 | Ten minutes of everything at once: 1.4 million checks, strangers, administration. Does anything grow? Memory, goroutines and connections do not | **Deleting somebody read the whole decision log**, a little slower with every check, and all changes waited | | `34701de` |
| 26 | Changes, not only questions, in a tenant of 100,000 people; the update of a large beta.4 | **None** | Sign-ins waited for all new indexes during the update, not only for their own; signing out everybody ends at about 1.2 million sessions | `34701de` |
| 27 | Everything that can be deleted, and whether the database finds what goes with it | **None** | 14 references without an index, all of small tables | |
| 28 | The whole pipeline: Linux with the race detector, Windows, macOS, containers, Kubernetes, the conformance suite, Keycloak, failover with machines that vanish, fuzzing | **None** | A race in a test, not in the product | [#10](https://github.com/bloopdex/wardreeve/pull/10) |

16, 17 and 18 were three in a row without a material finding, and the search was about to end with them. Pass 19 then found a fault that had been there since the first version and that a test had shown since `91641ef`; it had not been seen because only
the tests near each change were run. So the count began again: 26, 27 and 28 are three in a row. All were done by the author of the code, which is their limit: see [assessment](COMPLETION-ASSESSMENT.md).

## News of this month, looked at in pass 18

| What went wrong elsewhere | Here |
|---|---|
| Somebody signs in through a provider that was switched off ([CVE-2026-125169](https://mend.io/vulnerability-database/CVE-2026-125169/)) | The connection is looked up as enabled both when a sign-in begins and when the answer arrives |
| ID tokens that nobody verified ([CVE-2026-160938](https://securityonline.info/cve-watchtower/cve-2026-160938/)) | Signature, issuer, audience, time and nonce, `TestAnswersRefused` |
| Another path around the sign-in, and names that differ in case ([CVE-2026-142399](https://cve.report/CVE-2026-142399), [CVE-2026-142400](https://cve.report/CVE-2026-142400)) | One way in; accounts are found by the provider's subject, exactly as it is written |
| `email_verified` ignored while joining accounts ([CVE-2026-14781](https://www.sentinelone.com/vulnerability-database/cve-2026-14781/)) | Joining needs a proven address on both sides, and a domain that the connection is trusted for |

These come from search results and pages about them, not from the affected projects' own advisories.

# Implementation log

All on the branch `product-evolution`, from `7787a63`.

## Commits

| Commits | What |
|---|---|
| `d60b296`, `99af1ca`, `3a6aed2`, `4ed9e00`, `75d6352`, `417525a`, `5fe3587`, `a5aac87`, `f7a1d96`, `ad2df54` | Languages: one place for texts, six translations, tests of every page, [ADR-049](../adr/049-languages.md). Files of the console travel compressed |
| `3bf1a30`, `14208aa`, `8ae746b`, `9f3e135`, `5352686` | C#, PHP, frameworks, webhooks in all libraries, CodeQL for three more languages, [ADR-050](../adr/050-languages-of-the-libraries.md) |
| `01991b2` | Invisible characters in sources are written as escapes |
| `bbd333e` | How long the audit log is kept, [ADR-051](../adr/051-keeping-the-audit-log.md) |
| `15c63af` | Sign-out does not lead to an application that is off |
| `611cf90` | Guide for oauth2-proxy, tested; address for changing a password |
| `b57dc77` | A hole in the audit log is noticed; exact audience in C#; decisions in personal data |
| `0118d9e` | Reminders |
| `33f5fc9` | A key at providers, [ADR-052](../adr/052-a-key-at-providers.md); documents on [personal data](../security/privacy.md) and [for examiners](../security/examination.md) |
| `d8c221c` | Applications on the account page |
| `062875c` | Programs without a secret, in the console |
| `2f6558b` | Mix-up between providers, own pages apart from hosted ones, home pages of unknown clients, who decided in a review |
| `c3ba94f` | Hourly work with many people; strange input reaches the sign-in API |
| `a0e1544` | Mails about every new way into an account |
| `1ef75b1` | Old secrets do not come back; back to a secret in one step; a recent sign-in for whatever proves a client; lists that stopped in the middle |

## Passes

Each looks from another side. "Material" means of high or medium weight. All by the authors; 7, 14 and 20 by a program that read the code and was not told our reasons, whose findings were then checked by hand. **None of it is an examination by others.**

| # | From which side | Material | Lesser |
|---|---|---|---|
| 1 | What people read, and in which language | One language | – |
| 2 | Which languages and frameworks are used, by survey | C#, PHP, frameworks | – |
| 3 | What people build around the libraries by hand | Webhooks | An answer without a verdict |
| 4 | Duties about logs | They could not be shortened | – |
| 5 | Advisories that comparable projects published in December 2026 | None | Sign-out to a client that is off |
| 6 | What self-hosters ask for; new standards | A program without a sign-in | Address for changing a password |
| 7 | The new code, read by somebody without our reasons | A hole in the audit log; the audience in C# | – |
| 8 | Personal data: what is stored, for how long, who gets it | None | Decisions missing in the download |
| 9 | What ends without a word | Secrets of providers, API tokens | A key instead of a secret |
| 10 | The most wanted issues of ten comparable projects | A list of one's applications | – |
| 11 | Machine identity, the newest code | Not usable in the console | Why a token was refused |
| 12 | API against console, field by field | Who decided in a review | – |
| 13 | RFC 10070 and the draft with new advice for OAuth | Mix-up on own pages | Order of audiences; a warning in the guide |
| 14 | Hosted pages against own pages, step by step, by somebody without our reasons | Home page of an unknown client | Names of sign-ins; a wrong sentence in ADR-037 |
| 15 | Update from every published version; new questions with large amounts | Hourly work that never finished | – |
| 16 | New dialogs in Arabic and German, looked at | None | – |
| 17 | 26,000 strange requests, now also to the sign-in API | None | – |
| 18 | NIST SP 800-63B-4, sentence by sentence | Mails about new ways in | Three [differences](CAPABILITY-GAP-REGISTER.md#open) that stay |
| 19 | What is new, each together with each other: languages, keys, reminders, retention, lists, mails, export, files | None | – |
| 20 | The changes since pass 14, read by somebody without our reasons. Five findings; one of them, two changes of a provider at once, cannot happen: changes of one object wait for each other | Old secrets came back; *Use a secret* could stop half-way and lock a program out | The notice about a phone number went to a new address; *Add* replaced a key without a word; a list showed what no longer counts |
| 21 | Everything in the console that takes more than one request | None | After a failure in the middle of a list, trying again failed at the first one for ever, and the page showed the old state |
| 22 | Every change that can be made without a recent sign-in, one by one | None | Keys and platforms of a client, and addresses of others, did not ask for one, while secrets and invitations did |
| 23 | Everything that reads and then writes, for two people at the same moment: requests, approvals, reviews, policies | None | A decision stored while the review was being closed was lost |
| 24 | All tests again on the final code, on every system; the sample application on `a0e1544`, the commit before | None | – |

Passes 21 to 24 came after the last finding of weight, each from another side.

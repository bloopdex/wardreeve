# Feature discovery register

Features that were built, with the questions that each had to answer first. What was weighed and not built is in [deferred and rejected](DEFERRED-AND-REJECTED.md). Demand is read from surveys and from the trackers of comparable projects: nobody runs Wardreeve yet, so none of it was asked for by a user of ours.

| Feature | Problem, and for whom | How others solve it | What was there | Why here, and the smallest whole version |
|---|---|---|---|---|
| Seven languages, right to left | Whoever signs in did not choose Wardreeve; a page they cannot read is one they cannot judge | All large ones translate the hosted pages; few the console, the mails and the reasons of the API | English | Nobody else can translate a hosted page. Everything that a person reads; not logs, commands or documents |
| C# and PHP | 27 % and 18 % of developers; many check tokens by hand in PHP | An SDK for each large language | Go, TypeScript, Python, Java | A decision has no standard library. The same calls and shared cases as the others |
| Frameworks | Glue between library and framework is where checks get lost | Middleware | `net/http`, Express, FastAPI | One small function each, tested in the framework |
| Checking webhooks in every library | A signature compared wrongly, or without its time, lets anybody write to an application | A `verify` function | Documentation | 17 shared cases |
| Keeping the audit log for a set time | Duty to delete, and disk | A number of days | For ever | A year at least, refused by the database itself, and the chain still verifies ([ADR-051](../adr/051-keeping-the-audit-log.md)) |
| Applications on the account page | "Where do I go?"; the most wanted thing in several trackers | A dashboard | A list in the console, for administrators | One list of the organization's own applications that let the person in. No icons, folders or sections |
| Reminders before a secret or token ends | A sign-in through a provider stops for everybody on one day, and nobody knows why | Some show a date | Nothing | A mail, a line on the overview, an event for monitoring |
| A key instead of a secret at a provider | The secret itself: it ends, it gets copied | `private_key_jwt` | A shared secret | One key for each connection, made here, never shown ([ADR-052](../adr/052-a-key-at-providers.md)) |
| Programs without a secret, in the console | Secrets in pipelines leak | Workload identity federation | Only through the API; in the console it could only fail | A dialog for GitHub Actions, GitLab, Kubernetes, others, keys, certificates; whole subjects, no patterns |
| Why a rightly signed token was refused | An hour of guessing with each new pipeline | Little | "Refused" | One sentence in the audit log, only if the signature was right |
| Who decided in a review | An examiner asks for each line | A report | The last decision only | An event for each, and the name in the console |
| Mails about new ways into an account | Whoever was in an account for a moment stays in | Mails | Passkeys, apps and passwords only | Connected providers, API tokens, address, phone number |
| Programs without a sign-in behind oauth2-proxy | Nearly every self-hoster has one | A proxy of their own | Nothing written | A tested guide; no proxy of ours |
| `/.well-known/change-password` | Password managers lead people to the right page | The same | Nothing | One address |

## The other questions

| Feature | Security | Cost to run | Tests | Upkeep |
|---|---|---|---|---|
| Languages | T101, T102; texts are escaped like all else | 1.7 MB of program, 50 KB for each reader | `TestTexts`, `TestLanguages`, `TestConsoleLanguages` | **High**: six translations for each new sentence, by a machine until somebody checks them |
| C#, PHP, frameworks, webhooks | An error, a timeout or an answer without a verdict is never a permit | None | Shared cases; an application of each kind against a server | **High**: six libraries move together. The shared cases keep them alike |
| Audit retention | T103 | Less disk | `TestShorten` | Low |
| Applications list | Only what administrators marked as trusted, and only to who may use it | One query | `TestNames`, `TestConsoleWizards` | Low |
| Reminders | None | One query an hour | `TestRemind` | Low |
| Key at providers | T104 | None | `TestKeyInsteadOfSecret`, `TestKeycloak` | Low |
| Programs without a secret | T105, T107 | None | `TestClientAuthentication`, `TestGitHubActions` against GitHub itself | Medium: platforms change their subjects, as GitHub did in 2026 |
| Reviews, mails | T106 | Some mails | `TestReviewRules`, `TestOwnAccount`, `TestLinking` | Low |
| Proxy guide | Written down who can go around it | None | `TestSignInProxy` | Follow versions of oauth2-proxy |

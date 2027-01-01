# Code quality audit

Every finding of the review that was worth writing down, with what became of it. The state examined is commit `da78771`, which is `main` after 1.0.0-beta.5; almost all of it is in beta.5, too.

**How.** The code was read in six parts, each by a fresh reader without the others' opinions (agents of the same AI that wrote much of it, so this is *no* independent examination).
Each claim was then checked against the code, the callers and, where possible, a test that fails. Measurements are in the [baseline](QUALITY-BASELINE.md); how each was corrected is in the [log](IMPLEMENTATION-LOG.md).

**Weight** is that of the [incident policy](../security/incident-response.md) for security, and for the rest: *medium* if somebody gets a wrong answer or loses work, *low* if it is rare or only a nuisance.
By the same policy, a finding of high or critical weight in a published version is never described in a public document before there is a version without it. It goes to the owner.

**Status:** *corrected* has a test that was seen to fail, unless it says otherwise; *kept* and *deferred* have a reason in the [plan](REFACTORING-PLAN.md).

## Identity and sign-in

| # | Where | Finding | Weight | Status |
|---|---|---|---|---|
| AU-1 | `federation/ldap.go` | The names of a directory's attributes had no limit, and the library that reads filters goes one level deeper for each `!`. Somebody who may set up connections could stop the server for every organization on it | Medium, as the same with the filter was (T117, T118 in the [threat model](../security/threat-model.md)) | Corrected |
| AU-2 | `federation/oidc.go` | To sign in again was not asked of the provider: who was still signed in there came back without a question, and `auth_time` was not true | Medium | Corrected |
| AU-3 | `authn/flow.go` | Attempts for a name that nobody has were counted by spelling, and wrong codes not at all. That told who exists | Low | Corrected |
| AU-4 | `federation/ldap.go` | One odd entry ended the comparison with the directory for everybody after it | Low | Corrected |
| AU-5 | `oauth/token.go` | A renewed ID token had the scopes of the beginning | Low | Corrected |
| AU-6 | `oauth/logout.go` | Signing out failed when the key of the ID token was gone | Low | Corrected, twice: the [first correction](IMPLEMENTATION-LOG.md#what-the-pipeline-found) was too generous, and the suite of the OpenID Foundation noticed |
| AU-7 | `oauth/device.go` | A device that was allowed was not in the list of what has access | Low | Corrected |
| AU-8 | `authn/factors.go`, `federation.go` | Two ways to sign in, removed at the same moment, left none; a password that no longer counts was counted | Low | Corrected |
| AU-9 | `authn/flow.go` | To confirm with the password of a directory asked for the name in the form, not for the person | Low | Corrected |

## Authorization and governance

| # | Where | Finding | Weight | Status |
|---|---|---|---|---|
| AZ-1 | `authz/check.go` | One entry that the database does not take cost the decision log all entries of the same moment | Medium | Corrected |
| AZ-2 | `authz/lists.go` | A list with questions that could not be decided said `complete: true` | Medium | Corrected |
| AZ-3 | `governance/requests.go` | The limit for a list of people counted who was looked at, so approvers behind many others were not told | Medium | Corrected |
| AZ-4 | `authz/engine.go` | Lists give objects whose permit asks for a record, and make none | Low | Documented: a list is not an access |
| AZ-5 | `authz/versions.go` | The preview of a version asked old questions with the age of the sign-in of today | Low | Corrected |
| AZ-6 | `authz/lists.go` | What other people approved was not in lists | Low | Corrected |
| AZ-7 | `governance/reviews.go` | The end of a review took back what was given since it began | Low | Corrected |
| AZ-8 | `governance/analysis.go` | Managers of a group inside a group with an administrative role were not named | Low | Corrected |
| AZ-9 | `agent/agent.go` | After the machine slept, the agent answered from a copy that was too old | Low | Corrected |
| AZ-10 | `authz/check.go` | Lists with a delegation read the same chain for each object | Low (speed) | Corrected: half the time |
| AZ-11 | `authz/check.go` | With a delegation, an approval may be needed from both sides | Arguable | Kept: the stricter reading |
| AZ-12 | `governance/requests.go` | Two people could both close the look back at one emergency | Low | Corrected |

## Data, concurrency, operation

| # | Where | Finding | Weight | Status |
|---|---|---|---|---|
| DB-1 | `tenant/tenant.go` | A new logo wrote back all settings as they were before, also a second factor that somebody had just demanded | Medium | Corrected |
| DB-2 | `authz/roles.go` | Each change of a person, group or role read all relationships while the organization waited | Medium (speed) | Corrected: 30 ms for each half million became 0.1 ms; migration 021 |
| DB-3 | `authz/apps.go` | An application with very many relationships could not be deleted | Medium | **Disproven**: tried with 500,000 |
| DB-4 | `server/server.go` | `/readyz` failed when all connections were in use, which takes a busy server out and makes the others busier | Medium | Corrected |
| DB-5 | `ops/jobs.go` | The alert for background work could not fire while the work failed | Medium | Corrected |
| DB-6 | `.github/workflows/release.yml` | An image without a fixed version ran with all rights in the job that can publish | Medium | Corrected: not needed at all |
| DB-7 | `api/insight.go`, `ops/jobs.go` | Status, overview and history read a month of messages | Medium (speed) | Corrected; migration 021 |
| DB-8 | `db/db.go` | The update from beta.4 blocks reading while an index is built | Medium | Documented: the migration is published and stays as it is |
| DB-9 | `fuzz.yml` | Fuzzing began with nothing each month | Low | Corrected |
| DB-10 | `server/server.go` | A server that stops hung up on waiting agents and lost the last decisions of the log | Low | Corrected |
| DB-11 | `ops/jobs.go` | The loop that seals the audit log might never end for a busy organization | Low | Corrected |
| DB-12 | `ops/jobs.go` | A slow mail server got a message twice | Low | Corrected |
| DB-13 | `audit/audit.go` | The check over the API could take a seal made meanwhile for a gap | Low | Corrected |
| DB-14 | `ops/tenants.go` | An organization whose owner could not be made stayed without one, and the second try said it exists | Medium | Corrected |
| DB-15 | `ops/jobs.go` | Mails did not wait for a mail server; *two days* of tries were 30 hours | Medium | Corrected |
| DB-16 | several | An error of the database became *no*, *not found* or *invalid token*, which an application throws away | Medium | Corrected in 20 places; `TestABrokenDatabaseRefusesNobody`, `TestErrorsAreNotCompared` |
| DB-17 | `api/insight.go` | The warning about secrets of providers that end never came | Medium | Corrected |
| DB-18 | `ops/jobs.go` | A defect in the work for one organization kept those after it waiting | Low | Corrected |
| DB-19 | `ops/jobs.go` | A mail that a server refuses for good is tried again | Low | Deferred |

## API, command line, libraries

| # | Where | Finding | Weight | Status |
|---|---|---|---|---|
| CL-1 | `api/scim.go` | A new language was confirmed and not kept. **The test for it passed**, because it looked at the answer | Medium | Corrected, and the test |
| CL-2 | `api/scim.go` | A telephone number that stayed the same lost its confirmation | Medium | Corrected |
| CL-3 | `api/api.go` | A merge patch with a field in other capitals answered 200 and changed nothing | Medium | Corrected |
| CL-4 | Go, Python, Java | With a server that says nothing, callers waited one after another | Medium | Corrected |
| CL-5 | Java | The time for a request did not include its body | Medium | Corrected |
| CL-6 | TypeScript | Known keys were forgotten when the server was away | Medium | Corrected |
| CL-7 | all six | The question for a token was never repeated | Low | Corrected |
| CL-8 | Python, TypeScript | `post` in small letters was repeated, and a change made twice | Low | Corrected |
| CL-9 | C# | Values that are null are left out | – | Mostly **disproven**: where it matters they are sent |
| CL-10 | Python | An obligation with a new field hid the reason of a refusal | Low | Corrected |
| CL-11 | `api/admin.go` | The history of deliveries ended after 200 in silence; some 429 had no `Retry-After` | Low | Corrected |
| CL-12 | `cmd/wardreeve/state.go` | Two clients of the same name that had described themselves stopped `wardreeve state` | Medium | Corrected |
| CL-13 | `cmd/wardreeve/manage.go` | A person behind many namesakes *did not exist* for the commands | Medium | Corrected |
| CL-14 | `cmd/wardreeve/cli.go` | A folder that cannot be written to made a command wait without end | Low | Corrected |
| CL-15 | `session/session.go` | The event `tenant.signed_out` had a target that no filter finds | Low | Corrected |
| CL-16 | `api/scim.go` | The old address did not hear of a change over SCIM | Low | Corrected |
| CL-17 | TypeScript | A caller who hangs up still waited for the token that others want | Low | Corrected |
| CL-18 | all six | A key that is new while the keys cannot be fetched is called invalid for up to 30 seconds, not unknown | Low | Deferred |

## Console and pages

| # | Where | Finding | Weight | Status |
|---|---|---|---|---|
| UX-1 | `ui.tsx`, `select.tsx` | What was chosen with the mouse in a sheet of settings did not count as a change and could not be saved | Medium | Corrected |
| UX-2 | `settings.tsx` | A new logo threw away what was typed elsewhere | Medium | Corrected |
| UX-3 | `studio.tsx` | Each refused *Submit for review* made one more draft | Medium | Corrected |
| UX-4 | `select.tsx`, `main.tsx` | Enter took a match of the word before | Medium | Corrected |
| UX-5 | `access.tsx` | Decisions in a review seemed to be gone when the list was filtered | Medium | Corrected |
| UX-6 | `ui.tsx` | *Back* in a wizard threw the step away if one field was wrong | Medium | Corrected |
| UX-7 | `people.tsx` | An import that failed half way did not say what is already there | Medium | Corrected |
| UX-8 | `lib.ts` | When names could not be loaded, people were shown as deleted | Medium | Corrected |
| UX-9 | `places.ts` | Entries of the navigation were missing in every language but English, for people who may see only some of the pages behind them | Low | Corrected |
| UX-10 | several | Texts in English or compared with English; a plural made with *s* | Low | Corrected |
| UX-11 | `audit.tsx` | The export left out the filter for a request | Low | Corrected |
| UX-12 | `explorer.tsx` | A simulation counted values that were no longer to be seen | Low | Corrected |
| UX-13 | `login.go`, `pages.html` | Without passwords, the page asked for one, or said nothing in a browser without passkeys | Low | Corrected |
| UX-14 | `ui.tsx` | *Cancel* while something runs hid what came of it | Low | Corrected |
| UX-15 | `ui.tsx` | *Clear filters* left the word in the field | Low | Corrected |
| UX-16 | `studio.tsx` | Old results of tests looked new | Low | Corrected |
| UX-17 | `shell.tsx`, `ui.tsx` | The focus was lost when the element with it went away; *More filters* did not say whether it is open | Low | Corrected |

## Code itself

| # | Finding | Status |
|---|---|---|
| CQ-1 | 42 comparisons of errors with `==` fail as soon as somebody wraps the error. None was wrong today | Corrected; `TestErrorsAreNotCompared` keeps it so |
| CQ-2 | Six functions did several things at once (complexity 41 to 89) | Divided ([architecture](ARCHITECTURE-REVIEW.md)) |
| CQ-3 | One function that nobody called, one that only tests called | Removed; moved to the tests |
| CQ-4 | The kit that breaks the database before each query left one out in each run, which hid part of DB-16 | Corrected |
| CQ-5 | Tests slept for half a second and hoped that something waits for a lock by then | Corrected: `testkit.Waiting` |
| CQ-6 | How many connections a test had depended on the processors of the machine | Corrected; found by the pipeline |
| CQ-7 | The documents said fourteen direct dependencies; there are sixteen | Corrected |
| CQ-8 | 269 lines are longer than 200 characters, most of them SQL or one call | Kept: cutting them changes nothing but the history |

The analysers said more, and it was looked at: [what they report and why it stays](QUALITY-BASELINE.md#what-the-analysers-say).

## Disproven

Claims that did not survive a closer look: DB-3, most of CL-9, and that introspection and `userinfo` call a good token invalid when the database fails (they passed the error on already).

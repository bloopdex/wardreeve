# Log of the work

Branch `engineering-quality-review`, from `da78771`. What each finding is: [audit](CODE-QUALITY-AUDIT.md). What people notice: [changelog](../../CHANGELOG.md).

| Commit | What | Findings | Tests that are new or sharper |
|---|---|---|---|
| `9566fb2` | Lists say what they leave out, the log of decisions survives odd values, names of attributes are bounded, one odd entry keeps nobody here | AU-1, AU-4, AZ-1 to AZ-3, AZ-7, AZ-12, DB-1, CQ-5 | `TestLogSurvivesStrangeText`, `TestListsSayWhatTheyLeaveOut`, `TestApproversAreFound`, `TestReviewsMeetChanges`, `TestHostileDirectory`, `TestLDAP`, `TestLogo` |
| `f6b3d73` | An error of the database is no answer about a person or token; the last way to sign in; SCIM | AU-3, AU-6, AU-8, DB-16, CL-1 to CL-3, CL-16, CQ-4 | `TestABrokenDatabaseRefusesNobody`, `TestABrokenDatabaseRefusesNoToken`, `TestGuessesCountForNobodyToo`, `TestFactorsStayReachable`, `TestSCIM`, `TestInputIsStrict` |
| `11dfeca` | Organizations are created whole; nothing is sent twice; work that fails is seen to fail; a busy server stays | DB-4, DB-5, DB-10 to DB-15, DB-17, DB-18 | `TestCreateTenantIsWhole`, `TestDeliverEmail`, `TestSMTP`, `TestJobs`, `TestAnswersWhenBusy`, `TestOverviewAndStatus` |
| `fb4250d` | To sign in again means it at the provider, too; scopes of a renewed ID token; devices | AU-2, AU-5, AU-7 | `TestSignedInLongAgo`, `TestOpenIDProvider`, `TestClaims`, `TestDeviceFlow` |
| `eb5392c` | Migration 021 | DB-2, DB-7 | `TestOwnersAreFoundAmongMany` |
| `14db1f9` | Release, large organization, fuzzing | DB-6, DB-9, CI-1 to CI-4 | `TestLargeTenant` runs |
| `372bf50` | `state`, people behind namesakes, export | CL-12 to CL-15, UX-11 | `TestStateInFiles`, `TestManageFromScripts`, `TestAuditByRequest` |
| `980f8ab` | Previews, lists, findings, agents | AZ-5, AZ-6, AZ-8 to AZ-10 | `TestPreviewReportsChangedAnswers`, `TestReviewAndAnalysis`, `TestApprovedOperation` |
| `c641c3d` | Six libraries; pages of deliveries; refusals for programs | CL-4 to CL-11 | `TestSilentServer`, `TestKeysOfTheServer`, `TestWebhookHistory`, `TestNoisyTenant`, and a test in each library |
| `8d3fb46` | Console and pages | UX-1 to UX-17 | `TestConsoleKeeps` |
| `f755d1f` | Divisions, comparisons of errors, dead code | AU-9, CQ-1 to CQ-3 | `TestConfirmingAsksForOneself`, `TestErrorsAreNotCompared` |
| `bf36abd`, `0091d19` | What the complete run and the fresh readings found | AU-6, CL-17, CQ-6, TQ-6 | `TestLogout`, `TestFindings` |

## What was divided

| Function | Complexity before | Into | Reads now as |
|---|---:|---|---|
| `oauth.Settings.check` | 89 | `checkAddresses`, `checkOwn`, `checkKeys` | What a client may be, one subject after the other |
| `governance.Analyze` | 84 | One method for each kind of finding | A list of what is looked for |
| `remote.changes` (`wardreeve state`) | 62 | A plan, and one method for each kind of thing | The order in which things are made and taken away |
| `authn.Password` | 51 | `candidate`, `meant`, `outside` | Find, count, compare, accept |
| `governance.Ask` | 48 | `askRole`, `askOperation` | Limits, then one of two |
| `authz.CheckTx` | 41 | `part`, `chainsFunc`, `waysTo` | Who is asked for, what is known, what comes out |

## What the pipeline found

Before this, each step had been tested with the packages that it touched, and not with everything. The first complete run ([53178673984](https://github.com/bloopdex/wardreeve/actions/runs/53178673984)) failed in six places. All six are corrected; no test was made weaker.

| What failed | Cause | Correction |
|---|---|---|
| Two cases of the OpenID Foundation for signing out with a changed hint | **A mistake of this branch** (AU-6): every hint that does not verify led to the question whether to sign out. That is right when its key is gone, and wrong when somebody changed it | The two are told apart (`keys.ErrGone`). `TestLogout` has both, and a hint that is garbage |
| `TestFederation`, `TestSAML` | Meant to be so (AU-2): who is signed in and opens the sign-in page is asked again, now at the provider, too. The tests expected to pass through | The tests confirm there. They are stricter than before |
| `TestNothingIsLeftBehind` on Windows and macOS | TQ-4: three connections on a machine with few processors, and the test needs four. The sleep before had hidden it | The same number everywhere |
| `TestPointInTime` | TQ-6: a line of the log of an old server in the output | The test reads the answer |
| The format of one line | A file was not formatted | Formatted |

The second complete run ([53181597876](https://github.com/bloopdex/wardreeve/actions/runs/53181597876)) passed in all of this. The race detector, which does not run on the machine where this was written, found one thing in `TestSilentServer`: a counter **of the test** was read and written by several at once. It counts without a race since `0091d19`; the library had none.

**Lesson:** the complete run on demand belongs before a statement that something is done, not after.

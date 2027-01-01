# Security test strategy

How security is tested, and what each way can find. Commands: [testing](../testing.md). Results: [evidence](SECURITY-TEST-EVIDENCE.md).

| Way | What it finds | Where |
|---|---|---|
| **Comparison with a naive twin** on random worlds | A wrong decision that nobody thought of | `TestDatabaseAgreesWithReference`, `TestEngineAgreesWithReference`, `TestReplicaFollows` |
| **Random policies**, asked in three ways | A list, an agent and a check that do not say the same | `TestListsKeepToPolicies` |
| **Random lives** of an object against a model | An order of steps that lets somebody through | `TestRequestsFollowTheRules` |
| **Random lives** of sign-ins, codes and tokens against a model | A token that outlives what it came from | `TestTokensFollowTheRules` |
| **Cut at every query** | Half a change; an answer before the commit; a guess that does not count | `testkit.Cut`, three tests `TestEveryQuery…` |
| **Parallel** calls of what may happen once | Races | `TestApprovalRaces`, `TestParallelRedemption`, `TestLinksWorkOnceInParallel`, `TestChangesAtTheSameTime`; the race detector in every build |
| **Strange input** for every route | Panics, endless work, 500 | `TestStrangeInput`, `TestNestedConditions`, `TestHostileDirectory`, seven fuzzers |
| **Every route has a rule** | A new route without protection | `TestEveryRouteHasAPermission`, `TestEveryQueryNamesTheTenant` |
| **Shared cases** for libraries | One language that is more generous than the others | `TestContract`, run by all six |
| **Real counterparts** | Agreement only with ourselves | Keycloak, UnboundID, SAML, the OpenID conformance suite, GitHub Actions |
| **Updates from every version** | Data that an update loses or opens | `TestUpgrade` |
| **Change the code, and see the test fail** | Tests that test nothing | By hand for each correction, and [mutations](../testing.md#do-the-tests-notice) |
| **Others' published mistakes** | Blind spots | [Research](SECURITY-RESEARCH.md) |
| **A reader without our assumptions** | What the authors take for granted | Programs that read the code without our reasons, thirteen times. **Not an independent examination** |

## Rules

- A correction comes with a test that fails without it.
- A test is not made weaker to pass. If it is wrong, the record says why.
- What was tried with a stand-in says so.
- Time is only measured where the difference is between milliseconds and minutes.

## What this cannot show

That nothing was forgotten. Every test here was thought of by those who wrote the code. Again and again in this cycle an outside hint (a mistake of another product; a reader without our assumptions) found at once what our own tests had not looked for: most gaps of the last third were found that way. That is the best reason for an [examination](../security/examination.md).

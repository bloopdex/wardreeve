# Attack scenarios

What was tried against authorization and sign-in, what stops it, and which test repeats it. Each can be run with `go test -run NAME ./internal/…`, as [testing](../testing.md) says. For an examiner this is a list of what *we* thought of; what is missing in it is worth more.

## Somebody else's things

| Scenario | How | What should happen | Test |
|---|---|---|---|
| Change the number in the address (IDOR, BOLA) | Ask for `document:2` with the rights for `document:1` | `no_match`, and nothing that tells whether it exists | `TestDecisions`, `TestPermissionsAreEnforced` |
| Call an administrator's function (BFLA) | Each route of the API without the permission it names | 403 for every one. A route that names none does not start | `TestEveryRouteHasAPermission`, `TestPermissionsAreEnforced` |
| The same number in another tenant | A token of one, a name of the other | As if it were not there | `TestTwoTenants`, `TestTenantsDoNotSeeEachOther` |
| A query without the tenant | Read the code and the database | The build fails; the database shows no row | `TestEveryQueryNamesTheTenant`, `TestRowSecurity` |
| An object is deleted, and another gets its name | Approval or delegation from before | It is over | `TestDeletedObjectsLeaveNoAuthority` |

## More than one has

| Scenario | How | What should happen | Test |
|---|---|---|---|
| Give oneself a role | Role, group, relationship, delegation, policy, import, SCIM | Nobody gives what they do not have | `TestNoEscalation`, `TestApplicationAdminCannotEscalate`, `TestSCIMAndAdministrators` |
| Two roles that exclude each other, at the same moment | Two assignments in parallel, also through a group | One is refused | `TestSeparationOfDutiesUnderConcurrency` |
| A service acts for a person who may less | Exchange, `on_behalf_of` (confused deputy) | Only what both may | `TestIntrospectionRevocationExchange`, `TestDelegation` |
| A longer chain of delegation | A passes to B passes to A … | Never more than the first had, and five deep | `TestDelegation`, `TestEveryDelegationCounts` |
| A token with more scopes | Ask for more | Less or equal, never more | `TestMoreScopesNeverMeanLess` |

## Approvals

| Scenario | How | What should happen | Test |
|---|---|---|---|
| Approved for 50, sent 50,000 | Ask again with another amount | Refused | `TestApprovedForTheseValues` |
| The same operation twice, or twice at once | `use` in parallel | One succeeds | `TestRequestsFollowTheRules`, `TestApprovalRaces` |
| Approve for oneself | With every right there is | Refused | `TestRequestRules` |
| Approve, be suspended, and the approval is used | Suspend between approval and use | Refused, for as long as the suspension lasts | `TestRequestsFollowTheRules` |
| Ask for somebody who is not there | A token of somebody else, none, an old one | Refused | `TestApplicationAsksForApproval` |
| Hide the amount from the approvers | A note that says `x, amount=5`; signs that turn the line | In quotes, signs as codes | `TestValuesAreLegible` |
| Send approvers a letter | Paragraphs in the action, the object or the reason | Refused, or one line in quotes | `TestApprovedForTheseValues` |
| Tire them | Ask, withdraw, again | After 20 in an hour: no | `TestRequestsInARow` |
| 1200 random steps with many requests | Ask, decide, suspend, use, wait, expire, in any order | The same as a plain model of 100 lines says, after each step | `TestRequestsFollowTheRules` |

## Confuse the decision

| Scenario | How | What should happen | Test |
|---|---|---|---|
| Leave an attribute out, or send another type | Also in a `forbid` | *Indeterminate*, which refuses | `TestWhatIsMissingRefuses`, `TestFailingForbidRefuses`, `TestTypedAttributes` |
| `::ffff:10.0.0.1` against a rule for `10.0.0.0/8` | Another notation | Matches | `TestTypedAttributes` |
| Hide a denial behind a limit | More groups than are read | Refused, `limit` | `TestLimitsAndFailuresRefuse` |
| Cut the database off in the middle | At every query, and by a time limit | Refused; nothing half done | `TestEveryQueryMayBeTheLast`, `TestCutOffLookupHidesNoDenial` |
| Shadow a policy by another | Order, names, text | The order does not matter; a name counts once | `TestCombineObligationsIsOrderFree`, `TestCompileFindsMistakes` |
| Somebody who may read everything, and a policy that excludes a folder by name | Ask for the list, and for each document | **The list said all, until beta.5.** Now it names the exception | `TestListsKeepToPolicies` |
| Random organizations | Groups, folders, roles, denials, policies | The same answer as a slow evaluator of a few lines | `TestDatabaseAgreesWithReference`, `TestEngineAgreesWithReference` |
| A policy an agent misreads | Names with escapes | It asks the server | `TestReplicaLeavesToTheCenter` |

## Too late

| Scenario | How | What should happen | Test |
|---|---|---|---|
| Access is taken away, and the next question comes at once | In parallel | Gone in the next answer | `TestRevokedAccessIsGoneAtOnce` |
| A change that was not seen | Save over what somebody else saved | Refused, `412` | `TestChangeWhatYouSaw`, `TestChangesAtTheSameTime` |
| An agent is cut off | No contact for a minute | After the maximum age it refuses everything | `TestAgent` |
| A standby of the database | Address of the wrong machine | Never asked | `TestReadOnlyDatabase` |
| A provider is switched off | In the middle of a sign-in through it | No session | `TestSwitchedOff` |
| The password leaked, and its owner gets a new one | Get offline access and an API token before | Both end with the password, wherever it is changed | `TestOldPasswordsEnd` |
| The owner ends a session that they do not know | Get offline access in it before | It ends, too | `TestOwnAccount` |
| 750 random steps with sign-ins and tokens | Use codes twice, refresh with old tokens, exchange, give back, sign out, be suspended, come back, in any order | After each step every token there ever was counts only if a plain model says so | `TestTokensFollowTheRules` |
| An application is given offline access in the moment in which everything ends | Both orders, for three ways to end | One waits; afterwards nothing is left | `TestNothingIsGivenWhileItEnds` |
| The same with API tokens and tokens for delegations | Three requests, answered after the end | Refused | `TestNothingIsLeftBehind` |
| An invitation is opened after the person came through a provider | With the link, and with a page that was open before | Refused; asked for the second factor | `TestInvitationAfterArrival` |
| A stranger types 32 wrong codes of four kinds | After having one sent | The person signs in with their app | `TestStrangerCannotLockOut` |
| One person in a directory has three names | Nine guesses, with each in turn | Slowed down after the fifth | `TestLDAP` |
| A version is thrown away after somebody read it | Another one is stored | It has another number | `TestPolicyLifecycle` |

**Not stopped:** acting on an old answer. Whoever asks, waits ten minutes and then acts, acts on what was true ten minutes ago. That is the application's ([guarantees](AUTHORIZATION-ARCHITECTURE-REVIEW.md#guarantees-precisely)).

## Without end

| Scenario | How much | What happened in 1.0.0-beta.5 | Now | Test |
|---|---|---|---|---|
| Nested conditions in a policy | 0.5 MB | **The process ended** | Refused in milliseconds | `TestNestedConditions` |
| A long path in a policy | 1.7 kB | 33 seconds | Refused | `TestNestedConditions` |
| Calls in a row, names of names | 0.4 MB | 7 seconds | Refused | `TestNestedConditions` |
| A filter for a directory | 4 MB | **The process ended** | Refused | `TestHostileDirectory` |
| A directory that does not stop | 1 GiB in one message | It was read | 4 MiB | `TestHostileDirectory` |
| A passkey with a large key | 1.5 million bits | 20 seconds for each sign-in | Refused | `TestPasskeys` |
| A directory that sends many messages | 500 MiB | All were read | 8 MiB | `TestTalkativeDirectory` |
| Addresses with keys | 10,000 of a megabyte | Kept in memory | 2000 of 100 keys | `TestKeysTakeLittleRoom` |
| A server that takes ten seconds for its keys | 14 at once | The share of connections waited | No connection waits | `TestClientAuthentication` |
| Passwords that take long | 20 at once | Every place was taken | A quarter stays free | `TestHashesLeaveRoom` |
| Strange values for every input of the API | Empty, long, deep, other signs | No failure but for the policies above | No failure | `TestStrangeInput` |

How many organizations use a server decides what these are worth: with one it is its own administrator who stops it.

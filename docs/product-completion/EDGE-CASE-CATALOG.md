# Edge cases

What happens when things meet that should not, or arrive broken. For each: what is right, what would be at stake, how it is kept consistent, how it recovers, what people see, and the test that fails if it changes.
Rows in **bold** were wrong at 1.0.0-beta.4 and are corrected.

## Changes that meet

| Case | What happens | At stake, and how it is kept | Afterwards, and what people see | Test |
|---|---|---|---|---|
| **Two administrators change the same thing** | The second is refused with 412 if they sent `If-Match`, as the console does. Changes without it wait for each other, so that none is lost | A right that was taken away comes back. Row lock and the state that one saw | The console says who was faster and shows the present state | `TestChangeWhatYouSaw`, `TestChangesAtTheSameTime` |
| Two administrators edit the same policy | Each version is a row of its own and never changes after it was sent for review; one is active | A policy that nobody reviewed. State machine under the tenant's lock | The other version is still there, to be compared | `TestPolicyLifecycle`, `TestConsoleTogether` |
| A role is taken away while a request runs | The request sees the state at its beginning; the next one refuses. Everything after the answer of the change sees it | A permit after the end. One snapshot for each decision, a revision for each change | Refused, with the reason | `TestRevokedAccessIsGoneAtOnce` |
| Somebody is suspended while they sign in or renew a token | Refused at the next step; a renewed token would be refused too, since its grant ended in the same transaction | A session after the suspension. The user is looked at again under lock when the session is made | "This account cannot be used" | `TestSuspendedWhileSigningIn`, `TestRefresh` |
| A tenant is deleted while jobs run | Suspended at once; erased in one transaction when due. A job that comes in between finds nothing to do | Half a tenant. Foreign keys, one job at a time | Nobody can sign in; 404 afterwards | `TestDeleteTenant` |
| An application is deleted while people are signed in to it | Its clients, grants and tokens go with it; sessions of people stay, since they are not the application's | Tokens for something that is gone | The application's next request gets 401 | `TestDisabledClient`, `TestAssignmentCountsLater` |
| A passkey is removed while its challenge is out | The answer is refused: the key is looked up when it answers | Signing in with a key that was withdrawn because it was stolen | "This passkey was removed from the account" | `TestPasskeys`, `TestRemovePasskey` |
| The secret of a provider changes during a sign-in | The code is redeemed with the secret that counts then | None | Nothing; or, if the provider does not know the new one yet, "Please try again", and an event says why | `TestAnswersRefused` |
| **Two arrive from a provider at the same moment for the first time** | One account; both get in | Two accounts for one person. A lock on the arrival, and a second look | Nothing | `TestArrivingTogether` |
| Two people link the same outside identity | The first has it; the other is told that it belongs to another account | Taking over an account. Unique key | A message | `TestLinking` |
| The last owner is removed, by hand, by a provider's groups, by a directory | Refused, or kept with an event | Nobody can administer. Checked in the same transaction, under lock | A reason | `TestLastOwnerStays`, `TestLastOwnerComesWithoutTheGroup`, `TestLDAP` |
| Two approve and refuse the same request | The first counts | Access that somebody refused | The other sees what was decided | `TestApprovalRaces` |
| Two roles that exclude each other are given at once | One is refused | Separation of duties. Lock on the person | A conflict, with the rule | `TestSeparationOfDutiesUnderConcurrency` |
| A code or refresh token is used twice at once | One wins; the second ends everything that came from it | A stolen code | The person signs in again | `TestParallelRedemption`, `TestLinksWorkOnceInParallel` |
| **Sign-ins that were begun before a new password** | End with it | Whoever knew the old one could go on | They begin again | `TestBegunSignInsEnd` |
| **A code went to an address that was changed since** | It is worthless | The old mailbox signs in | A new code | `TestChangeEmail` |

## Things that are away

| Case | What happens | At stake, and how it is kept | Afterwards, and what people see | Test |
|---|---|---|---|---|
| **A webhook's receiver takes the connection and never answers** | Its own messages wait, and nothing else does | The codes and links of everybody, also of other organizations. A queue for each receiver, four at once for one organization | Its messages are tried again for two days | `TestSlowReceivers` |
| **A directory answers slowly** | Only the comparison with it takes long, 30 minutes at most | The regular work of all: ends of sessions and accounts, seals, keys. It runs apart | An event for the administrators | `TestSlowDirectory` |
| The database changes to its standby during a sign-in | 503; what was confirmed is kept, the sign-in goes on where it was | A lost suspension: synchronous replication | By itself; "Please try again" | `TestFailover`, `TestPatroni` |
| **The address leads to a standby** | 503 | Permits from an old state | By itself | `TestFailover` |
| **PostgreSQL restarted, and all waiting connections are closed** | They are passed over, however many; the first request is answered | 503 although everything works. What is closed shows at once and costs no time | Nothing | `TestAllConnectionsAreGone` |
| **Somebody hangs up while something is read for everybody** | It is read to its end, within its own time limit | The keys of a provider or client are missing for all others | Nothing | `TestKeysOfSomebodyWhoLeft`, `TestKeysOfTheServer` |
| The database is slow, silent, or accepts no changes | Slow and right; 503; answers but no changes | A guess instead of an answer. Time limits, never a permit without a look | By itself | `TestSlowDatabase`, `TestReadOnlyDatabase` |
| Agents are cut off while a policy is published | They answer from their copy until its age is reached, at most 60 seconds by default, then refuse. A copy is a whole version, never half of one | Old permits for that time: the operator chooses it | They take the newest when they are back | `TestAgent`, `TestReplicaRefuses` |
| A stale cache | The server has none. The agent's copy has an age, and a caller can name the revision that it must have seen | | | `TestReplicaFollows` |
| Network parts | A server without the database refuses; two servers never decide between themselves | Two truths. One writable database | By itself | `TestFailover` |
| A receiver of webhooks is away for days | 15 tries over two days, then given up, shown, and can be sent again. **Its owner gets a mail** | Missed events. At least once, with an ID to recognize repetitions | *Undelivered messages* in the console | `TestDeliverWebhook`, `TestWebhookHistory` |
| Another identity provider is away | Its people cannot sign in; nobody is taken for having left | Mass suspension by an outage | "Signing in with X did not work" | `TestLDAP`, `TestAnswersRefused` |
| **One account of a directory makes trouble** | The others go on; it is reported | People who left stay | An event | `TestLDAP` |
| Everybody tries again at once | Limits for each address and tenant; the libraries wait longer each time, with chance, and heed `Retry-After` | Falling over again and again | 429 or 503 with a time | `TestTooMuchWork`, `TestNoisyTenant`, `TestContract` |
| A session ends at the provider | **It ends here, if the provider tells** | Somebody locked out there goes on here | Signed out | `TestEndedAtTheProvider`, `TestKeycloak` |

## Time, keys, restoring

| Case | What happens | At stake, and how it is kept | Afterwards, and what people see | Test |
|---|---|---|---|---|
| Clocks differ | Our own limits use the database's clock only. For others' tokens 30 to 60 seconds are forgiven, backwards and forwards | Tokens from the future; proofs used again. Remembered longer than they could count | "…has expired" in the event | `TestOpenIDProvider`, `TestClientAuthentication`, `TestDPoP` |
| A certificate has ended | Of a client: refused. Of a provider or directory: not connected. Our own: read again when the file changes; the end is a metric | Trust in something withdrawn | An event, a metric | `TestMutualTLS`, `TestLDAPEncrypted`, `TestRun` |
| A key changes while tokens are being checked | The old one stays published until what it signed has ended; an unknown one is fetched, at most twice a minute | Refusing good tokens; being made to fetch without end | Nothing | `TestLifecycle`, `TestKeySetsAreKept` |
| An update stops in the middle | Each migration is one transaction: whole or not at all | Half a schema. The server starts only with its own | Start it again | `TestUpgrade`, `TestMigrateTwice` |
| A backup is restored that holds withdrawn rights | Sessions, tokens, links and copies from before end. Roles and suspensions are as they were then, and the console says so until somebody has looked | Withdrawn access counts again | A notice with how many there are | `TestRestored`, `TestBackupAndRestore` |
| The backup is broken or cut off | Refused before anything is written | Half a database | A message | `TestFiles`, `TestBackupAndRestore` |
| Stored data was changed by hand | A key, token or copy that does not verify is refused; the audit log shows where its chain breaks | Forged history | `wardreeve audit verify` | `TestChain`, `TestBoxBinding` |

## Input nobody expects

| Case | What happens | At stake, and how it is kept | Afterwards, and what people see | Test |
|---|---|---|---|---|
| Malformed messages at every address | 400, never 5xx, never a change | A crash; a parser that guesses. Every route is called with thousands of wrong values | What is wrong, in words | `TestStrangeInput`, `TestInputIsStrict`, `TestTokenRequestsRefused` |
| **A value twice, or a name in another spelling** | Refused | Two readers of one message see two things: `ACR` was read as `acr` | 400 | `TestClaims`, `TestSessionsTokensAndAuditExport` |
| A provider contradicts itself: another subject in the user information, another issuer, two audiences | Refused | Somebody else's data on an account | "Please try again"; the event says what | `TestOpenIDProvider`, `TestMetadataRefused` |
| Claims nobody expects | Ignored, unless a connection names them | Rights by a claim. Roles come only from groups that an administrator mapped | | `TestOpenIDProvider` |
| Attributes that a policy needs are missing | The policy cannot be evaluated, so the answer is `indeterminate`, which is no | A failing `forbid` that lets somebody in, as Cedar alone would | The explanation names the policy | `TestFailingForbidRefuses`, `TestWhatIsMissingRefuses` |
| Empty and `null` | In a change, `null` takes a value away and absence leaves it; empty names are refused | Widening access by an empty list | 400 | `TestInputIsStrict`, `TestCallerRules` |
| **Letters that look like others** | User names compare by a normalized form; an address with a wide @ is refused | Two people who look like one | 400 | `TestAddressesThatLookAlike`, `TestNamesThatLookLikeAddresses`, `TestIDsHaveOneSpelling` |
| Text that is not UTF-8, control characters in the log | Refused, or replaced where it must be recorded | Forged lines in a log | | `TestLogSurvivesStrangeText` |
| Outgoing addresses that lead inside | Refused after the name was looked up, also at the second look | Reading the inner network | "…is not allowed" | `TestResolvedAddressIsChecked`, `FuzzCheckURL` |

## Much of everything

| Case | What happens | At stake, and how it is kept | Afterwards, and what people see | Test |
|---|---|---|---|---|
| More than the machine can do | What gets no connection in 3 seconds gets 503; password hashing waits in a line of its own | Checks starve while people sign in | By itself | `TestTooMuchWork`, `TestLoad` |
| One tenant takes everything | It gets seven of eight connections at most, and its own limits | The neighbours stand still | 429 | `TestOneTenantLeavesRoom`, `TestTenantLimits` |
| **Millions of old rows** | Deleted in pieces of 10,000 | One statement was stopped after 30 seconds, for ever | | `TestCleanupOfMuch` |
| **Lists longer than a page** | `next` leads on; lists that ended silently are gone | Somebody who is not seen is not reviewed | *Show more* | `TestListsGoOn`, `TestRequestsBehindOthers` |
| Very large tenants | See `TestLargeTenant` | A page that never opens during an incident | | `TestLargeTenant` |
| A question that touches too much | Refused as `indeterminate`; lists say `complete: false` | A wrong "no more than these" | What to do instead is in the [guide](../authorization/README.md) | `TestLimitsAndFailuresRefuse`, `TestListsKnowWhatTheyDoNotKnow` |

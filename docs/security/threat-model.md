# Threat model

What could go wrong, what is done about it, and the test that fails if it is no longer done. The names of the
tests are checked by `TestDocuments`. Real cases behind the threats:
[notes on standards, §13](../research/notes/R3-standards-security.md), [notes on storage, §2.7 and §4.5](../research/notes/R5-storage-distributed.md).

**Nobody outside the project has reviewed this.** A test proves that one attack fails, not that there is no other.

## What is worth protecting, most valuable first

1. Signing keys and the master key: with them, anyone can be anyone.
2. Administrators and the policies that they publish.
3. The correctness of decisions, and the separation of tenants.
4. Credentials, sessions and tokens.
5. The audit log.
6. Personal data.

## Boundaries

```
 INTERNET                    │ B1            WARDREEVE                     │ B3
 browsers, attackers, bots ──┼─► sign-in, OAuth ─┐                     │
 applications (clients) ─────┼─► decision API   ─┼─► tenant ───────────┼─► PostgreSQL
 tenant administrators ──────┼─► admin API, SCIM ┘   B2: every tenant  │    (row security as
                             │                       is hostile to     │     second barrier)
 providers, webhooks, ◄──────┼── guarded client      every other       │
 gateways, JWKS        B4    │                                         │ B5
                             │                       master key ◄──────┼── operator, host, backups
 agent beside an application ┼─► signed copy of one application's state (B6)
 wardreeve-saml ─────────────────┼─► a client and a provider like any other (B7)
```

| Boundary | Not trusted |
|---|---|
| B1 network | Every request, header and forwarded address |
| B2 between tenants | The administrator of a tenant is an attacker of the others |
| B3 database | A stolen copy must not give passwords, tokens or keys |
| B4 outgoing | Addresses chosen by tenants; tokens and claims from others |
| B5 operator | Trusted. **Not** defended against, except that a checkpoint kept elsewhere reveals a rewritten audit log |
| B6 agent | The network between agent and server; the machine of the agent is as trusted as the application |
| B7 bridge | Trusted for the people of its own connections only |

## Assumptions

- TLS ends in Wardreeve or in a listed proxy. The operating system, the database superuser and the holder of the master key are trusted.
- Applications protect their keys, **enforce the answers**, and send true attributes. One that lies harms only itself.
- Clocks agree within 30 seconds between agents, applications and server.

## Signing in

| # | Threat | What is done | Test |
|---|---|---|---|
| T1 | Trying stolen or common passwords, also in parallel | Counted before checking; growing pauses per account and network; list of common passwords; passkeys | `TestThrottleCountsParallelGuesses`, `TestThrottleAfterWaiting`, `TestPasswordRules` |
| T2 | Locking somebody out on purpose | Known browsers have their own count; passkeys are not counted | `TestStrangerCannotLockOut` |
| T3 | Exhausting memory with password hashes | A limit on hashes at the same time, others wait | `TestLoad` |
| T4 | A half-finished sign-in used as a session, or to add a method | Different things in the database; changes need the full level; a code counts only for the account it was sent about | `TestOneFlowOneSession`, `TestOwnAccount`, `TestRiskAsksForMore` |
| T5 | A code or link used twice, also at once | One conditional statement per use | `TestSecondFactorCodesWorkOnce`, `TestLinksWorkOnceInParallel` |
| T6 | A session planted or stolen | New value at each sign-in and step-up; `__Host-` cookie; ends at once | `TestSessionLimits`, `TestOneFlowOneSession` |
| T7 | Forms sent from another site; framing | `Origin` and `Sec-Fetch-Site`, `SameSite`, `frame-ancestors 'none'` | `TestSignInPages`, `TestCallers` |
| T8 | Finding out who has an account | Same answer and same work for known and unknown; with LDAP, refusals on full seconds | `TestPasswordSignIn`, `TestRecovery`, `TestRefusalsTakeEquallyLong` |
| T40 | Recovery used to get past the second factor | Recovery replaces the password only; the person is told; all sessions end | `TestRecovery` |
| T41 | A stolen phone number or mailbox opens a strong account | Mail is level 1; SMS only without a better method and only if the tenant allows it | `TestEmailCodes`, `TestSecondFactorCodesWorkOnce` |
| T60 | A lost device keeps its passkey, because removing it fails | The ID in the list is the one that is accepted. **Failed in beta.1 and beta.2** ([advisory](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-r9vr-5f3g-hjmf)) | `TestRemovePasskey`, `TestKeyID` |
| T61 | A forgotten browser: the session ends unused, its refresh tokens do not | Every end has the same effect | `TestIdleSession` |
| T42 | A copied security key | A counter that goes back refuses the sign-in and is recorded | `TestPasskeys` |
| T64 | Somebody breaks into an application with sign-in pages of its own and reads the passwords typed there | **Not prevented, only narrowed:** just an owner gives this right, only to confidential clients of the organization; passkeys stay safe, because an answer counts on registered addresses only; the client is named in the audit log. Whoever does not want this uses the hosted pages ([ADR-037](../adr/037-application-owned-sign-in.md)) | `TestOwnPagesAreForTheOrganizationsOwn`, `TestPasskeysOfOtherDomains` |
| T65 | An attempt that one application began is finished by another client, or by another browser | Bound to the client; the application keeps it out of reach of the browser's scripts; the end is a code with PKCE and nonce that works once | `TestOwnPagesPassword`, `TestOwnPagesProvider` |
| T66 | A page calls the endpoints of a sign-in directly, with a secret that leaked into it | Requests with an `Origin` are refused | `TestOwnPagesAreForTheOrganizationsOwn` |
| T67 | An application lies about the browser's address and escapes the limits | Limits per account do not depend on it | `TestOwnPagesLimits` |

## OAuth, tokens, other providers

| # | Threat | What is done | Test |
|---|---|---|---|
| T9 | Redirect to an attacker | Exact comparison; a wrong one is never redirected to | `TestAuthorizeRefusals` |
| T10 | A stolen code; PKCE left out | PKCE for everybody, refused before a code exists | `TestAuthorizeRefusals`, `TestCodeMisuse` |
| T11 | One code or refresh token used twice at once | One conditional statement; a second use ends all that came from it | `TestParallelRedemption`, `TestRefresh` |
| T12 | A token of one kind, audience or tenant taken for another | `typ`, audience, issuer and keys differ; one algorithm per key | `TestContract`, `TestTenantsDoNotMix` |
| T13 | Mix-up of two servers | As a server: `iss` in every answer. As a client: each connection has an address of its own, and what arrives there counts only for a sign-in that began with it, also on pages of applications | `TestCodeFlow`, `TestOwnPagesProvider` |
| T14 | A client's proof replayed or meant for another server | Audience is the issuer only; ID used once | `TestClientAuthentication`, `TestDPoP` |
| T15 | An account taken over through an address at another provider | Found by issuer and subject; linking only from inside a signed-in session | `TestLinking`, `TestFederation` |
| T16 | Wardreeve made to call into the inside network | One guarded client for all chosen addresses | `TestAddresses`, `TestResolvedAddressIsChecked`, `TestNoRedirectsAndSizeLimit` |
| T17 | A consent page that lies | Client and tenant are shown; no open registration; own applications are marked by an administrator | `TestLoginAndConsent`, `TestRegistration` |
| T43 | A code on another device entered for an attacker (device flow) | The page shows the application and the code, warns, and asks; codes last 10 minutes and work once | `TestDeviceFlow`, `TestCommandLine` |
| T44 | A service turns a token it received into more rights | Exchange only of tokens meant for that service, to registered targets; for the same service only scopes that the person gave | `TestIntrospectionRevocationExchange` |
| T45 | An administrator of connections makes a provider that signs in owners | Whoever changes a connection needs the rights that its groups and attributes give; only an owner changes the issuer once accounts hang on it or it speaks for domains or attributes | `TestConnectionAuthority` |
| T46 | SAML: signature wrapping, comments in names, replay, wrong audience | Separate program; only signed elements are read; each assertion once, also across restarts and instances with a shared memory | `TestUpstreamRefuses`, `TestSeveralBridges` |
| T47 | An empty password accepted by a directory as anonymous; special characters in a search | Refused before the bind; values are escaped | `TestLDAP` |
| T48 | A stolen client certificate header | Read only from listed proxies | `TestClientCertificate` |

## Authorization

| # | Threat | What is done | Test |
|---|---|---|---|
| T18 | A forbid that fails disappears | Strict combination; schema checked at publication, also what a policy only asks for with `has`; IDs have one spelling | `TestFailingForbidRefuses`, `TestCompileFindsMistakes`, `TestIDsHaveOneSpelling` |
| T19 | Access after it was taken away | One transaction, primary database, no cache of facts or decisions | `TestRevokedAccessIsGoneAtOnce`, `TestExpiryNeedsNoJob` |
| T20 | A limit or timeout read as "no relation" | Incomplete facts make the answer indeterminate | `TestLimitsAndFailuresRefuse` |
| T21 | A malformed model or policy, or one built from input | Compiled before storing; size limits; fuzzed | `FuzzCompile`, `FuzzNotation` |
| T22 | Expensive relationships | Limits on groups, ancestors, candidates and time | `TestLimitsAndFailuresRefuse` |
| T23 | A list shows more than a check allows | Every entry is checked, and so is every object that a policy names (T127) | `TestDatabaseAgreesWithReference`, `TestListsKeepToPolicies` |
| T24 | Delegating or granting more than one has | Checked against the giver, at the decision for delegations | `TestDelegation`, `TestNoEscalation`, `TestApplicationAdminCannotEscalate` |
| T25 | An explanation tells secrets | Own permission; others get the reason and the message of the policy | `TestDecisions`, `TestCallerRules` |
| T26 | Two allowed changes break a rule together | They wait for each other on the tenant's row | `TestLastOwnerStays`, `TestSeparationOfDutiesUnderConcurrency` |
| T62 | A policy lets everybody in and looks harmless | Marked in the console and by `wardreeve policy test`; the starting policy is tried with strangers; a missing fact refuses | `TestStarterLetsNoStrangerIn`, `TestWhatIsMissingRefuses` |
| T63 | Somebody who may edit people gives them attributes that open something | A permission of its own | `TestAttributesNeedTheirOwnPermission` |
| T49 | Approving one's own request, or approving twice | Never the requester; one vote per person; for policies, nobody who wrote a part | `TestApprovalRaces`, `TestRequestRules`, `TestPolicyLifecycle` |
| T50 | Emergency access that nobody notices | Approvers are told at once; it stays open until another person has looked at it | `TestEmergency` |
| T51 | An agent serves old or forged state | Signed by the tenant's key, bound to application and order; refuses past its age; hears of ended sessions | `TestAgent`, `TestReplicaFollows`, `TestAgentAndEndedSessions`, `FuzzReplica` |
| T52 | An agent used by another program on the machine | Token of 32 characters or more unless it listens locally | `TestCallers`, `TestLoad` |

## Tenants

| # | Threat | What is done | Test |
|---|---|---|---|
| T27 | A query that forgets the tenant | Tenant in every key; the source is searched for queries without it; row-level security, forced | `TestTenantInEveryKey`, `TestEveryQueryNamesTheTenant`, `TestRowSecurity` |
| T28 | A tenant named in a header | Address or authenticated caller only | `TestRouting`, `TestCallerAddress` |
| T29 | A token of one tenant used in another | Own issuer and keys | `TestTwoTenants`, `TestTenantsDoNotMix` |
| T30 | One tenant slows the others | Limits per address and question; a tenant cannot hold all database connections; limits per tenant if the operator sets them | `TestLimitAndMetrics`, `TestOneTenantLeavesRoom`, `TestNoisyTenant`, `TestTenantLimits` |
| T31 | Script of a tenant on a shared address | No markup from tenants; strict policy; logos are pictures kept here, no SVG | `TestSignInPages`, `TestConsole`, `TestLogo`, `TestLogoUpload` |
| T53 | A host name claimed that belongs to somebody else | Proof by DNS before it works; an unproven claim keeps nobody out | `TestRouting`, `TestDomainsBelongToWhoProvesThem` |

## Platform

| # | Threat | What is done | Test |
|---|---|---|---|
| T32 | A signing key is stolen | Encrypted at rest; changed by itself; withdrawn at once by hand | `TestLifecycle`, `TestBoxBinding` |
| T33 | A backup is stolen or changed | Encrypted and authenticated with a key from the master key, which is kept apart; tokens as hashes, secrets encrypted; short codes under a slow hash | `TestSecondFactorCodesWorkOnce`, `TestExportAndImport`, `TestBackupAndRestore`, `FuzzOpenFile` |
| T34 | Audit events changed or deleted | The server's role can only add; chain; checkpoint kept elsewhere | `TestAppendOnly`, `TestChain` |
| T35 | An administrator is taken over | Second factor required by default for whoever administers; the person is told of changes | `TestPolicyRequiresSecondFactor`, `TestCallerRules` |
| T36 | A malicious dependency or build | Few and pinned; nothing from npm in the product; checksums, SBOM and provenance for releases | `scripts/release-smoke.sh` |
| T37 | Secrets in logs | Paths are logged without their query; errors hide passwords; the logs of the tests are searched | `TestSignInPages` and all others with a server, `TestSenders` |
| T38 | A forged `Host` in links | Addresses come from the configuration | `TestRouting` |
| T39 | Restoring a backup brings back access | `wardreeve restored` ends sessions, tokens, API tokens, recovery codes and links, starts a new epoch, and says what else is as it was until somebody has confirmed it | `TestRestored`, `scripts/compose-test.sh` |
| T54 | A token of SCIM used against administrators | Without the right to change everybody it reaches only people it created; addresses of administrators cannot be changed by it | `TestSCIMAndAdministrators` |
| T57 | Somebody takes another's address as a username | A proven address wins over a name; at registration a name with `@` must be the person's own address | `TestNamesThatLookLikeAddresses` |
| T58 | Sending somebody any number of messages | Counted per person, per network, and per person who asks for approval | `TestMessagesAreCounted`, `TestRequestsInARow` |
| T59 | Entries of others pushed out of the decision log | Text the database refuses is replaced before it is stored; what is lost is counted in `wardreeve_decision_log_dropped_total` | `TestLogSurvivesStrangeText` |
| T55 | A webhook forged or replayed | Signature over ID, time and body | `TestWebhookSignature`, `TestDeliverWebhook` |
| T56 | A request that crashes the server | Contained to that request; parsers of foreign input are fuzzed | `TestPanicIsOneFailedRequest`, `FuzzCheckURL`, `FuzzHash` |
| T68 | A temporary account outlives its purpose because a job failed | Every place that accepts an account compares the time itself; the job only cleans up | `TestAccountEnds`, `TestAccountEndByAPI` |
| T69 | A tenant is erased by mistake, by a defect, or by somebody without the right | Its name must be typed; it is suspended for a time first; the database refuses to delete a tenant that is not due; another tenant's rows are out of reach | `TestDeleteTenant`, `TestTenantsAreManagedInOnePlace` |
| T70 | Rules lock everybody out | An owner without an end is always required; the last one is never suspended | `TestAccountEndByAPI`, `TestUnusedAccounts` |
| T71 | A stolen session downloads everything about a person or deletes the account | Deleting needs a fresh sign-in at the account's level; the download has no secrets or hashes in it and is recorded | `TestLeaving`, `TestPersonalData` |
| T72 | A program that nobody registered pretends to be another one | The host that describes it is on the consent page, its own name is cut and cleaned, and people are asked every time; return addresses only on that host or the person's device. **A program on the same device can still use another one's document** | `TestPublishedClient`, `TestPublishedClientRefusals`, `TestPublishedNames` |
| T73 | The document of a client makes Wardreeve call inside the network, or endlessly | The guarded client, no redirects, 5 KB, 6 seconds, one attempt in 5 seconds for each address, and only hosts that an application named | `TestPublishedClientRefusals`, `TestAddresses` |
| T74 | Somebody takes over the address of a client | When the document is about another client, everything the client held ends; a change of addresses counts at the next reading, at most a day later | `TestPublishedClientChanges` |
| T75 | Somebody loses an application and keeps getting tokens for it with an old refresh token, through another client, or by exchange. **Possible until 1.0.0-beta.4** | Whether they may use it, and the level it asks for, are asked again for every new token, for the application that the token is for | `TestAssignmentCountsLater` |
| T76 | Whoever runs an application reads attributes of people through its tokens | Arranging that needs the right to see people; the consent page names them; claims with a meaning cannot be replaced | `TestClaimsNeedARight`, `TestClaims` |
| T77 | A restriction that one administrator made is undone by another who saves an old form, or by two changes at the same moment. **The second was possible until 1.0.0-beta.4** | Changes of one object wait for each other; the console says what it saw (`If-Match`) and is refused if it is no longer so | `TestChangesAtTheSameTime`, `TestChangeWhatYouSaw` |
| T78 | Somebody registers with another person's address and a password of their own, and waits for that person to click the link. **Possible until 1.0.0-beta.4** where anybody may register | The account is made only when the chosen password is typed in the browser that opened the link | `TestInviteAndSignUp`, `TestSignUpWithoutPasswords` |
| T79 | An imported password hash costs so much that a few sign-ins stop the server. **Possible until 1.0.0-beta.4** only for the operator, with a changed file for `wardreeve tenant import` | Limits for memory, passes and rounds at each import; memory for hashing is shared out by size | `TestHashes`, `FuzzHash` |
| T80 | People choose a password that is known from a break-in elsewhere | A built-in list; if the operator names one, a list of hundreds of millions, which learns five characters of a hash. Without an answer from it the password is accepted, and the log says so | `TestBreachedPasswords`, `TestBreachedPasswordsAPI` |
| T81 | A stolen API token or administrator's session is used from elsewhere | Both can be bound to networks; a token from outside is refused and reported. **Whoever is in the network is not stopped by it** | `TestAdministrationNetworks`, `TestTokenNetworks` |
| T82 | A browser is told to forget a passkey that still counts, or learns who has an account | Only when the account named by the passkey exists in this tenant and no longer has it. Whoever knows the ID of an account can learn that it exists: IDs are random enough not to be guessed, and applications have them anyway | `TestRemovePasskey` |
| T83 | Somebody with the password and the phone number of an account asks for a code by SMS, although it has a passkey or an app. **Possible until 1.0.0-beta.4** where SMS codes are on | SMS is not offered to accounts with something better, and a code is sent only where the step offers it | `TestTextMessages` |
| T84 | Codes by mail where the tenant turned them off. **Until 1.0.0-beta.4 they could be asked for by hand** | The same rule for the page and for the request behind it | `TestNoCodesByMail` |
| T85 | An address that looks like another one becomes it, such as one with a wide @ | What comes out of the normalisation is checked again as an address | `TestAddressesThatLookAlike` |
| T86 | A stolen session moves the account to another address, or somebody holds an address that is not theirs, or tries which are taken. **Possible until 1.0.0-beta.4** | It needs a fresh sign-in; the new address counts when its link is opened; the old one is told; "taken" is said only to who reads the mail there | `TestChangeEmail`, `TestOwnAccount` |
| T87 | An older recovery link in a mailbox is used after the account was recovered or got a new password. **Possible until 1.0.0-beta.4**, for as long as the link was valid | They end together | `TestRecoveryEndsOtherLinks` |
| T88 | A request for access is not seen by the one who has to decide, because many others are newer. **Possible until 1.0.0-beta.4** | Those of others are passed over and do not take its place; lists say when there is more | `TestRequestsBehindOthers`, `TestListsGoOn` |
| T89 | An organization writes mails that lead people to somebody else's page, in the name of the server's operator | Its texts cannot contain addresses of pages, control characters or markup; only `{link}` leads somewhere, and it is always this server or the application chosen for links. **It can still write any words**, and an operator who hosts strangers should watch `mail_text.changed` | `TestMailTexts` |
| T90 | A file for the setup brings secrets into version control, or removes what nobody meant to | Secrets are names of variables, and are never printed; what is not in the file is only reported, unless `--delete` is given | `TestStateInFiles`, `TestStateFileIsChecked` |
| T91 | An address leads to a standby that is behind, and what was taken away is permitted | Every connection asks whether it has a primary, whatever the address says | `TestFailover` |
| T92 | Two arrivals at the same moment make two accounts for one person, or mix two people | First arrivals of a tenant wait for each other and look again; the database allows each outside identity once | `TestArrivingTogether` |
| T93 | Somebody with the old password has begun to sign in when the owner of the account changes it | Whatever ends the sessions of an account ends the sign-ins that were begun with it, except the one in which it is done | `TestBegunSignInsEnd` |
| T94 | Records pile up until the disk is full | Deleted in pieces, each table for itself | `TestCleanupOfMuch` |
| T95 | People who left a directory stay, because something is wrong with one of them | Each account for itself; what went wrong is reported | `TestLDAP`, `TestLastOwnerComesWithoutTheGroup` |
| T96 | Sessions or tokens were stolen, and nobody knows whose | One request signs out everybody but the one who asks, with a fresh sign-in and the right to change settings; at once, for any number | `TestSignOutEverybody`, `TestManageFromScripts` |
| T97 | A stolen API token is used, and the log blames only its owner | Each event names the token or client it was done with, and can be found by it | `TestAuditSaysWithWhat` |
| T98 | A session was ended at the identity provider and goes on here; or a stranger signs people out with a false message | The provider's signed message ends what came from its session. Signature, issuer, client, time, kind and ID are checked; an ID token does not pass | `TestEndedAtTheProvider` |
| T99 | One organization keeps the codes, webhooks or the regular work of all others waiting, with a receiver or directory that never answers. **Possible until 1.0.0-beta.4** | Each receiver is a queue of its own, with at most 4 at once for the webhooks of one organization; mails never wait for webhooks; directories are compared apart from the regular work, 30 minutes at most | `TestSlowReceivers`, `TestSlowDirectory` |
| T100 | Whoever hangs up while the keys of an outside client or provider are being read keeps everybody else from having them: for 30 seconds each time, after a restart as long as they go on. **Possible until 1.0.0-beta.4** | What is read for everybody does not end with the one who asked first; it has a time limit of its own | `TestKeysOfSomebodyWhoLeft`, `TestKeysOfTheServer` |
| T101 | A name, a role or an organization with letters that change the direction makes a page or mail in Arabic say something else, or moves a link | Values are isolated in languages from right to left, in pages by `<bdi>`, in mails by the signs of Unicode; a link stands on its own line, outside of any isolation, and codes are never reordered. Translations are part of the program and cannot be changed by an organization, except the texts of its mails, where addresses are refused | `TestLanguages`, `TestTexts` |
| T102 | The choice of a language is used to lead somebody elsewhere, to end their sign-in, or to change their account from another site | The form takes only languages that are offered and goes back only to a page of the same tenant; other sites cannot send it; it touches no state of a sign-in. An account takes a language only from the person signed in to it, and that is recorded | `TestLanguages` |
| T103 | Somebody removes traces from the audit log through the rule that shortens it, or cuts a piece out of the middle | The database refuses whatever is younger than a year and every tenant without the rule. The event of the cut says what is gone; the check goes from there to the newest seal and names a hole. A checkpoint outside shows the rest | `TestShorten`, `TestChain` |
| T104 | The key with which Wardreeve proves itself to a provider is used to make a token of the tenant, or at another provider | A key for each connection, at an address of its own, never among the keys of the tenant; the private half is never shown; it is not sent as a secret if the connection goes back to one | `TestKeyInsteadOfSecret` |
| T105 | A stranger's job at the same platform, such as another repository at GitHub, signs in as a program of the tenant; or somebody takes over the name of a repository | Issuer, audience and the whole subject have to be equal, without patterns; IDs in the subject or as claims outlast a change of names, and the console asks for them. What a refused token said is only logged if its signature was right | `TestClientAuthentication`, `TestGitHubActions` |
| T106 | Somebody who had an account for a moment, or an administrator, leaves a way to come back: a passkey, an app, a connected provider, an API token, another address or phone number | The person gets a mail about each, at the address from before; all are on the account page and in the audit log. No mail for changes by SCIM and directories | `TestOwnAccount`, `TestLinking` |
| T107 | A secret that was given up because it leaked counts again, after the client changed to a key and back. Or whoever finds an administrator's open browser adds a key of their own instead of a secret, which would need a sign-in. **Possible until 1.0.0-beta.4** | Secrets are deleted with the change, and those that old versions left behind before they could count again. Any change of what proves a client, or leads into another person's account, needs a sign-in within the last hour | `TestSecretOrProof`, `TestCallers` |
| T108 | A provider is taken over and switched off, and a sign-in through it that is under way still ends in a session. **Possible until 1.0.0-beta.5**, for 15 minutes | Whether the provider is switched on is asked again when its answer counts; what came from it can be ended in one step | `TestSwitchedOff` |
| T109 | An approval for a small amount is used for a large one | The policy names the values; the approvers see them; with other values the approval does not count, and a value that cannot be read is never the same | `TestApprovedForTheseValues`, `TestRequestsFollowTheRules` |
| T110 | One approval is used for the same operation again and again, or twice at the same moment | The application uses it up, once; who comes second is told not to do it. **An application that leaves this out repeats it until the time is over** | `TestRequestsFollowTheRules`, `TestApplicationAsksForApproval` |
| T111 | People approve for each other what they may not approve for themselves, or choose an approver that suits them | Never one's own; approvals of suspended people do not count; who may approve through an object is what the model says. **Two people who agree are not stopped, nor is somebody who may hand out the action that approves** | `TestApprovedByThoseInCharge`, `TestApprovalRaces` |
| T112 | An application asks in the name of somebody who is not there, and the approvers believe it | It has to send a token that this person gave it, which counts at this moment; the log names the client | `TestApplicationAsksForApproval` |
| T113 | An address or a time is written so that a rule does not recognize it, such as `::ffff:10.0.0.1` | One reading for each type; IPv4 in IPv6 is read as IPv4; anything else makes the answer indeterminate | `TestTypedAttributes` |
| T114 | A role waits for an application or type that does not exist, and opens it when something gets that name | *Insights* names such roles and clients that nobody uses. **It is reported, not prevented** | `TestFindings`, `TestUnusedClients` |
| T115 | The database dies in the middle of a sign-in, a change or a request for tokens, and somebody ends up with more than they were told, or guesses without being counted | Each step is one transaction; a guess is counted before it is looked at; the answer comes after the commit | `TestEveryQueryMayBeTheLast`, `TestEveryQueryOfASignInMayBeTheLast`, `TestEveryQueryForTokensMayBeTheLast` |
| T116 | An application is told to hide fields and shows them, because each has to do it by itself | One function in each library, tested with the same cases; a refusal shows nothing, and an unknown obligation refuses. **Nested fields, searches and exports are the application's** | `TestContract` |
| T117 | Somebody who writes policies for one organization ends the server for all, or keeps it busy, with conditions that are nested without end. **Possible until 1.0.0-beta.5** | How deep and how long a policy is, is weighed before it is read: in one pass, without recursion. What is refused was never parsed. The same check guards what was stored before | `TestNestedConditions`, `TestStrangeInput` |
| T118 | A directory, or the filter for it, does the same: nested filters, an answer of gigabytes, or any number of them. **Possible until 1.0.0-beta.5** | A filter of 1000 bytes; messages of 4 MiB; 8 MiB and 20 seconds for an answer, counted above the encryption; one person at a time in memory | `TestHostileDirectory`, `TestTalkativeDirectory` |
| T119 | A policy is written so that an agent does not see that it needs what only the server has, and the agent decides with a zero in its place | The agent looks at the parsed policy, where every way of writing a name is the same | `TestReplicaLeavesToTheCenter` |
| T120 | Somebody with an account adds a passkey with a key so large that each sign-in with it takes the server minutes. **Possible until 1.0.0-beta.5** | An answer of an authenticator has at most 16 KiB, which bounds the key and the signature. Keys of clients and providers are limited by the JOSE library | `TestPasskeys` |
| T121 | A requester misleads the approvers: a value that looks like another one, an action or object that is a text, a mail that says something else than the request | What others wrote stands in quotes, signs that turn the line around are shown as codes, an action has to look like one. **A reason may still be a lie** | `TestValuesAreLegible`, `TestApprovedForTheseValues` |
| T122 | Approvers are flooded, so that they approve without reading | 20 requests that wait for each person, and 20 withdrawn in an hour | `TestRequestsInARow` |
| T123 | One organization takes the memory of the server: it names thousands of addresses, and each answers with a megabyte of keys. **Possible until 1.0.0-beta.5** | 2000 sets of 100 keys, without certificates and long names; descriptions of providers of 10 KiB | `TestKeysTakeLittleRoom` |
| T124 | One organization, or a stranger with a client of their own, takes the connections to the database by being slow. **Possible until 1.0.0-beta.5**, for its own share of them | No call to others while there is a transaction; each organization has a share | `TestClientAuthentication`, `TestOneTenantLeavesRoom` |
| T125 | One organization takes the places for comparing passwords, with a flood or with imported passwords that take long. **Possible until 1.0.0-beta.5** | At most three quarters for one. **With one place, on a machine with one processor, there is nothing to divide** | `TestHashesLeaveRoom` |
| T126 | A stranger fills the audit log, which cannot be emptied, with clients that do not exist. **Possible until 1.0.0-beta.5** | A limit for each network, with a line in the log of the server for the rest | `TestClientAuthentication` |
| T127 | A list used as a filter shows objects that a policy refuses by name: somebody may read everything, a policy excludes one folder, and the list said *all* without an exception. Opening them was refused. **Possible until 1.0.0-beta.5** | Objects and containers that policies name, and what lies in them, are checked as well. The libraries read the answer for the application | `TestListsKeepToPolicies`, `TestContract` |
| T128 | A member makes the delegations of a colleague useless with many others. **Possible until 1.0.0-beta.5** | Only delegations for this action that lead to the named person are looked at | `TestEveryDelegationCounts` |
| T129 | An approval is used up for something else than it was given for | The application repeats its question; person, action, object and approved values are compared | `TestApplicationAsksForApproval`, `TestRequestsFollowTheRules` |
| T130 | Somebody got access with an old password, and it outlives the change of the password. **Possible until 1.0.0-beta.5** when the change was asked for at the sign-in, because the password had leaked, was temporary or too old: offline access and API tokens stayed. On the account page and with a recovery link they ended | One way ends everything of a person: sessions, tokens, offline access, API tokens | `TestOldPasswordsEnd`, `TestTokensFollowTheRules` |
| T131 | An owner sees a session that they do not know and ends it, and the application in it keeps its offline access. **Possible until 1.0.0-beta.5** | Ending a session from a list takes everything from it back. Signing out does not, as the standard says | `TestOwnAccount`, `TestTokensFollowTheRules` |
| T132 | A stolen refresh token is noticed and its access ends, and an agent goes on answering for the access token that the thief got last. **Possible until 1.0.0-beta.5** for as long as that token lasts, 5 minutes by default and a day at most | Agents learn of everything that is taken back from a person's applications, and leave such tokens to the server | `TestTokensFollowTheRules` |
| T133 | While a person ends everything, somebody in their account asks for access that outlasts it, and the two cross. **Possible until 1.0.0-beta.5**: an API token, offline access or a token for a delegation that was made in the same fraction of a second stayed | Whatever outlasts a session is made while it is held, so the end comes before it or after it, not in between | `TestNothingIsGivenWhileItEnds`, `TestNothingIsLeftBehind` |
| T134 | A token that lets its holder use part of somebody's access is made by whoever is in their account for a moment. **Until 1.0.0-beta.5** it survived a new password, and nobody was told | It ends with the other tokens of the person, and they get a mail when one is made | `TestNothingIsLeftBehind` |
| T135 | Somebody acts for another person, and a policy forbids it because of something that only the application knows. **Until 1.0.0-beta.5** `list-objects` with `on_behalf_of` listed such objects as sure, and also those for which a policy wants something that the application did not say it does. `check` refused | Such objects are conditional | `TestListsKeepToPolicies`, `TestListForSomebodyElse`, `TestAuthZEN` |
| T136 | Somebody reads the mailbox of a person who was invited and came in another way, and opens the old invitation. **Possible until 1.0.0-beta.5** for 72 hours after it was sent: it let them choose a new way to sign in, past the second factor that the account had meanwhile | The invitation ends when the account becomes active, in whichever way; one that is open asks for the second factor | `TestInvitationAfterArrival` |
| T137 | Where codes by mail are allowed, a stranger has one sent, and uses up the guesses for somebody's authenticator app and recovery codes. **Possible until 1.0.0-beta.5** | Each kind has a count of its own, and the last two can only be tried after a first factor | `TestStrangerCannotLockOut` |
| T138 | Somebody names an address that is not theirs at a provider where anybody can register, and occupies it here. **Possible until 1.0.0-beta.5** | An address that the provider does not vouch for waits until its link is opened, as one that people type themselves | `TestLinking` |
| T139 | Somebody begins to connect an account of their own in a stolen session, and finishes after it was ended. **Possible until 1.0.0-beta.5** for 15 minutes; the person got a mail | It counts only while the session does | `TestLinking` |
| T140 | Guessing the password of somebody in a directory, with each spelling that the directory takes for their name. **Possible until 1.0.0-beta.5**, if the directory does so; the limit for a network counted | What counts is the entry that is found | `TestLDAP` |
| T141 | Where a second person approves policies: a version in review is thrown away, and another text gets its number, while the approver still has the page open. **Possible until 1.0.0-beta.5** | A number is never given again | `TestPolicyLifecycle` |
| T142 | Somebody with authority for a while ends or shortens what was given for good. **Possible until 1.0.0-beta.5**: what they said about its end counted | What is stored counts | `TestNoEscalation` |
| T143 | Whoever manages groups or people gets access that is not a role: a policy or a relationship names a group, or somebody owns documents | **Not stopped, and said so** beside both permissions: only roles are compared. Both are marked as sensitive | – |
| T144 | An application names something of another application, or a group, as the container of its own object, and learns from the answer who has access there. **Possible until 1.0.0-beta.5** | Containers are the application's own, or groups if its model puts things into groups | `TestRequestsRefused` |
| T145 | The page on which somebody allows a program names the program's own application, while the access is for another one. **So until 1.0.0-beta.5**, for clients that an administrator allowed to ask for both | It names the one that the access is for, and what was allowed for one does not count for the other | `TestLoginAndConsent` |
| T146 | A program that described itself is refused, because its description changed, and goes on in the next seconds with what was remembered. **Possible until 1.0.0-beta.5** | The refusal is remembered | `TestPublishedClientRefusals` |
| T147 | Two rules guard one address of an application, and it carries out what only one of them asks for, such as hiding a field. **So in the libraries until 1.0.0-beta.5**, apart from .NET | The decision has the obligations of both, and `visible` follows all | The contract of the libraries, `TestObligationsAddUp` |
| T148 | An application passes on an ID that a browser sent, and it is `..`: the address of one session becomes that of the account, which is deleted. **Possible until 1.0.0-beta.5** with the Python library, and with the Go library if it was given an HTTP client of its own; only where people may delete their accounts | No library sends a path with such a step | `TestNothingGoesElsewhere`, and the same test in each library |
| T149 | The proxy of a company answers for the agent on the same machine, and sees the tokens. **Possible until 1.0.0-beta.5** with the libraries for Python, PHP and .NET, if `HTTP_PROXY` is set and `NO_PROXY` is not | Addresses with `http` are only this machine, and go through no proxy | `test_this_machine_needs_no_proxy`, `testThisMachineNeedsNoProxy` |
| T150 | A server that redirects gets the tokens, or answers for Wardreeve. **Possible until 1.0.0-beta.5** with the Go library and an HTTP client of one's own, and with the agent | No library follows redirects | `TestNothingGoesElsewhere` |
| T151 | Somebody registers as `client-…` with the name of another person and appears as them in the console. **Possible until 1.0.0-beta.5** where people choose their username | Only accounts of programs are called by their name | `pure.test.ts` |
| T152 | Somebody has their account confirmed with the address of a person who takes the mail for their own. **Possible until 1.0.0-beta.5** | Mail and page name the account | `TestChangeEmail` |
| T153 | A stranger asks for a recovery link with another port in the address, and a proxy passes it on. **Possible until 1.0.0-beta.5** for tenants with a host name of their own; the token gets lost only to who answers on that port with a valid certificate | The port is that of the configuration | `TestRouting` |
| T154 | Somebody gets a relationship or role at the object `*` and sees everything of its type in lists. **Possible until 1.0.0-beta.5** where IDs can be chosen | No object has this ID | `TestNoObjectIsCalledStar` |
| T155 | A prohibition asks for the groups of `resource.owner`, never applies, and nobody notices. **Possible until 1.0.0-beta.5** | Such a policy is not published | `TestPoliciesSeeOnlyPrincipal` |
| T156 | Whoever can write where the backups are puts a file of their own there, which the next restore runs as the owner of the database. **Possible until 1.0.0-beta.5** if the operator overlooked a line | What is not encrypted needs `--plain` | `TestBackupAndRestore` |
| T157 | The name of an organization or person carries a link into mails to strangers. **Possible until 1.0.0-beta.5** for the organization | Refused or left out | `TestLeaving`, `TestChangeEmail` |
| T158 | Two requests begin in the same microsecond, and one is taken for the other: an old state overwrites a suspension that nobody saw, or a token that was just taken back makes one more change. **Possible in 1.0.0-beta.5** for the first, by accident and very rarely | The time of a change always grows, and who ended something is told by the transaction | `TestChangesOfOneMoment`, `TestChangesAtTheSameTime` |

## What remains

- The operator and the database superuser can read and change everything, except what a checkpoint kept elsewhere proves.
- Signed access tokens work until they expire, for whoever only checks the signature.
- Wardreeve cannot see whether an application enforces an answer or carries out an obligation.
- An agent that is cut off uses old state until its maximum age.
- A tenant can slow the others within its share of the connections, if the operator sets no limits.
- The same hands wrote, tested and reviewed this.

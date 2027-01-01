# Master capability matrix

Every capability that this work looked at, with its outcome. It was gone through as a whole in each discovery pass ([log](DISCOVERY-LOG.md)). What each protocol supports in detail, and on what evidence, is in
[compatibility](../compatibility.md); it is not repeated here.

**Classes:** 1 there, adequate. 2 there, incomplete. 3 missing, high. 4 missing, medium. 5 missing, low. 6 not for Wardreeve. 7 better from outside. 8 needs research. 9 blocked by something outside. 10 a decision of the owner.
**Was → is:** what was found at 1.0.0-beta.4, and what it is now. Nothing is left in class 3, and nothing in 4 without a reason.

## A. Signing in

| Capability | Was → is | Outcome |
|---|---|---|
| Password, with Argon2id, limits, equal times | 1 | `TestPasswordSignIn`, `TestRefusalsTakeEquallyLong`, `TestThrottleCountsParallelGuesses` |
| Comparison with known passwords | 4 → 1 | `TestBreachedPasswords`. The address is the operator's choice, off by default |
| Passkeys, security keys, several per person, suggestions in the form | 1 | `TestPasskeys`. Never tried with hardware or a phone: 9 |
| Telling browsers that a passkey was removed | 4 → 1 | `TestRemovePasskey` |
| Passkeys for native Android applications (`android:apk-key-hash`) | 5 | No library for mobile applications yet; the hosted pages work in the system's browser |
| Authenticator app, recovery codes | 1 | `TestTOTPVectors`, `TestSecondFactorCodesWorkOnce` |
| HOTP, codes on printed cards | 6 | Out of use; recovery codes do it |
| Code by mail | 2 → 1 | Could be asked for where it was off: corrected. `TestNoCodesByMail` |
| Code by SMS | 2 → 1 | Could stand in for a passkey: corrected. `TestTextMessages`. A real gateway: 9 |
| Magic links | 6 | Mail scanners open them; a code does the same |
| Push to an own app | 6 | Needs an app of our own and its stores; passkeys on the phone replace it |
| QR and cross-device sign-in | 1 | Passkeys (hybrid transport, by the browser) and the device flow, `TestDeviceFlow` |
| Certificates of people, smart cards | 7 | An identity provider or a proxy that knows them |
| Kerberos, Windows sign-in | 7 | Through Entra ID, AD FS or Keycloak over OpenID Connect |
| Attestation of keys, level 3 | 5 | Nobody asked; needs a store of trusted makers |
| Recovery that asks for the second factor, ends what was begun | 2 → 1 | `TestRecovery`, `TestRecoveryEndsOtherLinks`, `TestBegunSignInsEnd` |
| Risk checks, step-up, fresh sign-in | 1 | `TestRiskAsksForMore`, `acr` and `max_age` |
| Trusted device that skips the second factor | 6 | Weakens it; passkeys are already one step |
| CAPTCHA, reputation of addresses | 7 | A proxy in front has the data |
| Continuous authentication (behaviour, posture) | 7 | Signals of a device manager; a policy can use attributes the application sends |
| Notice of a sign-in from a new device | 1 | `TestStrangeBrowser` |
| Pages of an application's own | 1 | [ADR-037](../adr/037-application-owned-sign-in.md) |

## B. Protocols and federation

| Capability | Was → is | Outcome |
|---|---|---|
| OAuth 2.0 and OpenID Connect provider, PKCE, PAR, DPoP, mTLS, device flow, token exchange, introspection, revocation, logout in three ways | 1 | [Conformance](../security/conformance.md) |
| OAuth 2.1 | 1 | Its rules are kept; the document is a draft |
| Clients that describe themselves (MCP) | 4 → 1 | [ADR-043](../adr/043-clients-that-nobody-registers.md), `TestPublishedClient`, `TestMCPClient` with the official client |
| Attributes of people as claims | 4 → 1 | `TestClaims` |
| Assignment and second factor asked again at renewal | 3 → 1 | `TestAssignmentCountsLater` |
| **Back-channel logout from an upstream provider** | 4 → 1 | `TestEndedAtTheProvider`, `TestKeycloak` |
| Any OpenID provider, GitHub, LDAP, SCIM in, SAML both ways | 1 | [Compatibility](../compatibility.md). With real accounts of vendors: 9 |
| SAML single logout, artifact binding | 5 | The bridge would need a memory of sessions; back-channel logout covers the OpenID side |
| FAPI 2.0 as a profile | 5 | Every part is there; walked through, not certified. Certificate algorithms and client kinds would have to be forced per client |
| Request objects (JAR), JARM, `claims` parameter, RAR | 5 | PAR does what JAR is for; nobody asked for the others. [ADR-035](../adr/035-what-was-examined-and-left-out.md) |
| CIBA, OpenID4VC, WS-Federation, RADIUS | 6 | No user needs them |
| Pairwise subjects | 5 | Useful against tracking between applications of strangers; here one organization owns them |
| Registration open to everybody (RFC 7591 without a token) | 6 | Replaced by clients that describe themselves |
| Shared signals (SSF, CAEP): sending and receiving | 5 | Webhooks and back-channel logout carry the same facts. Look again when a second product a user has speaks it |
| Identity assertion grants (ID-JAG), transaction tokens, attestation of clients, status lists | 8 | Drafts at the end of 2026; the first to look at when final |
| SCIM out of Wardreeve | 7 | Webhooks, or the provider upstream |
| SCIM bulk, sorting, cursors (RFC 9865) | 5 | No known client needs them |
| DPoP nonces | 5 | Replay is prevented by remembering proofs |

## C. Life of an identity

| Capability | Was → is | Outcome |
|---|---|---|
| Registration, invitation, verification | 2 → 1 | A registration could be prepared for somebody else: corrected. `TestInviteAndSignUp`, `TestAddressesAreProven` |
| Change of address counts when proven | 2 → 1 | [ADR-047](../adr/047-an-address-counts-when-proven.md) |
| End of an account by date or disuse | 4 → 1 | [ADR-042](../adr/042-ends-of-accounts-and-tenants.md), `TestAccountEnds`, `TestUnusedAccounts` |
| Import of people with password hashes | 4 → 1 | [ADR-045](../adr/045-how-accounts-arrive.md), `TestImportUsers` |
| Import of second factors | 5 | Formats differ; people enrol again |
| Export of one's own data, deletion by oneself | 4 → 1 | `TestPersonalData`, `TestLeaving` |
| Suspension, restoration, erasure | 1 | `TestSuspendedWhileSigningIn`, `TestForget` |
| Linking, several identities, joining by proven address | 1 | `TestLinking`, `TestArrivingTogether` |
| Merging two accounts into one | 5 | Rights of both would add up unseen. Link the identity to the account that stays, suspend the other |
| Directory sweep (LDAP) | 2 → 1 | One bad account stopped it: corrected. `TestLDAP` |
| Groups, nested, of a kind, with managers | 1 | `TestEngineAgreesWithReference` |
| Groups by a rule on attributes | 5 | Policies use the attributes directly, which is always current |

## D and E. Authorization and obligations

| Capability | Was → is | Outcome |
|---|---|---|
| RBAC, ReBAC, ABAC, ACL, denial, delegation, time, scope | 1 | One graph, one engine; a second, naive one agrees: `TestEngineAgreesWithReference` |
| Versions, review by a second person, scenarios, preview, rollback, explanation | 1 | `TestPolicyLifecycle`, `TestPreviewReportsChangedAnswers`, `TestExplanationShowsThePath` |
| Lists: what may somebody, who may | 1 | `complete` says if a limit was reached. `TestListsKnowWhatTheyDoNotKnow` |
| Data filters from policies (conditions as SQL) | 5 | The parents in the answer of the list do it for hierarchies; conditions over the application's own columns stay in the application |
| Fields, masks, exports, watermarks, approval, second factor | 1 | Obligations; what Wardreeve can check it checks ([ADR-018](../adr/018-obligations-aegis-can-settle.md)). Whether an application carries one out cannot be seen, and is said so |
| An obligation that the application does not know | 1 | Refused: `TestWhatIsMissingRefuses` |
| Location by address in policies | 6 | The caller's address is what an application says; [ADR-046](../adr/046-networks-for-administration.md) |
| Two decisions engines, OPA, importers for OpenFGA | 6, 5 | [ADR-024](../adr/024-one-engine-open-edges.md); an importer when somebody moves |
| Copies beside applications, signed, with an age | 1 | `TestAgent`, `TestReplicaRefuses` |
| `AuthZEN` 1.0 | 1 | Conformance suite |

## F. Governance

| Capability | Was → is | Outcome |
|---|---|---|
| Requests, approval, access for a time, emergency access with review | 1 | `TestTemporaryAccess`, `TestApprovalRaces`, `TestEmergency` |
| Requests behind 200 others | 2 → 1 | `TestRequestsBehindOthers` |
| Reviews, separation of duties, unused, excessive, dormant, toxic access | 1 | `TestFindings`, `TestSeparationOfDutiesUnderConcurrency` |
| Several stages of approval | 5 | One stage with several who may; when somebody has two |
| Acting as somebody else (impersonation) | 6 | Delegation names both; an administrator can see what somebody may, without being them |

## G. Machines

| Capability | Was → is | Outcome |
|---|---|---|
| Service accounts, tokens of a year at most, client credentials, `private_key_jwt`, mTLS | 1 | `TestClientAuthentication`, `TestMutualTLS` |
| Workloads without a secret: Kubernetes, CI, clouds, SPIFFE JWT-SVID | 1 | Assertions of an issuer the client names. Against real clouds: 9 |
| Networks for API tokens | 4 → 1 | `TestTokenNetworks` |
| **What was done with which token** | 4 → 1 | `TestAuditSaysWithWhat` |
| Issuing certificates, attesting machines | 7 | SPIRE, cert-manager |
| Identity of devices, IoT | 6 | Clients with certificates are possible; no life cycle of devices |

## H. Tokens and sessions

| Capability | Was → is | Outcome |
|---|---|---|
| Rotation of refresh tokens, reuse ends the grant, opaque and signed tokens | 1 | `TestRefresh`, `TestParallelRedemption` |
| Limits of sessions: idle, absolute, number | 1 | `TestSessionLimits` |
| **Everybody signed out at once** | 4 → 1 | `TestSignOutEverybody` |
| Begun sign-ins end with the sessions | 3 → 1 | `TestBegunSignInsEnd` |
| Session bound to the device (DBSC) | 8 | In one browser on one system; worth adding for the hosted pages when a second browser has it |
| Session bound to the address | 6 | People move between networks; a change raises the risk instead |

## I. Tenants

| Capability | Was → is | Outcome |
|---|---|---|
| Separate people, keys, policies, providers, looks, host names, limits | 1 | `TestTwoTenants`, `TestRowSecurity`, `TestEveryQueryNamesTheTenant` |
| Deleting a tenant with time to think | 4 → 1 | `TestDeleteTenant` |
| Moving, restoring one tenant | 1 | `TestExportAndImport`; large tables: `TestExportOfMuch` |
| Own words in mails | 4 → 1 | `TestMailTexts` |
| Hosted pages in other languages | 10 | Which languages, and who keeps them right, is a decision of the owner |
| A database or key per tenant, data in regions | 7 | Separate installations |
| Access from one tenant to another | 6 | One tenant is the provider of the other over OpenID Connect |

## J and K. Attacks, keys

| Capability | Was → is | Outcome |
|---|---|---|
| Each threat with its test | 1 | [Threat model](../security/threat-model.md), T83 to T100 are new |
| What went wrong in comparable products | 2 → 1 | [Security gap register](SECURITY-GAP-REGISTER.md) |
| Rotation of signing and master keys, overlap, withdrawal | 1 | `TestLifecycle` |
| KMS, HSM | 9 | Needs an account or a device to build against; the master key comes from the platform until then |
| Signatures for after quantum computers (ML-DSA, RFC 9964) | 8 | No client library verifies them yet; the algorithm is a setting of a key, so it can be added ([ADR-013](../adr/013-keys-and-cryptography.md)) |
| Encrypted backups | 1 | [ADR-034](../adr/034-backups-that-nobody-can-read.md) |

## L and M. Audit, events

| Capability | Was → is | Outcome |
|---|---|---|
| Audit log with a chain and checkpoints, erasable personal part | 1 | `TestChain`, `TestForget`; age limit for names: 4 → 1 |
| Metrics, health, logs with IDs, the caller's trace | 1 | `TestLimitAndMetrics`, `TestTrace` |
| End of the TLS certificate as a metric | 5 → 1 | `TestRun` |
| Spans (OpenTelemetry) | 5 | The trace is in the log; a library of its size for spans when somebody misses them |
| Deleting old audit events inside the product | 10 | How long they must be kept is a duty of whoever runs it. Moving them out is described in [operations](../administration/operations.md#keeping-the-audit-log) |
| Webhooks: signed, repeated, looked into, sent again; two secrets while changing | 1 | `TestDeliverWebhook`, `TestWebhookHistory`. At least once, not in order, and says so |
| Notice when a receiver is dead | 4 → 1 | `TestDeliverWebhook` |
| **A slow receiver delays nobody else** | 3 → 1 | `TestSlowReceivers`, `TestSlowDirectory` |
| Kafka, NATS, RabbitMQ; CloudEvents | 7 | A receiver of webhooks puts them there |

## N and O. Developers and administrators

| Capability | Was → is | Outcome |
|---|---|---|
| Go, TypeScript, Python, Java, tested with one contract | 1 | `TestContract`, `TestExamples` |
| C#, PHP, Ruby, Rust, Swift, Kotlin | 5 | Standard OpenID Connect libraries and OpenAPI work; each library is a promise to keep |
| Setup in files with plan and apply | 4 → 1 | [ADR-048](../adr/048-setup-in-files.md), `TestStateInFiles` |
| Terraform provider | 5 | The files do the same without a second release |
| Changes at the same time | 3 → 1 | `If-Match`, [ADR-044](../adr/044-changes-at-the-same-time.md), `TestChangesAtTheSameTime` |
| Idempotency keys | 5 | Repeating `PUT` and `DELETE` is safe; a repeated `POST` with a name of its own answers 409 |
| Lists to their end | 2 → 1 | `TestListsGoOn` |
| Fixed lists of 500 (delegations, own access) | 5 | Nobody has as many; the number is in the API description |
| Console: tasks, search, explorer, keyboard, contrast | 1 | `TestConsole` with axe-core; `TestConsoleTogether` for two people |
| Large tenants in the console | 3 → 1 | `TestLargeTenant`, [figures](../performance.md#a-large-tenant) |

## P, Q and R. Running it, data, privacy

| Capability | Was → is | Outcome |
|---|---|---|
| Container, Compose, Podman, Kubernetes, binary | 1 | [Compatibility](../compatibility.md#running-it) |
| Helm chart, operator | 5 | The manifest is one file; a chart when somebody has to change more than names |
| Failover, recovery to a moment, restore that ends what was withdrawn | 1 | `TestFailover`, `TestPatroni`, `TestPointInTime`, `TestRestored` |
| A standby is never asked | 3 → 1 | `TestFailover` |
| Several active regions | 6 | One writable database is what makes answers right; [ADR-004](../adr/004-postgresql-single-store.md) |
| Cleaning up millions of rows | 3 → 1 | `TestCleanupOfMuch` |
| Updates from every published version, killed in the middle | 1 | `TestUpgrade` |
| A week under load | 9 | Needs a machine for a week; an hour does not show what a week does |
| A real full disk | 5 | The read-only mode that hosters use is tested: `TestReadOnlyDatabase` |
| Export, erasure, retention, consents | 4 → 1 | `TestPersonalData`, `TestForget`. A backup keeps what was erased until it is deleted: said in [operations](../administration/operations.md#erasing-a-person) |
| SOC 2, ISO 27001 and the like | 9 | Certify organizations, by auditors. The product only gives evidence: logs, reviews, exports |
| An examination by somebody else | 9 | Has not happened. [Security readiness](../project/security-readiness.md) |

S, edge cases, is a [catalogue of its own](EDGE-CASE-CATALOG.md).

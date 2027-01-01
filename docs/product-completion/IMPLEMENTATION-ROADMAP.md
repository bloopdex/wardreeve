# Implementation roadmap

What was built, in which order and why; what was not, and when it would be. Weights: [matrix](MASTER-CAPABILITY-MATRIX.md). Gaps in security: [register](SECURITY-GAP-REGISTER.md).

Order of work: what lets somebody in, or keeps somebody in, who should not be; then what loses data or stops the service; then what organizations need before they can begin; then comfort.

## Built

| Batch | Contents | Commits | Migration |
|---|---|---|---|
| 1 Ends | Accounts end by date or disuse; tenants are deleted with time to think; people export and delete their data; names in the audit log age | `6c145c9` | 6 |
| 2 Programs | Clients that describe themselves (MCP), attributes in tokens, assignment and level asked again at each renewal, `describe` in the libraries | `91b5327` | |
| 3 Arrivals | Import with password hashes, `ETag` and `If-Match`, networks for administration and API tokens, comparison with known passwords, notices of dead receivers, WebAuthn signals | `9221a16` | 7 |
| 4 Proof | Addresses count when proven, SMS and mail codes only where they belong, lists with `next` | `63f56d9` | |
| 5 Setup | `wardreeve state pull`, `plan`, `apply`; mails in one's own words | `8f43cde`, `6a6b3da` | 8 |
| 6 Correctness | Standbys, arrivals together, begun sign-ins, cleanup and export of millions, directory sweep | `c29a847`, `94f8078`, `d7d1fbd`, `f8962f1` | |
| 7 Incidents | Sign out everybody, the token in the audit log, sign-out at the provider, end of the certificate as a metric | `d4fc2a5`, `a2d17d1`, `8431174` | 9 |
| 8 Size | Large tenants, and nobody waits for the receivers of others | `86a3bbd`, `91641ef`, `f964664` | 11, 12 |
| 9 Outages | Connections that a restart closed, keys that are read for everybody, directories after an outage, connections of the Go library, deleting in large tenants | `45525e9`, `368d62a`, `dc3ee19`, `34701de` | 10 |

## Next, in this order

| What | Weight | Begins when |
|---|---|---|
| Examination by somebody else | High | The owner decides: money or a volunteer |
| A week under load on a machine of its own | Medium | A machine is there for a week |
| Entra ID, Okta, Google, GitHub, Active Directory, hardware keys, phones | Medium | Accounts and devices |
| Languages of the hosted pages | Medium | The owner names languages and who keeps them right |
| Age limit of the audit log inside the product | Medium | The owner says which duty to keep it applies |
| KMS or HSM for the master key | Medium | An account to build against |
| Identity assertion grant (ID-JAG), attestation of clients, status lists | Low | They are standards and no longer drafts |
| Shared signals (SSF, CAEP) | Low | A product that a user has speaks them |
| Sessions bound to the device (DBSC) | Low | A second browser has it |
| Spans, Helm chart, Terraform provider, C# and other libraries, importers for OpenFGA, several stages of approval, groups by rule, SCIM bulk | Low | Somebody needs one |
| ML-DSA signatures | Low | Client libraries can verify them |

## Not for Wardreeve

Push to an app of our own, magic links, trusted devices that skip the second factor, impersonation, registration open to everybody, several active regions, WS-Federation, RADIUS, CIBA, verifiable credentials, a second policy engine, location by address in policies. The reasons
stand in the matrix, and for the older ones in [ADR-015](../adr/015-deferred-protocols.md) and [ADR-035](../adr/035-what-was-examined-and-left-out.md).
Better from outside: CAPTCHA and reputation of addresses (a proxy), certificates for machines (SPIRE), SCIM to other products and message queues (a receiver of webhooks), smart cards and Kerberos (a provider upstream).

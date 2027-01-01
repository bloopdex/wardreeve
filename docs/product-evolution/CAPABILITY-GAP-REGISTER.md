# Capability gap register

The [matrix](../product-completion/MASTER-CAPABILITY-MATRIX.md) of the cycle before stays as it is. Here is what this one changed, and what is still missing. Weight: what somebody loses who needs it.

## Closed

| Capability | Weight | Before | Now |
|---|---|---|---|
| Pages, mails and console in the reader's language | High | English | [Seven](INTERNATIONALIZATION-ROADMAP.md), six of them unchecked |
| Libraries for C# and PHP | Medium | HTTP by hand | [Built](SDK-AND-INTEGRATION-ROADMAP.md), not published |
| Checking webhooks | Medium | By hand | In all six |
| Shortening the audit log | Medium | Not possible | [Set by the organization](../adr/051-keeping-the-audit-log.md) |
| Machine identity without the API | Medium | API only | [Console](../integrations/workloads.md) |
| Warning before something ends | Medium | Only the TLS certificate | Secrets of providers, API tokens |
| Sign-in at providers without a shared secret | Low | Secret | Key |
| A list of one's applications | Medium | None | Account page and API |
| Evidence of single decisions in a review | Medium | Last one only | Each, in the audit log |
| Notice of new ways into an account | Medium | Some | All that people or administrators add |

## Reviewed, nothing missing of weight

| Area | Result |
|---|---|
| Hosted pages and pages of one's own | The same steps, limits and rules; two differences found and [corrected](SECURITY-AND-RELIABILITY-REGISTER.md) |
| Authorization | No new model was needed. Explaining, comparing, testing and simulating policies are there |
| API against console | Compared field by field with a script: what the console does not have are rare settings of clients, which its editor for JSON takes |
| Observability | Metrics, structured logs, health, request IDs in log and audit |
| [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) | Compared sentence by sentence by its authors. Differences below. **This is no statement of conformity** |

## Open

| Gap | Weight | Why it stays |
|---|---|---|
| Translations that somebody checked | Medium | Needs people |
| Libraries in registries: NuGet, Packagist, npm | Medium | Accounts and the word of the owner |
| Accounts written into other applications (outbound SCIM) | Medium | [Deferred](DEFERRED-AND-REJECTED.md#deferred) |
| Tried with real providers, phones, hardware keys | Medium | Accounts and devices |
| Master key in a KMS | Medium | An account |
| NIST: a method that failed 100 times is to be switched off until it is set up again | Low | It pauses for 24 hours after 100. Switching it off would let a stranger lock somebody out for good |
| NIST: two addresses for notices and recovery | Low | One address for each account |
| NIST: a new list of recovery codes after one was used | Low | The person gets a mail, sees how many are left, and makes new ones |
| FAPI 2.0 | Low | The parts are there, the profile was not run |

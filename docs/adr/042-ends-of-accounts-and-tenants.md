# ADR-042: Accounts and tenants can end by themselves

- Status: **Accepted.**
- Date: 2026-12-31

**Context.** An account worked until somebody thought of suspending it, a tenant could only be suspended and its data stayed forever, and the personal part of the audit log was kept as long as the account. People could see what is known about them only by asking an administrator, and could not leave.

**Requirements.** Access ends when it was meant to, also if a job is late or fails. Nothing is erased by one mistaken click. Nobody locks the last owner out. What was erased is erased, and that it was is on record.

**Alternatives.**

| Question | Chosen | Against the other way |
|---|---|---|
| How an account ends | A moment, `valid_until`, that every place reads which accepts an account | Only a job that suspends: access would last until it runs, or longer if it fails |
| Unused accounts | Warned, suspended a week later, never deleted | Deleting loses what the account owned, without a way back |
| Deleting a tenant | Suspended at once, erased after a time that is chosen, 30 days unless said otherwise; keeping it is possible until then | At once by default: a wrong name is final |
| Who may erase it | The database lets the server delete a tenant only when it is due | A check in the program only: one forgotten condition erases a customer |
| Old audit records | Their personal part is erased after a time; the events stay | Deleting events: the server may not do that, on purpose ([ADR-013](013-keys-and-cryptography.md)), and the chain would end |
| A person who leaves | A setting of the tenant, off by default | Always on: accounts of employees belong to the employer |

**Evaluation criteria.** What happens when the job does not run, when two things happen at once, and when somebody is wrong.

**Evidence.** `TestAccountEnds`, `TestAccountEndByAPI`, `TestUnusedAccounts`, `TestDeleteTenant`, `TestForget`, `TestPersonalData`, `TestLeaving`. NIST SP 800-53 AC-2(2) and AC-2(3) name automatic ends of temporary and unused accounts; Entra, Okta, Keycloak and FusionAuth have some or all of this ([sources](../product-completion/RESEARCH-SOURCES.md)).

**Decision.** As in the table. An owner without an end is always required, so the last one cannot be given one, and the rule for unused accounts passes over them. Accounts managed by a directory are left to it. The deletion of a tenant is one transaction, and the system tenant records it with the number of people and events and the end of the audit chain, so that an export kept elsewhere can still be compared.

**Consequences.** A very large tenant is deleted in one long transaction; it delays `VACUUM` meanwhile. Backups hold what was deleted until they expire.

**Compatibility.** Migration 6 adds columns; nothing changes until somebody uses them. An agent of beta.4 does not know the moment: it hears of the end when the server's job suspends the account, within a minute. SCIM clients get an error if they activate an account whose end has passed.

**Security.** T68 to T71 in the [threat model](../security/threat-model.md).

**Reconsider when** a tenant is too large for one transaction, or somebody must delete audit events by law: then sealed periods could be cut off as a whole.

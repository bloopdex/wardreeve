# ADR-026: The program runs only with exactly its own schema

- Status: **Accepted.**
- Date: 2026-12-29

**Context.** During an update old and new instances run side by side. Tolerating other schema versions needs every release to be tested against its neighbours.

**Requirements.** ST-03; an interrupted update must leave the old version working; no silent damage.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Migrate at start | No step to forget | Every instance needs the owner's rights over the tables |
| Accept a range of versions | Updates without a pause | Each release must be tested with several schemas |
| Separate step `aegis migrate`, exact match at start | Simple to reason about; the server never owns tables | Old instances cannot restart after the migration |

**Evaluation criteria.** Rights of the running server; what can go wrong unnoticed.

**Evidence.** `TestMigrateTwice`, `TestOpenRefusesPrivilegedRole`; `scripts/kubernetes-test.sh` replaces running servers one by one.

**Decision.** The third. Migrations run in one transaction, with the owner's role. A server that is already running continues; one that starts checks the version and refuses if it differs. Migrations within a major version only add, so running old instances stay correct.

**Consequences.** Between migration and the end of the rollout, an old instance that crashes does not come back. Rolling back the program after a migration needs the backup.

**Risks.** Forgotten step: the server says what to run.

**Reconsider when** somebody runs so many instances that this window matters.

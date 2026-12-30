# ADR-030: Backup and restore are commands, and the owner of the tables may read all tenants

- Status: **Accepted.** Amended by [ADR-034](034-backups-that-nobody-can-read.md): the file is encrypted, and a restore ends more.
- Date: 2026-12-29

**Context.** Backup and restore were steps in a document, with three ways to get them wrong: roles missing on a new machine, no statistics afterwards, and tokens from before the backup that work again. And `pg_dump` stops at tables whose row-level security is forced, unless its role may pass it.

**Requirements.** One command each. A restore never brings dead tokens back to life. The console shows how old the last backup is. The running server gets no new right.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Stay with a document | No code | People restore rarely and under pressure, which is when steps are forgotten |
| An own format through the application | No `pg_dump` needed | A second description of all tables; slow; not consistent without care |
| `pg_dump` and `pg_restore`, called by the program | PostgreSQL's own tools; the file can be used without us | They must be installed in version 18; the role needs `BYPASSRLS` |

**Evaluation criteria.** What can go wrong at three in the morning.

**Evidence.** `TestBackupAndRestore` with a role that has only the documented rights; `scripts/compose-test.sh` with backup and restore in containers; 920,000 relationships and 500,000 sessions back in 37 seconds.

**Decision.** `wardreeve backup FILE` checks the right first, writes the file completely or not at all, reads its table of contents back, and records time and size. `wardreeve restore FILE` accepts only an empty database, restores in one transaction, makes roles that are missing, updates the statistics, brings the tables up to date and does what `wardreeve restored` does. The owner role gets `BYPASSRLS` in the deployment files.

**Consequences.** For a loss of minutes at most, archiving by other tools is still needed; `backup --record` tells the server about those.

**Compatibility.** Installations of beta.1 need one `ALTER ROLE`, or keep their way ([upgrading](../deployment/upgrading.md)).

**Security.** The owner role could always turn row-level security off, since it owns the tables; `BYPASSRLS` gives it nothing new. The role of the running server has neither, and the server refuses to start with a role that has. The file is as sensitive as the database, and useless for its secrets without the master key; the command says so.

**Reconsider when** `pg_dump` takes too long for somebody.

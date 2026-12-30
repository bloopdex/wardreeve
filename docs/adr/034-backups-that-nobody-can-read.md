# ADR-034: Backups are encrypted, and a restore ends what might have been withdrawn

- Status: **Accepted.** Amends [ADR-030](030-backup-command.md).
- Date: 2026-12-30

**Context.** A backup was a readable dump: names, addresses and password hashes of everybody for whoever finds the file. A changed file was noticed only if it broke `pg_restore`. And a restore silently brought back what had been withdrawn after the backup: API tokens, used recovery codes, dismissed people.

**Requirements.** The file says what it is without the key, and nothing about anybody. Any change to it is found before the database is touched. A restore gives nothing back without telling somebody.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Leave encryption to the operator (age, GPG, encrypted disks) | No code | It is forgotten |
| A key of its own for backups | Can be kept elsewhere | A second key that must not be lost |
| The master key | It must be kept anyway, and the backup is worth little without it | Whoever has both has everything, as before |
| Restore some tables only | Could leave withdrawn things out | Half a state of an authorization system is one that nobody has ever tested |

**Evaluation criteria.** What the finder of a file learns; what goes unnoticed after a restore.

**Evidence.** `TestFiles`, `TestFileFormatIsFrozen`, `FuzzOpenFile`, `TestBackupAndRestore`, `TestRestored`, `TestPointInTime`, `scripts/compose-test.sh`.

**Decision.**

- The format `wardreeve-backup/1`: a line that names the time, version, schema and number of tenants; then the dump in pieces of 64 KiB, each sealed with AES-256-GCM under a key for this file, derived from the first master key with HKDF. The number of the piece, whether it is the last, and the line are authenticated, so nothing can be cut off, exchanged or relabelled.
- `wardreeve backup` encrypts unless `--plain` is given, `--check FILE` opens a file completely without a database, `--keep N` removes the oldest of its own files in a directory. `--seal` and `--open` do the same in a pipe, for other tools.
- `wardreeve restore` reads the whole file before it writes. It then ends all sessions, tokens and links as before, **and also API tokens and recovery codes**, unless `--nothing-lost` says that nothing happened after the backup.
- It prints for each tenant what is as it was then: secrets, role assignments, suspensions, open invitations, and the moment at which the data ends. The console shows the same to its administrators until one of them confirms that it was gone through.

**Consequences.** Scripts that used API tokens need new ones after a restore. People make new recovery codes; their passkeys and passwords go on.

**Compatibility.** Files of beta.2 can be restored. `pg_restore` alone cannot read the new files: `wardreeve backup --open < FILE` gives the dump.

**Security.** Suspensions and roles that were changed after the backup cannot be known from the backup. The report says so instead of guessing; an audit export or a webhook receiver outside tells which they were.

**Reconsider when** a customer must keep keys for backups apart from those for the server.

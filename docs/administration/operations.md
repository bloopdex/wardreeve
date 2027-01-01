# Operations

## Before going live

1. `wardreeve doctor` finds nothing.
2. **The master key is stored outside the server and apart from the backups.** Without it a backup cannot be opened at all; with it, by
   anybody.
3. A backup runs, and you have restored it once.
4. `WARDREEVE_OWNER_DATABASE_URL` is not among the settings of the running server.
5. `WARDREEVE_TRUSTED_PROXIES` names your proxy and nothing else.
6. Mail arrives. Without it people cannot recover their accounts themselves.
7. At least two people are owners of each tenant, with passkeys on more than one device each.
8. Metrics are collected and the [alerts](#what-to-watch) are set.
9. You accept that this is a beta that nobody outside the project has examined ([policy](../../SECURITY.md)).

## What to watch

`WARDREEVE_METRICS_LISTEN` opens `/metrics` (Prometheus), `/healthz` (the program runs) and `/readyz` (the database answers) on a
separate address.

| Metric | Alert when |
|---|---|
| `wardreeve_db_up` | 0 ([what happens then](../reliability.md#when-something-breaks)) |
| `wardreeve_http_requests_total` by status | more than 1 % are 5xx for 5 minutes. 499 means that the caller hung up |
| `wardreeve_http_request_seconds` | the 95th percentile of `check` exceeds what your applications can bear |
| `wardreeve_db_connections_busy` ÷ `wardreeve_db_connections_max`, `wardreeve_db_wait_seconds_total` | above 0.8, or the wait grows |
| `wardreeve_tls_certificate_expires_timestamp_seconds - time()` | below 14 days: whoever renews it has stopped. Only where Wardreeve serves TLS itself; watch your proxy's otherwise |
| `wardreeve_outbox_oldest_seconds` | above 600: mail or webhooks are stuck |
| `wardreeve_deliveries_given_up_total` | grows: see *Webhooks*, *Undelivered messages* in the console |
| `time() - max(wardreeve_jobs_last_success_timestamp_seconds)` | above 300: expired data stays, or new audit events are not sealed. One instance at a time does this; the metric is missing where `WARDREEVE_JOBS` is off |
| `wardreeve_jobs_failed_total` | grows: a job fails in some tenant; the log says which and why |
| `wardreeve_tenant_limited_total` | grows: a tenant asks more than it may ([limits](#limits-of-a-tenant)) |
| `wardreeve_decision_log_dropped_total` | grows: the decision log is incomplete (decisions are not affected) |

Agents have their own `/metrics`; alert when one cannot refresh for longer than half its maximum age. Logs are JSON lines on
standard error, one per request, without queries, bodies, tokens or names; each has the ID that the answer carried in `X-Request-Id`. If the caller sent a
[`traceparent`](https://www.w3.org/TR/trace-context/), its trace is in the line as `trace`, and requests that Wardreeve sends for it carry the trace on.

## Limits of a tenant

A tenant never holds more than seven of eight of a server's database connections, so the others go on. If you run tenants for others, also set numbers, in the console under *Tenants*, or:

```sh
wardreeve tenant limits acme --requests 6000 --users 5000 --applications 20 --relationships 1000000
wardreeve tenant limits acme                                                                          # shows them
```

`requests` is per minute and server: more get 429. The others are checked when something is added: 409 `limit_reached`. 0 takes a limit away. With a limit on relationships, each change counts them first, at most up to the limit: leave it out where there are many millions and changes must be fast. The tenant can see them and not change them.

## Backup

Everything is in PostgreSQL, except the settings and the master key.

```sh
wardreeve backup --keep 14 /backups          # with WARDREEVE_OWNER_DATABASE_URL and WARDREEVE_MASTER_KEYS; needs pg_dump
```

This writes one consistent file, **encrypted with the master key**, reads it back, and tells the server, so that *System status* in the console shows how old the last backup is. In a
directory it chooses the name, and `--keep` removes the oldest of its own files. Run it from cron or a timer once a day or more often, and copy the files to another place.
Whoever makes it needs a role that sees all rows (`ALTER ROLE wardreeve_owner BYPASSRLS`); the command says so if it does not. With Compose, use
[`backup.sh`](../deployment/docker.md#one-server).

```sh
wardreeve backup --check /backups/wardreeve-20261230T020000Z.backup      # opens it completely, on any machine with the key; no database
head -c 300 /backups/wardreeve-20261230T020000Z.backup                   # what it is: time, version, tenants. Readable without the key
wardreeve backup --open < FILE > plain.dump                              # for pg_restore. Protect the result
```

- **A file that is not encrypted can be anybody's**, and restoring runs what is in it as the owner of the database. `--check`, `--open` and `restore` take one only with `--plain`. Say it about files that you made yourself and that nobody else could reach.
- **A file without its master key is lost.** After changing the key, old files still need the old one.
- **A file that cannot be restored is no backup.** `--check` finds every changed byte; only a [restore](#restoring) on another machine shows the rest. Do it every few months.
- Raise an alarm when the last backup is older than two days: `wardreeve api GET /api/v1/status` has its time.

### To a moment

What happened after the last file is lost with the database. PostgreSQL can also keep every change, so that you can go back to any moment, for example the one before a mistake. In
`postgresql.conf` of the primary:

```
archive_mode = on
archive_command = 'test ! -f "/archive/%f" && cp "%p" "/archive/%f"'
archive_timeout = 60        # at most a minute is lost
```

`/archive` must be another machine. Now and then a copy to start from, and a note for the console:

```sh
pg_basebackup -d 'postgres://...' -D /copies/$(date +%F) -c fast && wardreeve backup --record "$(du -sb /copies/$(date +%F) | cut -f1)"
```

To go back, stop everything, take the newest copy that is older than the moment as the data directory, and add to its `postgresql.conf`:

```
restore_command = 'cp "/archive/%f" "%p"'
recovery_target_time = '2027-01-31 14:05:00+01'
recovery_target_action = promote
```

Then `touch recovery.signal` in it, start PostgreSQL, wait until `SELECT pg_is_in_recovery()` says no, and go on with step 4 of [restoring](#restoring). `TestPointInTime` does exactly
this. **These copies and the archive are not encrypted by Wardreeve**: use an encrypted disk, or a tool that encrypts, such as pgBackRest, which also removes what is no longer needed.

Export a checkpoint of each audit log to another place now and then:

```sh
wardreeve api GET /api/v1/audit/checkpoint > acme-$(date +%F).json
```

## Restoring

1. Stop all servers. Agents go on until their maximum age and then refuse.
2. On a new machine: create the roles and an empty database as in [deployment](../deployment/README.md#by-hand).
3. `wardreeve restore FILE` opens the whole file first and changes nothing if a byte is wrong. Then it puts it into an empty database and brings its statistics up to date.
   **It ends every session, token, unused link, API token and recovery code**, because those that were withdrawn or used after the backup would work again. If you know that nothing happened
   after it, for example when moving to another machine, `--nothing-lost` keeps API tokens and recovery codes.
4. **With another tool** (`pg_restore`, archiving), do the last two yourself, before any server starts: `ANALYZE` in the database, then
   **`wardreeve restored`**, with the same option.
5. Start the version that restored, with the master key of the backup. `wardreeve restore` of a newer version brings the tables up to date. `wardreeve doctor`.
6. **Go through what was changed since the backup.** Nobody can know it from the backup: people suspended, roles taken away and client secrets replaced since then are back as they were. The
   command prints for each tenant the moment at which its data ends, and how many of these there are. The overview of the console shows the same to every administrator until one confirms that it was gone through. An
   audit export or webhook receiver outside tells you what happened after that moment.

`scripts/compose-test.sh` rehearses this for every change to the program.

## Updating

Read the changelog first. Migrations only add within a major version.

1. Back up.
2. `wardreeve migrate` with the new program and the owner's address. It is one transaction: it happens or it does not, also if the program is killed in the middle. If something else
   uses the tables, such as a running backup, it gives up after five seconds, so that nobody waits behind it.
3. Replace the servers one after the other, then agents.

Servers of the old version keep working after step 2, but do not start again: a program runs only with its own version of the
tables. There is no way back except the backup, so try an update on a copy first. PostgreSQL's own minor updates matter too: row-level
security had several published defects in recent years.

## Keys

- **Signing keys** change by themselves every 90 days. Force it under *Signing keys*, or with
  `wardreeve api POST /api/v1/keys/rotate '{"alg":"ES256"}'`. If one has leaked, withdraw it in the same place: its tokens stop
  working at once wherever the key list is fetched again (applications cache it, usually for minutes).
- **The master key.** Replace it without a pause: put the new key *second* in `WARDREEVE_MASTER_KEYS` on all servers; then
  *first* on all servers; then `wardreeve rekey`; then remove the old one everywhere. Old backups still need the old key.
  If the master key has leaked together with a copy of the database, also rotate all signing keys, and client and webhook secrets.

## Moving a tenant

```sh
wardreeve tenant export acme --secrets > acme.jsonl     # on the old installation
wardreeve tenant suspend acme
wardreeve tenant import < acme.jsonl                    # on the new one, with the same version
```

With `--secrets` the file holds password hashes, private keys and other secrets in the open: treat it like the database and its key
together, and delete it. Without, it holds what people may see: use it for reports and answers under data protection law.
Run `ANALYZE` in the new database after a large import. Sessions, tokens, logs and the audit log stay behind. The address of the issuer changes unless the tenant has its own host name.

## Moving people in from another system

[Import](README.md#people) takes accounts with their password hashes. Two hundred took a quarter of a second in a test; other changes of the tenant wait for that long. Try with `--dry-run` first. Second factors and passkeys cannot be moved: passkeys belong to the old address, unless you keep it.

## When something is wrong

[Troubleshooting](../troubleshooting/README.md): messages at start, sign-in, decisions, and [people and keys that are lost](../troubleshooting/README.md#recovery).

## Erasing a person

Deleting a user removes names, addresses, devices, credentials and IPs, also from the audit log, whose chain stays valid; events keep
an ID without a name. Backups still hold the data until they expire. Webhook receivers get `user.deleted`. If the tenant allows it (`lifecycle.self_delete`), people do this themselves on the
account page.

A person's copy of their data comes from the same page, *Your data*: everything kept about them, without secrets. Applications hold data of their own, which Wardreeve does not know.

## Erasing a tenant

`wardreeve tenant delete SLUG --confirm SLUG` suspends it and erases it when the time is over, with people, keys, policies, logs and the audit log. **Export first what you must keep**: `wardreeve tenant export` and the audit log
([below](#keeping-the-audit-log)). The system tenant records who asked, how many people and events there were, and the last seal of the chain. Backups made before still hold the tenant until they expire, and restoring one brings it back.

## Keeping the audit log

Events stay as long as the tenant, unless it says otherwise: `audit.keep_days` in its settings removes them after a time, never less than a year ([why](../adr/051-keeping-the-audit-log.md)). They are gone for good, so decide first what laws and contracts ask of you, and take a new checkpoint afterwards.
Events hold IDs, no names. What is personal in them can be erased earlier: `audit.personal_days`. If
rules demand a copy elsewhere, send events to a [webhook](../api/webhooks.md) or read them with `GET /api/v1/audit`.

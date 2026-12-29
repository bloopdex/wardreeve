# Operations

## Before going live

1. `wardreeve doctor` finds nothing.
2. **The master key is stored outside the server and apart from the backups.** Without it a backup is useless; with it, a
   backup can be read.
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
| `wardreeve_outbox_oldest_seconds` | above 600: mail or webhooks are stuck |
| `wardreeve_deliveries_given_up_total` | grows: see *Webhooks*, *Not delivered* in the console |
| `time() - wardreeve_jobs_last_success_timestamp_seconds` | above 300: expired data stays, new audit events are not sealed |
| `wardreeve_decision_log_dropped_total` | grows: the decision log is incomplete (decisions are not affected) |

Agents have their own `/metrics`; alert when one cannot refresh for longer than half its maximum age. Logs are JSON lines on
standard error, one per request, without queries, bodies, tokens or names; each has the ID that the answer carried in `X-Request-Id`.

## Backup

Everything is in PostgreSQL, except the settings and the master key.

```sh
wardreeve backup wardreeve-$(date +%F).dump       # with WARDREEVE_OWNER_DATABASE_URL; needs pg_dump
```

This writes one consistent file, reads it back, and tells the server, so that *Status* in the console shows how old the last backup is.
Whoever makes it needs a role that sees all rows (`ALTER ROLE wardreeve_owner BYPASSRLS`); the command says so if it does not. With Compose, use
[`backup.sh`](../deployment/docker.md#one-server). What happened after the last file is lost with the database. For a loss of minutes at most, use continuous
archiving (`pg_basebackup` with WAL, or a tool such as pgBackRest), and tell the server with `wardreeve backup --record BYTES`.

Export a checkpoint of each audit log to another place now and then:

```sh
wardreeve api GET /api/v1/audit/checkpoint > acme-$(date +%F).json
```

## Restoring

1. Stop all servers. Agents go on until their maximum age and then refuse.
2. On a new machine: create the roles and an empty database as in [deployment](../deployment/README.md#by-hand).
3. `wardreeve restore wardreeve-2027-01-31.dump` puts the file into an empty database, brings its statistics up to date, and ends every
   session, token and unused link, because those that were revoked after the backup would work again.
4. **With another tool** (`pg_restore`, archiving), do the last two yourself, before any server starts: `ANALYZE` in the database, then
   **`wardreeve restored`**.
5. Start the version that restored, with the master key of the backup. `wardreeve restore` of a newer version brings the tables up to date. `wardreeve doctor`.
6. **Go through what was changed since the backup.** People suspended and roles, API tokens and client secrets taken away since then
   are back as they were; recovery codes used since then can be used again. An audit export or webhook receiver outside tells
   you which.

`scripts/compose-test.sh` rehearses this for every change to the program.

## Updating

Read the changelog first. Migrations only add within a major version.

1. Back up.
2. `wardreeve migrate` with the new program and the owner's address. It is one transaction: it happens or it does not.
3. Replace the servers one after the other.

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

## When something is wrong

[Troubleshooting](../troubleshooting/README.md): messages at start, sign-in, decisions, and [people and keys that are lost](../troubleshooting/README.md#recovery).

## Erasing a person

Deleting a user removes names, addresses, devices, credentials and IPs, also from the audit log, whose chain stays valid; events keep
an ID without a name. Backups still hold the data until they expire. Webhook receivers get `user.deleted`.

# A database that survives the loss of its machine

Wardreeve keeps nothing outside PostgreSQL, so [any number of servers](README.md#several-servers) can run, and what must not be lost is the database. This is one way to make it available,
with [Patroni](https://patroni.readthedocs.io), as `TestPatroni` runs it. A managed PostgreSQL with failover does the same for you; those were not tried.

## Who does what

| | |
|---|---|
| PostgreSQL | One primary and at least one **synchronous** standby: what was confirmed is on both |
| Patroni, one beside each PostgreSQL | Notices that the primary is gone, promotes the standby, and makes the old primary a standby when it returns |
| etcd, three or five | Decides which one is the primary. An odd number on separate machines, so that a majority remains |
| Wardreeve | Finds the primary by itself. It answers 503 in between and never guesses |

## Set it up

On each database machine, `postgresql-18` and `patroni` from the [packages of PostgreSQL](https://www.postgresql.org/download/), with a file such as this:

```yaml
scope: wardreeve
name: db1                                  # db2 on the other
restapi: {listen: "10.0.0.11:8008", connect_address: "10.0.0.11:8008"}
etcd3: {hosts: "10.0.0.21:2379,10.0.0.22:2379,10.0.0.23:2379"}
bootstrap:
  dcs:
    synchronous_mode: true                 # without it, the last changes can be lost
    postgresql: {use_pg_rewind: true, parameters: {wal_log_hints: "on"}}
  initdb: [encoding: UTF8, data-checksums]
postgresql:
  listen: "10.0.0.11:5432"
  connect_address: "10.0.0.11:5432"
  data_dir: /var/lib/postgresql/18/main
  bin_dir: /usr/lib/postgresql/18/bin
  pg_hba: ["hostssl all all 10.0.0.0/24 scram-sha-256", "hostssl replication replicator 10.0.0.0/24 scram-sha-256"]
  authentication:
    superuser: {username: postgres, password: "..."}
    replication: {username: replicator, password: "..."}
    rewind: {username: rewind, password: "..."}
```

Protect Patroni's own interface and etcd as you would the database: whoever can write there can choose the primary. Then make the [roles and the database](README.md#by-hand) on the primary, and
give every Wardreeve server all addresses:

```sh
WARDREEVE_DATABASE_URL='postgres://wardreeve_app:...@10.0.0.11:5432,10.0.0.12:5432/wardreeve'
```

It uses the primary and never a standby, which could permit what was taken away a moment ago. A proxy or address that always leads to the primary works too.
Up to 1.0.0-beta.4 add `?target_session_attrs=read-write`.

## Try it before you need it

```sh
patronictl -c /etc/patroni/config.yml list          # one Leader, one Sync Standby
```

Switch off the primary's machine while people work. Expect 503 until the standby is promoted, then normal answers ([measured](../reliability.md#measured)). Switch it on again; it must
return as *Sync Standby*.

## What it does and does not promise

- **What was confirmed is kept, if one machine is lost.** The test writes without pause while the primary is killed, and looks for every confirmed change afterwards.
- A change whose answer never came may or may not have happened. It happened completely or not at all. Ask, or repeat it: creating the same thing twice is refused.
- With `synchronous_mode`, Patroni goes on without a standby when the last one is away. If the primary is then lost too, so are the changes since. `synchronous_mode_strict: true` stops changes instead.
- Both machines lost, or a wrong command on the primary that reaches the standby at once: that is what [backups and archiving](../administration/operations.md#backup) are for.
- If etcd loses its majority, Patroni makes the primary read-only: Wardreeve then answers 503.

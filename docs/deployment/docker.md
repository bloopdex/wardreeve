# Docker and Docker Compose

Three installations are ready to use. All need Docker Compose 2.24 or newer. With Podman: [what is different](podman.md).

| | For | Files |
|---|---|---|
| [Development](#development) | Trying it, writing an application against it. One machine, plain HTTP | [`deploy/development/compose.yaml`](../../deploy/development/compose.yaml) |
| [One server](#one-server) | An installation as it would run for real: HTTPS, separate database roles, generated secrets, backups | [`deploy/compose.yaml`](../../deploy/compose.yaml) |
| [Several services](#several-services) | The same with two servers, an application, and an agent beside it | [`deploy/multi-service.yaml`](../../deploy/multi-service.yaml) |

No file holds a password. The pipeline starts each of them from nothing for every change (`scripts/development-test.sh`,
`scripts/compose-test.sh`, `scripts/multi-service-test.sh`).

## The image

`ghcr.io/bloopdex/wardreeve:1.0.0-beta.3`, for amd64 and arm64. It holds the programs `/wardreeve` and `/wardreeve-saml`, certificate authorities and
licences, and nothing else: no shell, no package manager.

| | |
|---|---|
| User | 65532, never root. It works with a read-only file system, without capabilities and with `no-new-privileges` |
| Data | None. Everything is in PostgreSQL; the image needs no volume |
| Settings | [Environment variables](configuration.md). For secrets, append `_FILE` and mount a file |
| Health | `/wardreeve healthcheck`, built in. With `WARDREEVE_METRICS_LISTEN`: `/healthz`, `/readyz`, `/metrics` |
| Stopping | On `SIGTERM` it takes no new requests, finishes the running ones and ends; allow 30 seconds |
| Versions | One tag for each release, never moved. There is no `latest`: a [migration](upgrading.md) belongs to each update |
| Origin | An SBOM and a statement of how it was built are attached: `docker buildx imagetools inspect --format '{{json .SBOM}}' IMAGE` |
| Known vulnerabilities | Each run of the pipeline, at least weekly, scans it and fails from *medium* |

To build it yourself: `docker build -t wardreeve .`, then `WARDREEVE_IMAGE=wardreeve` for the files here.

## Development

```sh
cd deploy/development
docker compose up
```

It prints the invitation of the first administrator (`WARDREEVE_OWNER=olga docker compose up` changes the name). Then:

- the console: <http://localhost:8080/t/acme/console/>
- every mail that Wardreeve sends: <http://localhost:8025>
- more administration: `docker compose exec wardreeve /wardreeve tenant list`
- forget everything: `docker compose down -v`

All ports are open on this machine only. The database has no password and no port. The key of the installation is made on first start and
kept in a volume. **Never use this for other people**; there is no way to turn it into a real installation.

## One server

PostgreSQL, Wardreeve, and Caddy, which gets a certificate for your host name by itself. The name must lead to the machine, and ports 80 and 443
must be reachable. To see how it works on your own machine first, use `localhost`: Caddy then signs its own certificate, and the browser warns.

```sh
cd deploy
./init.sh id.example.com        # makes .env and secrets/, once
docker compose run --rm wardreeve setup --owner olga --tenant acme --name "Acme"
docker compose up -d
```

1. Open the link that `setup` printed, then `https://id.example.com/t/acme/console/`.
2. Keep a copy of `secrets/master_keys` in another place. Without it, backups are useless.
3. Put the address of your mail server into `secrets/smtp_url` and a sender into `.env`; then `docker compose up -d --force-recreate wardreeve`.
4. `docker compose exec wardreeve /wardreeve doctor`
5. Go through the [checklist](../administration/operations.md#before-going-live).

The server logs into the database as a role that owns nothing and cannot step around the separation of tenants. The role that owns the tables is
used by `setup`, `migrate` and backups only.

**Backup.** `backup.sh` writes one file, encrypted with the master key, checks that all of it can be read, and notes the time, which the console shows under *Status*. Run it from
cron, and copy the file to another machine:

```sh
./backup.sh /backups/wardreeve-$(date +%F).backup
```

**Restore**, on a new machine or after `docker compose down -v`, with the old `secrets/master_keys`. It refuses if there is data:

```sh
./init.sh id.example.com        # on a new machine; then replace secrets/master_keys
./restore.sh /backups/wardreeve-2026-12-29.backup
docker compose up -d
```

People sign in again afterwards, scripts need new API tokens, and everybody makes new recovery codes. Read [what a restore brings back](../administration/operations.md#restoring).

**Update.** Read the [changelog](../../CHANGELOG.md), make a backup, change the version in `compose.yaml`, then:

```sh
docker compose pull
docker compose run --rm wardreeve migrate
docker compose up -d
```

## Several services

Adds a second server, an example application and an agent to the installation above. When one server dies, the other answers; when both
are gone, the application's agent goes on deciding for a minute and then refuses. This is what the test does, too.

```sh
cd deploy
./init.sh id.localhost          # or your host name; docs.NAME must lead here as well
echo 'COMPOSE_FILE=compose.yaml:multi-service.yaml' >> .env
docker compose run --rm wardreeve setup --owner olga --tenant acme --name "Acme"
docker compose up -d --wait
```

Open the invitation, sign in, and make an API token with the scope `admin` under your account page (your name at the top), *API tokens*. Then connect the application:

```sh
WARDREEVE_API_TOKEN=agt_... ./multi-service.sh acme
```

It registers the application `docs` with a policy, a client for the application and one for the agent, writes their settings to `docs/`, and starts both.
Open <https://docs.id.localhost/login>. Try what happens:

```sh
docker compose ps
docker kill deploy-wardreeve-1                 # sign-in and decisions go on
docker compose stop wardreeve                  # sign-in stops; the agent decides for up to a minute more
docker compose up -d --wait wardreeve
```

The database is still one. To survive its loss you need a standby: [several servers](README.md#several-servers).

## Problems

| What you see | What helps |
|---|---|
| `deploy/.env or deploy/secrets exists already` | `init.sh` never replaces secrets. Use what is there |
| The browser warns about the certificate | With `localhost` names Caddy is its own authority. With a real name: do ports 80 and 443 reach this machine? `docker compose logs caddy` |
| `database schema is version …` | `docker compose run --rm wardreeve migrate` |
| `master key … is not configured` | `secrets/master_keys` is not the one that this database was used with |
| Everybody is throttled at once | The network in `WARDREEVE_TRUSTED_PROXIES` must be the one that Caddy calls from |

More in [troubleshooting](../troubleshooting/README.md).

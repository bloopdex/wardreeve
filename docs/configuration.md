# Configuration reference

Made from the program by `go test ./cmd/aegis -run TestDocuments`; `aegis config` prints the same.
Everything is an environment variable. Each one also works with `_FILE` appended, naming a file that
holds the value, for secrets that an orchestrator mounts. A setting that does not exist stops the
start, so a misspelled one cannot pass in silence.

## Server

| Variable | Default | Meaning |
|---|---|---|
| `AEGIS_DATABASE_URL` |  | PostgreSQL address for the login role that is a member of aegis_runtime. Required. |
| `AEGIS_OWNER_DATABASE_URL` |  | Address for the role that owns the tables. Only `aegis migrate`, `aegis setup` and restoring use it. |
| `AEGIS_MASTER_KEYS` |  | One or more base64 keys of 32 bytes, separated by commas, from `aegis genkey`. The first encrypts; the others can still decrypt. Required. |
| `AEGIS_PUBLIC_URL` |  | Address under which people and applications reach the server, such as https://id.example.com. Required. |
| `AEGIS_LISTEN` | `127.0.0.1:8080` | Address and port to listen on. |
| `AEGIS_TLS_CERT` |  | Certificate chain file(s) in PEM form, separated by commas. Without them the server speaks HTTP and belongs behind a proxy. Changed files are picked up by themselves. |
| `AEGIS_TLS_KEY` |  | Key file(s) for the certificates, in the same order. |
| `AEGIS_MTLS_LISTEN` |  | Second address and port, where clients can present a certificate. Needs TLS_CERT. |
| `AEGIS_MTLS_URL` |  | Public address of MTLS_LISTEN, or of a proxy that forwards certificates. |
| `AEGIS_CLIENT_CA` |  | PEM file with the authorities whose client certificates count (tls_client_auth). |
| `AEGIS_TRUSTED_PROXIES` |  | Networks of your reverse proxies, such as 10.0.0.0/8. Only their X-Forwarded-For, X-Request-Id and Client-Cert headers are believed. |
| `AEGIS_METRICS_LISTEN` |  | Address and port for /metrics, /healthz and /readyz, kept away from the public. Off when empty. |
| `AEGIS_SMTP_URL` |  | Mail server, such as smtps://user:password@mail.example.com:465 or smtp://... with STARTTLS. Without it mail waits. dir:/path writes messages to files, for tests. |
| `AEGIS_MAIL_FROM` |  | Sender address of mail. |
| `AEGIS_SMS_URL` |  | HTTPS address of an SMS gateway that takes a JSON POST with to and text. Without it SMS codes are not offered. |
| `AEGIS_SMS_TOKEN` |  | Bearer token for the SMS gateway. |
| `AEGIS_OUTBOUND_ALLOW` |  | Private networks that Aegis may call, for directories, providers and webhooks inside your own network. |
| `AEGIS_RATE_LIMIT` | `300` | Form posts per minute from one address on the sign-in pages. 0 switches it off. |
| `AEGIS_HASH_PARALLEL` | `0` | Passwords hashed at the same time; each takes 32 MiB. 0 uses the number of processors. |
| `AEGIS_DATABASE_CONNECTIONS` | `0` | Size of the connection pool. 0 uses four per processor. |
| `AEGIS_JOBS` | `true` | Whether this instance also runs background work and delivery. |
| `AEGIS_LOG_LEVEL` | `info` | debug, info, warn or error. |
| `AEGIS_DEV` | `false` | Development on this machine only: HTTP, local addresses, and a database superuser are accepted. Refused with a public address. |

## Agent

| Variable | Default | Meaning |
|---|---|---|
| `AEGIS_ISSUER` |  | Address of the tenant, such as https://id.example.com/t/acme. Required. |
| `AEGIS_AGENT_APPLICATION` |  | Short name of the application whose questions the agent answers. Required. |
| `AEGIS_AGENT_CLIENT_ID` |  | Client of the application with the scopes authz.check and authz.sync. Required. |
| `AEGIS_AGENT_CLIENT_SECRET` |  | Its secret; or AEGIS_AGENT_CLIENT_SECRET_FILE. Required. |
| `AEGIS_AGENT_LISTEN` | `127.0.0.1:8181` | Address and port for the application. |
| `AEGIS_AGENT_TOKEN` |  | What the application sends as a bearer token. Needed unless the address is local to the machine. |
| `AEGIS_AGENT_MAX_AGE` | `60` | Seconds after which the copy no longer counts if the server cannot be reached. 30 to 86400. Access that was taken away can last this long during an outage. |

The command line for people (`aegis login` and the commands after it) reads `AEGIS_ISSUER` and
`AEGIS_API_TOKEN` if they are set, for scripts; otherwise it uses what `aegis login` stored.

What a tenant decides for itself, such as password rules and session length, is in the console under
Settings and in the API at `/api/v1/tenant`; see [security](security.md#what-a-tenant-decides).

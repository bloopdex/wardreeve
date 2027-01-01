# Configuration reference

Made from the program by `go test ./cmd/wardreeve -run TestDocuments`; `wardreeve config` prints the same.
Everything is an environment variable. Each one also works with `_FILE` appended, naming a file that
holds the value, for secrets that an orchestrator mounts. A setting that does not exist stops the
start, so a misspelled one cannot pass in silence.

## Server

| Variable | Default | Meaning |
|---|---|---|
| `WARDREEVE_DATABASE_URL` |  | PostgreSQL address for the login role that is a member of wardreeve_runtime. Required. |
| `WARDREEVE_OWNER_DATABASE_URL` |  | Address for the role that owns the tables. Only `wardreeve migrate`, `wardreeve setup` and restoring use it. |
| `WARDREEVE_MASTER_KEYS` |  | One or more base64 keys of 32 bytes, separated by commas, from `wardreeve genkey`. The first encrypts; the others can still decrypt. Required. |
| `WARDREEVE_PUBLIC_URL` |  | Address under which people and applications reach the server, such as https://id.example.com. Required. |
| `WARDREEVE_LISTEN` | `127.0.0.1:8080` | Address and port to listen on. |
| `WARDREEVE_TLS_CERT` |  | Certificate chain file(s) in PEM form, separated by commas. Without them the server speaks HTTP and belongs behind a proxy. Changed files are picked up by themselves. |
| `WARDREEVE_TLS_KEY` |  | Key file(s) for the certificates, in the same order. |
| `WARDREEVE_MTLS_LISTEN` |  | Second address and port, where clients can present a certificate. Needs TLS_CERT. |
| `WARDREEVE_MTLS_URL` |  | Public address of MTLS_LISTEN, or of a proxy that forwards certificates. |
| `WARDREEVE_CLIENT_CA` |  | PEM file with the authorities whose client certificates count (tls_client_auth). |
| `WARDREEVE_TRUSTED_PROXIES` |  | Networks of your reverse proxies, such as 10.0.0.0/8. Only their X-Forwarded-For, X-Request-Id and Client-Cert headers are believed. |
| `WARDREEVE_METRICS_LISTEN` |  | Address and port for /metrics, /healthz and /readyz, kept away from the public. Off when empty. |
| `WARDREEVE_SMTP_URL` |  | Mail server, such as smtps://user:password@mail.example.com:465 or smtp://... with STARTTLS. Without it mail waits. dir:/path writes messages to files, for tests. |
| `WARDREEVE_MAIL_FROM` |  | Sender address of mail. |
| `WARDREEVE_SMS_URL` |  | HTTPS address of an SMS gateway that takes a JSON POST with to and text. Without it SMS codes are not offered. |
| `WARDREEVE_SMS_TOKEN` |  | Bearer token for the SMS gateway. |
| `WARDREEVE_BREACHED_PASSWORDS_URL` |  | List of passwords from data breaches to ask about new passwords, such as https://api.pwnedpasswords.com/range/ or a copy of your own. It learns five characters of a SHA-1 hash, never the password. Off when empty; a built-in list always applies. |
| `WARDREEVE_OUTBOUND_ALLOW` |  | Private networks that Wardreeve may call, for directories, providers and webhooks inside your own network. |
| `WARDREEVE_OUTBOUND_CA` |  | PEM file with certificate authorities of your own, trusted besides those of the system when Wardreeve calls providers, directories, webhooks and mail servers. |
| `WARDREEVE_RATE_LIMIT` | `300` | Form posts per minute from one address on the sign-in pages, and failed proofs of clients that are recorded. 0 switches it off. |
| `WARDREEVE_HASH_PARALLEL` | `0` | Passwords hashed at the same time; each takes 32 MiB. 0 uses the number of processors. |
| `WARDREEVE_DATABASE_CONNECTIONS` | `0` | Size of the connection pool. 0 uses four per processor. |
| `WARDREEVE_JOBS` | `true` | Whether this instance also runs background work and delivery. |
| `WARDREEVE_LOG_LEVEL` | `info` | debug, info, warn or error. |
| `WARDREEVE_DEV` | `false` | Development on this machine only: HTTP, local addresses, and a database superuser are accepted. Refused with a public address. |

## Agent

| Variable | Default | Meaning |
|---|---|---|
| `WARDREEVE_ISSUER` |  | Address of the tenant, such as https://id.example.com/t/acme. Required. |
| `WARDREEVE_AGENT_APPLICATION` |  | Short name of the application whose questions the agent answers. Required. |
| `WARDREEVE_AGENT_CLIENT_ID` |  | Client of the application with the scopes authz.check and authz.sync. Required. |
| `WARDREEVE_AGENT_CLIENT_SECRET` |  | Its secret; or WARDREEVE_AGENT_CLIENT_SECRET_FILE. Required. |
| `WARDREEVE_AGENT_LISTEN` | `127.0.0.1:8181` | Address and port for the application. |
| `WARDREEVE_AGENT_TOKEN` |  | What the application sends as a bearer token. Needed unless the address is local to the machine. |
| `WARDREEVE_AGENT_TLS_CERT` |  | Certificate chain in a PEM file, to answer the application over HTTPS. A changed file is picked up by itself. |
| `WARDREEVE_AGENT_TLS_KEY` |  | Its key file. |
| `WARDREEVE_AGENT_MAX_AGE` | `60` | Seconds after which the copy no longer counts if the server cannot be reached. 30 to 86400. Access that was taken away can last this long during an outage. |

The command line for people (`wardreeve login` and the commands after it) reads `WARDREEVE_ISSUER` and
`WARDREEVE_API_TOKEN` if they are set, for scripts; otherwise it uses what `wardreeve login` stored.

What a tenant decides for itself, such as password rules and session length, is in the console under
Signing in and Organization, and in the API at `/api/v1/tenant`; see [security](../security/README.md#what-a-tenant-decides).

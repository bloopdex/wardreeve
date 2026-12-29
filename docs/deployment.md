# Deployment

What you need: one program and PostgreSQL 18 or newer. Before going live, read the
[checklist](operations.md#before-going-live). All settings: [configuration](configuration.md).

Nothing is published to public registries yet, because the product has no cleared name. Take the archives and the
image from the releases of this repository, or build them: `scripts/build.sh VERSION linux/amd64` or
`docker build -t wardreeve .`

## Trying it on your machine

```sh
export WARDREEVE_DATABASE_URL='postgres://postgres:secret@localhost:5432/wardreeve?sslmode=disable'
export WARDREEVE_PUBLIC_URL=http://localhost:8080 WARDREEVE_DEV=true WARDREEVE_MASTER_KEYS=$(wardreeve genkey)
wardreeve setup --owner olga --tenant acme --name "Acme"   # prints a link for olga; it works once
wardreeve serve
```

`WARDREEVE_DEV` permits HTTP and a database superuser, and is refused with any address but this machine. Without a
mail server, links are printed or shown to the administrator who made them.

## One machine with Docker Compose

PostgreSQL, Wardreeve, and Caddy, which gets a certificate for your host name by itself.

```sh
cd deploy
./init.sh id.example.com        # makes .env and secrets/, once
docker compose run --rm wardreeve setup --owner olga --tenant acme --name "Acme"
docker compose up -d
```

Open the link that `setup` printed, then `https://id.example.com/t/acme/console/`. Put the address of your mail server into
`secrets/smtp_url` and a sender into `.env`. `scripts/compose-test.sh` does all of this in the pipeline, with a backup and
a restore.

## Kubernetes

[`deploy/kubernetes.yaml`](../deploy/kubernetes.yaml): two servers, a job for the tables, probes, limits, a disruption
budget. You bring PostgreSQL, an ingress with TLS, and the secrets; the head of the file shows how. Afterwards:

```sh
kubectl exec deploy/wardreeve -- /wardreeve tenant create system --owner olga
kubectl exec deploy/wardreeve -- /wardreeve tenant create acme --owner olga --name "Acme"
```

Keep `enableServiceLinks: false` in manifests of your own: Kubernetes otherwise adds variables such as `WARDREEVE_PORT` for a service named
`wardreeve`, and Wardreeve refuses to start with settings it does not know.

`scripts/kubernetes-test.sh` applies the file to a real cluster in the weekly pipeline.

## By hand

1. In PostgreSQL, two login roles and a database. The first owns the tables, the second is for the server and must own nothing:

   ```sql
   CREATE ROLE wardreeve_owner LOGIN CREATEROLE PASSWORD '...';
   CREATE ROLE wardreeve_app LOGIN PASSWORD '...';
   CREATE DATABASE wardreeve OWNER wardreeve_owner;
   ```

2. Settings as environment variables, for example in the `EnvironmentFile` of a systemd unit that only root can read:
   `WARDREEVE_DATABASE_URL`, `WARDREEVE_MASTER_KEYS`, `WARDREEVE_PUBLIC_URL`, and `WARDREEVE_OWNER_DATABASE_URL` for the next step only.
3. `wardreeve setup --owner NAME --tenant SLUG`, then `wardreeve doctor`, then `wardreeve serve`.

## TLS and proxies

Wardreeve serves HTTPS itself with `WARDREEVE_TLS_CERT` and `WARDREEVE_TLS_KEY`, or HTTP to a proxy on the same private network.

- The proxy must pass the `Host` header unchanged. List its network in `WARDREEVE_TRUSTED_PROXIES`; otherwise all people seem to
  come from one address and share one limit.
- Do not cache, and do not rewrite paths. `/t/{tenant}/` belongs to the issuer.
- For client certificates, use a second listener (`WARDREEVE_MTLS_LISTEN`), or a proxy that sends `Client-Cert` as in RFC 9440
  and removes that header from what it receives.

## Several servers

Run as many as you like with the same settings behind a load balancer. No sticky sessions. Allow
`WARDREEVE_DATABASE_CONNECTIONS` × servers in PostgreSQL. All use the primary database; a standby with automatic
failover is the job of your PostgreSQL setup. After a failover the servers reconnect by themselves. Use synchronous replication:
otherwise the last changes before a failover, revocations among them, can be lost without notice.

## Host names of tenants

A tenant can use its own host name instead of `/t/{slug}`: console, *Organization*, *Host names*. It shows a TXT record for
`_wardreeve-challenge.HOST`; after checking, the tenant answers there. Let your proxy get certificates for these names. **Decide before
people make passkeys:** a passkey belongs to the host name where it was made.

## The agent

`wardreeve agent` answers an application's questions on the same machine. Use it when the round trip to the server is too long, or
decisions must go on during a short outage. The price: access that was taken away can last until `WARDREEVE_AGENT_MAX_AGE`
while the server cannot be reached ([details](authorization-model.md#consistency)).

1. In the console, make a client of the application with the grant `client_credentials` and the scopes `authz.check` and `authz.sync`.
2. Run it beside the application, as a service or sidecar:

   ```sh
   WARDREEVE_ISSUER=https://id.example.com/t/acme WARDREEVE_AGENT_APPLICATION=docs \
   WARDREEVE_AGENT_CLIENT_ID=... WARDREEVE_AGENT_CLIENT_SECRET_FILE=/run/secrets/agent wardreeve agent
   ```

3. Give its address to the client library (`agent`), which falls back to nothing: a refusal is a refusal. Without a library, send
   `POST /api/v1/check` to it exactly as to the server.

It listens on `127.0.0.1:8181`. On any other address it wants `WARDREEVE_AGENT_TOKEN`, and it has no TLS: keep it on the
machine or in the pod. `/healthz`, `/readyz` and `/metrics` are there. It answers alone what it can, and asks the
server for explanations, capability tokens, `on_behalf_of`, objects of other applications, and policies that use approvals, risk
or the obligation `audit`. It stores nothing on disk, so after a restart it needs the server once. The state may be up to 64 MiB.

## The SAML bridge

`wardreeve-saml` stands between SAML and Wardreeve, in both directions. Run one instance, behind TLS, on its own host name. If you
have no SAML, you do not need it.

```sh
wardreeve genkey > secret && wardreeve-saml keygen DIR     # its secret; saml.key and saml.crt
wardreeve-saml check config.json                       # prints the addresses to give to the others
wardreeve-saml serve config.json
```

```json
{
  "url": "https://saml.example.com",
  "secret_file": "secret", "key_file": "saml.key", "cert_file": "saml.crt",
  "issuer": "https://id.example.com/t/acme",
  "upstreams": {
    "corp": {
      "metadata_file": "corp-idp.xml",
      "client_id": "wardreeve", "client_secret_file": "corp-client-secret",
      "redirect_uris": ["https://id.example.com/t/acme/login/callback/corp"]
    }
  },
  "apps": {
    "wiki": {"metadata_file": "wiki-sp.xml", "client_id": "...", "client_secret_file": "wiki-client-secret"}
  }
}
```

**People from a SAML provider:** give the provider `https://saml.example.com/idp/corp/metadata`; put its metadata into the file; in the
console add an *OpenID Connect* connection with the issuer `https://saml.example.com/idp/corp` and the client ID and secret above.
**A SAML application:** register a client in Wardreeve with the redirect address `https://saml.example.com/saml/callback`, and give the application
`https://saml.example.com/saml/metadata`.

If the provider sends a name that changes each time (transient), name an attribute with a lasting ID in `subject`.
`mfa_contexts` lists the authentication contexts that count as two factors. `allow_sha1` exists for old providers, per
provider. Single logout is not supported.

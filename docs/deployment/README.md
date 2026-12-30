# Deployment

What you need: one program and PostgreSQL 18 or newer. Nothing else holds data, so everything here is about these two.

| You want | Use |
|---|---|
| To try it, or to develop against it | [Docker for development](docker.md#development), or [the program alone](../getting-started/README.md#start-a-server) |
| One machine with HTTPS | [Docker Compose](docker.md#one-server), or [by hand](#by-hand) |
| Several machines | [Kubernetes](#kubernetes), or by hand behind a load balancer: [several servers](#several-servers) |

Before going live, read the [checklist](../administration/operations.md#before-going-live). All settings: [configuration](configuration.md). Later:
[operations](../administration/operations.md) and [upgrading](upgrading.md).

## Getting the program

- **Archives** for Linux, macOS and Windows, with `SHA256SUMS`, an SBOM and the client libraries: the
  [releases](https://github.com/bloopdex/wardreeve/releases). Check what you downloaded with `sha256sum -c --ignore-missing SHA256SUMS`, and where it was built with
  `gh attestation verify FILE --repo bloopdex/wardreeve`.
- **Image**: `ghcr.io/bloopdex/wardreeve:VERSION` ([about it](docker.md#the-image)).
- **From source**: `scripts/build.sh VERSION linux/amd64`, `docker build -t wardreeve .`, or `go install ./cmd/wardreeve` in a clone.

## Kubernetes

[`deploy/kubernetes.yaml`](../../deploy/kubernetes.yaml): two servers, a job for the tables, probes, limits, a disruption
budget. You bring PostgreSQL, an ingress with TLS, and the secrets; the head of the file shows how. Afterwards:

```sh
kubectl exec deploy/wardreeve -- /wardreeve tenant create system --owner olga
kubectl exec deploy/wardreeve -- /wardreeve tenant create acme --owner olga --name "Acme"
```

Keep `enableServiceLinks: false` in manifests of your own: Kubernetes otherwise adds variables such as `WARDREEVE_PORT` for a service named
`wardreeve`, and Wardreeve refuses to start with settings it does not know.

`scripts/kubernetes-test.sh` applies the file to a real cluster in the weekly pipeline.

## By hand

1. In PostgreSQL, two login roles and a database. The first owns the tables and is used for updates and backups; the second is for the server
   and must own nothing:

   ```sql
   CREATE ROLE wardreeve_owner LOGIN CREATEROLE BYPASSRLS PASSWORD '...';
   CREATE ROLE wardreeve_app LOGIN PASSWORD '...';
   CREATE DATABASE wardreeve OWNER wardreeve_owner;
   ```

   `BYPASSRLS` lets `wardreeve backup` read the tables of all tenants. If your provider does not allow it, leave it out and use the provider's backups.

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

## Secrets

| Secret | Who needs it | If it is lost, or leaks |
|---|---|---|
| `WARDREEVE_MASTER_KEYS` | Every server | Lost: signing keys, authenticator apps and webhook secrets cannot be read any more. Leaked: [replace it](../administration/operations.md#keys) |
| `WARDREEVE_DATABASE_URL` | Every server | A role without rights to change tables or to step around the separation of tenants |
| `WARDREEVE_OWNER_DATABASE_URL` | `setup`, `migrate`, `backup`, `restore` | Whoever has it has all data. Keep it away from the running server |
| `WARDREEVE_SMTP_URL`, `WARDREEVE_SMS_TOKEN` | Every server | Mail or messages in your name |

Give each as a file with `_FILE` appended, from the secret store of your platform. `wardreeve config` names all settings;
`wardreeve doctor` says whether they fit together.

## The agent

A program beside an application that answers its questions from a copy: faster, and through short outages, at the price of older
answers. [What it guarantees and how to run it](agent.md).

## The SAML bridge

`wardreeve-saml` stands between SAML and Wardreeve, in both directions. Run it behind TLS, on its own host name. If you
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

**Say where it remembers used assertions**, if people come from a SAML provider. An assertion is accepted once; without a place that outlasts
the program, a restart forgets which ones were used, and a stolen one works again until it expires, a few minutes. `"store_file": "store"` names a
file with the address of a small PostgreSQL database of its own (`postgres://saml:…@db/saml`); the bridge makes its table there itself. All instances that
share the database can stand behind one load balancer. Codes are stored as hashes, what belongs to them is encrypted with the bridge's secret, and if the database
does not answer, nobody signs in through SAML: the bridge never falls back to its memory. Without `store_file`, run one instance.

**People from a SAML provider:** give the provider `https://saml.example.com/idp/corp/metadata`; put its metadata into the file; in the
console add an *OpenID Connect* connection with the issuer `https://saml.example.com/idp/corp` and the client ID and secret above.
**A SAML application:** register a client in Wardreeve with the redirect address `https://saml.example.com/saml/callback`, and give the application
`https://saml.example.com/saml/metadata`.

If the provider sends a name that changes each time (transient), name an attribute with a lasting ID in `subject`.
`mfa_contexts` lists the authentication contexts that count as two factors. `allow_sha1` exists for old providers, per
provider. Single logout is not supported.

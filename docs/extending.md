# Extending

Wardreeve has no plugins that run inside the server: whoever gets code in there gets the keys. It is extended at the network, by
contracts that have a version and a test ([ADR-024](adr/024-one-engine-open-edges.md)).

| You want to bring | Contract | Version | Tested by |
|---|---|---|---|
| Another identity provider | OpenID Connect: discovery, code flow, PKCE, `sub`, optionally `amr` and groups. Put a bridge in front of what does not speak it, as [`wardreeve-saml`](../cmd/wardreeve-saml) does | OpenID Connect Core 1.0 | `TestOpenIDProvider`, `TestSAML`, `TestKeycloak` |
| A directory | LDAP v3, or SCIM 2.0 into Wardreeve | | `TestLDAP`, `TestSCIM` |
| Another way for a workload to prove itself | A JWT from an issuer with a JWKS; exact match of issuer, audience, subject and named claims | RFC 7523 | `TestClientAuthentication` |
| Another sender of SMS | `POST` to `WARDREEVE_SMS_URL` with `{"to": "+49...", "text": "..."}` and a bearer token; 2xx means accepted | 1 | `TestSenders`, `TestDeliverEmail` |
| Another sender of mail | SMTP with TLS | | `TestDeliverEmail` |
| A destination for events, a SIEM | Webhooks | Standard Webhooks, signature `v1` | `TestDeliverWebhook` |
| An archive for the audit log | `GET /api/v1/audit` and checkpoints | API v1 | `TestChain` |
| A source of attributes | The application sends them with the question; lasting ones of people by the API, SCIM, a connection or LDAP | API v1 | `TestDecisions` |
| Another point that asks for decisions | AuthZEN 1.0, or `/api/v1/check` | AuthZEN 1.0; API v1 | `TestAuthZEN`, `TestConformance` |
| Another key store | Anything that can fill an environment variable or a file: `WARDREEVE_MASTER_KEYS_FILE` | | `TestConfig` |
| A library in another language | [openapi.json](openapi.json) and the 70 cases of [`internal/contract`](../internal/contract/contract.go) | | `TestContract` |

## What cannot be exchanged, and why

| | |
|---|---|
| The policy engine | The guarantees of the [model](authorization/README.md) hold for one engine. Others treat errors and missing data differently, and the difference is who gets in |
| The database | Isolation, row-level security and conditional updates differ between databases, and each would need the whole suite of concurrency tests |
| The relationship store | It is the same transaction as people and groups: that is the point of the product |
| A cache | There is nothing to cache: facts are read for each decision, compiled policies never change |
| Token signing in an HSM or KMS | Not yet. Private keys are encrypted in the database and used in memory. [Roadmap](project/roadmap.md) |

## Rules for changes

1. Contracts only grow within a version: new optional fields, new event types, new reasons. Receivers ignore what they do not know.
2. What breaks a receiver gets a new version, and the old one works beside it for at least one minor release.
3. The formats of stored data have a number: the encryption format `0x01`, the export `tenant-export/1`, the agent's bundle, the
   version of the tables. A program refuses numbers it does not know.
4. A contract is listed as supported only with a test against something that is not Wardreeve, or a stand-in written from the standard; the
   [matrix](compatibility.md) says which.

## Inside the code

A new sign-in method belongs in `internal/authn` as a new step of the flow, with its own `amr` value and level. A new kind of connection
implements what `internal/federation` needs: start, callback, and an identity with a lasting subject. A new route is one entry in the table of
`internal/api`; the tests fail until it has a permission and a check against a second tenant. See [CONTRIBUTING](../CONTRIBUTING.md).

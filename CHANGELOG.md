# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0-beta.2] - unreleased

**The product is now called Wardreeve.** It was Aegis, a name that many security products have ([why](docs/project/renaming-decision.md)). Your data,
accounts, sessions and policies stay as they are; settings, programs and packages have new names.
**Read the [upgrade guide](docs/upgrading.md) before you upgrade.**

### Changed

- Settings begin with `WARDREEVE_`. Those that begin with `AEGIS_` still work, with a warning, until 1.0.0.
- Programs, image, metrics, libraries, the Go module, the role in PostgreSQL and the DNS record for host names have the new name.

## [1.0.0-beta.1] - 2026-12-29

The first release. It is complete against its [requirements](docs/requirements.md) and has **not been examined
by anybody outside the project**: use it to evaluate, not for other people's accounts. Read the
[limitations](docs/limitations.md) first. There is nothing to migrate from; interfaces may still change before
1.0.0, and each change will be listed here with what to do.

### Added

- **Signing in:** passkeys, passwords (Argon2id, checked against known ones), authenticator apps, recovery codes, codes by mail and SMS,
  invitations, recovery, step-up, reauthentication, risk checks, throttling, sessions that people can see and end.
- **Other providers:** OpenID Connect, LDAP and Active Directory, SAML 2.0 through the separate program `aegis-saml`; provisioning by SCIM 2.0.
- **Protocols for applications:** OpenID Connect with PKCE, client credentials, device flow, token exchange, refresh tokens with reuse
  detection, DPoP, mutual TLS, `private_key_jwt`, pushed requests, `authorization_details`, introspection, revocation, logout in both
  channels, registration of clients.
- **Authorization:** roles, relationships, groups in groups, hierarchies, attributes, context, denials and Cedar policies in one decision;
  obligations; capabilities; delegation; lists of objects and people; simulation; explanations; AuthZEN 1.0.
- **Policy lifecycle:** versions, tests, comparison, effect on recorded questions, review by a second person, publication, return.
- **Governance:** temporary and emergency access, requests and approvals, separation of duties, reviews, unused and dangerous access.
- **Tenants:** each with its own issuer, keys, policies, administrators, audit log, look and host names; export and deletion.
- **Operation:** `aegis setup`, `migrate`, `serve`, `check`, `rekey`, `restored`, `export`; health, metrics, sealed audit log, webhooks;
  container image, Compose and Kubernetes files.
- **The agent:** decisions beside the application from signed copies, which refuse when they are too old.
- **The console** for administrators, policy authors and people themselves.
- **Libraries** for Go, TypeScript, Python and Java, and an OpenAPI 3.1 description of the interface.

[Unreleased]: https://github.com/bloopdex/wardreeve/compare/v1.0.0-beta.2...HEAD
[1.0.0-beta.2]: https://github.com/bloopdex/wardreeve/compare/v1.0.0-beta.1...v1.0.0-beta.2
[1.0.0-beta.1]: https://github.com/bloopdex/wardreeve/releases/tag/v1.0.0-beta.1

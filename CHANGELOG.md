# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **For applications:** `prompt=create` begins with the registration. After registering or recovering, people go on to the application they came from
  (`initiate_login_uri` or `client_uri` of the client). The scope `account` shows people their own sessions, activity and delegations inside an
  application, and changes nothing about how they sign in. Every library has `create` and the address of the account page
  ([ADR-031](docs/adr/031-account-scope-and-way-back.md)).
- Signing out from an application no longer asks again if it passes the ID token of the sign-in; every library can (`signOutURL(back, idToken)`).
- Delegation takes a username or a confirmed address (`delegatee`), and the account page shows names instead of IDs.
- The registration page says how long a password must be.
- **Agents hear when a session ends.** The tokens of an ended session are no longer answered from the copy; they go to the server, which refuses them.
  An agent can serve HTTPS (`WARDREEVE_AGENT_TLS_CERT`, `WARDREEVE_AGENT_TLS_KEY`).
- **The SAML bridge can remember used assertions in PostgreSQL** (`store_file`): across restarts, and between several instances.

### Fixed

- **Removing a passkey works.** In 1.0.0-beta.1 and beta.2 the account page and the API answered "There is no such object" when people removed
  one of their passkeys, so a lost device could still sign in until an administrator reset the sign-in methods of the account. The ID of a
  passkey is now written as base64url; the earlier spelling is still understood.
- `setup` and `migrate` give the server's own database login its rights in development mode too.
- A service that has the scope `admin` besides others can use what the others give it. More scopes never mean less.

## [1.0.0-beta.2] - 2026-12-29

**The product is now called Wardreeve.** It was Aegis, a name that many security products have ([why](docs/project/renaming-decision.md)). Your data,
accounts, sessions and policies stay as they are; settings, programs and packages have new names.
**Read the [upgrade guide](docs/deployment/upgrading.md) before you upgrade.**

### Changed

- Settings begin with `WARDREEVE_`. Those that begin with `AEGIS_` still work, with a warning, until 1.0.0.
- Programs, image, metrics, libraries, the Go module, the role in PostgreSQL and the DNS record for host names have the new name.
- The console is written anew in React and TypeScript, on the same public API ([ADR-028](docs/adr/028-react-console.md)).
- The documents are arranged by what you want to do ([start here](docs/README.md)). Old addresses of single files changed.
- `wardreeve check` and `wardreeve relations` take a person's name or address where they took only the ID.

### Added

- **Console:** an overview with what needs attention, sign-ins and refusals; everybody's sessions; *What if?* for relationships, roles and policy
  versions; a policy studio with checks while you type, comparison and a trial before publication; a portal for developers with examples that carry
  your settings, a token inspector and the description of every operation; the state of server, queues, backups and agents; search with Ctrl K.
- **Command line:** `init`, `app`, `client`, `user`, `role`, `permission`, `session`, `token inspect`, `audit query`, `policy validate` and `simulate`,
  `migrate status`, `backup`, `restore`, `diagnostics`, `completion` for bash, zsh, fish and PowerShell; `--json` for lists, `--help` everywhere.
- **API:** `GET overview`, `status`, `sessions` and `audit/export`, `POST simulate` and `tokens/inspect`; filters `request` and `until` of the audit log, and
  the names of the people in it; the limit of a path in time in explanations.
- **Libraries:** the ID of your own request goes along (`requestID`), an observer hears of every request, errors carry the server's request ID; TypeScript
  takes an `AbortSignal`, Java got `withAttempts`. A short first program in each language.
- **Docker:** a development setup with one command, an example with two servers, an application and an agent, and scripts for backup and restore. The
  pipeline starts each of them and scans the image for known vulnerabilities.
- The server's log holds the caller's `X-Request-Id` as `callers_id`.

### Fixed

- **A database machine that vanishes without closing its connections** stopped every answer until callers gave up and 15 seconds longer. Service is now
  back within seconds of the standby ([reliability](docs/reliability.md)).
- **With more work than a server can do**, every request waited until its caller gave up. What gets no connection to the database within 3 seconds
  is refused with 503 now, and the rest is answered.
- After a restart of PostgreSQL, the first requests failed on old connections. They now take a new one.
- **The policy that the console suggested for a new application was wrong:** whoever signed in with two factors could read every confidential document,
  shared with them or not. If you published it (`confidential-needs-second-factor`, a `permit` with the obligation `require_aal 2`), replace it by
  the new one, a `forbid … unless { context.sys.aal >= 2 }`.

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

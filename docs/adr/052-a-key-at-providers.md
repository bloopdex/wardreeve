# ADR-052: A key instead of a secret at identity providers, one for each connection

- Status: **Accepted.**
- Date: 2026-12-31

**Context.** Wardreeve proved itself to an OpenID provider with a client secret. Secrets are copied into tickets and chats, and they end: Microsoft Entra ID lets one live [for 24 months at most](https://learn.microsoft.com/entra/identity-platform/how-to-add-credentials), and says itself that secrets do not belong into production. On that day nobody can sign in through the provider any more, and nothing here knew the day.

**Requirements.** No new service, no cryptography of our own. What one provider is given must be worth nothing at another, and must never pass for a token of the tenant.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Only remind | Simple; works with every provider | The secret stays |
| Sign with the tenant's keys | Nothing new to keep | An administrator chooses client ID and issuer of the provider, so could have a token of nearly any content signed with the key that all applications of the tenant trust |
| **A key for each connection** | One purpose, one receiver | A key at a second address |
| A certificate, as Entra ID wants it | Entra ID | It ends too, and there is no account to try it with |

**Evidence.** `TestKeyInsteadOfSecret`; `TestFederation` with Wardreeve as the provider, `TestKeycloak` with Keycloak 26.8.4, which reads the key at our address. Not tried with any other provider.

**Decision.** Both the first and the third. `secret_expires_on` is a day that an administrator enters; reminders go out each week in the month before. `client_auth: "key"` makes a 2048-bit RSA key when the connection is saved, stored like a secret (AES-256-GCM, bound to the connection). Its public half is at `…/login/callback/{short name}/keys`. RS256, because every provider with this method knows it.
The audience is the issuer alone, and the type `client-authentication+jwt`, as [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070) says since November 2026. OpenID Connect Core §9 named the token endpoint before, and some providers still insist on it: whoever refuses the first gets the second. RFC 10070 exists because one key at several providers can be abused by a dishonest one. Here no two providers have the same key, the [other remedy](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics-update-03#section-2.1.2.3) for that attack, so the second try is no danger.

**Consequences.** *New key* replaces the old one at once; until the provider has read the new one, sign-ins through it fail. Changing the address of the provider does not ask for anything again, because nothing secret is sent there.

**Compatibility.** Connections with a secret stay as they are. No migration.

**Security.** Whoever has the database and the master key has the private key, as with secrets. Threat T104.

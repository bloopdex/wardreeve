# Sources

Where the discoveries of this work come from. Read between 2026-12-30 and 2026-12-31. Earlier research, with its own sources, is in the [notes of Phase 0](../research/notes/R1-identity-platforms.md) and those beside it;
it was used again and not repeated here.

"Read" means the page or document itself. "Found" means that a search named it and gave its substance, and that nothing rests on it alone.

## Standards and guidance

| Source | Used for | How |
|---|---|---|
| [OAuth Client ID Metadata Document, draft 03](https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.txt) | Clients that nobody registers. **A draft**: it can still change | Read |
| [MCP, authorization, version 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) | What assistants expect of an authorization server | Read |
| [RFC 9728, protected resource metadata](https://www.rfc-editor.org/info/rfc9728) | How a client finds the authorization server of an API | Read |
| [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators), [publication](https://csrc.nist.gov/pubs/sp/800/63/b/4/final) | Passwords: comparison with known ones | Read |
| [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0) | Every chapter against the code ([what differs](SECURITY-GAP-REGISTER.md#asvs-50-where-it-is-not-followed)) | Read |
| [Drafts of the OAuth group](https://datatracker.ietf.org/wg/oauth/documents/): identity assertion grant 06, attestation-based client authentication 09, token status list 20, OAuth 2.1 17 | What will come; all deferred as drafts | Found |
| Delegation to agents: [actor profile](https://datatracker.ietf.org/doc/draft-mcguinness-oauth-actor-profile/), [chains](https://datatracker.ietf.org/doc/html/draft-liu-oauth-chain-delegation-00), [requirements and gaps](https://www.ietf.org/ietf-ftp/internet-drafts/draft-cea-list-vaultys-oauth-agent-deleg-reqs-gaps-00.html), [agent authorization profile](https://www.ietf.org/archive/id/draft-aap-oauth-profile-01.html) | None is final; `act` and a chain of delegation are here | Found |
| [RFC 9964, ML-DSA in JOSE](https://datatracker.ietf.org/doc/rfc9964/history/) | Signatures for after quantum computers | Found |
| Device-bound sessions: [Google](https://blog.google/security/protecting-cookies-with-device-bound-session-credentials/), [Chromium](https://groups.google.com/a/chromium.org/g/blink-dev/c/Y-_oBoAsWy0); [DPoP at Google](https://developers.googleblog.com/en/announcing-dpop-support-for-google-oauth-securing-refresh-tokens/) | Why DBSC waits, and that DPoP is taken up | Found |
| [WebAuthn signal methods](https://developer.mozilla.org/en-US/docs/Web/API/PublicKeyCredential/signalAllAcceptedCredentials_static), [Chrome's guide](https://developer.chrome.com/docs/identity/webauthn-signal-api) | Telling a password manager which passkeys still count | Read |
| [Shared signals become final](https://openid.net/press-release-openid-foundation-finalizes-global-standards-for-real-time-identity-security/), [interoperability profile for CAEP](https://openid.net/public-review-period-for-proposed-openid-caep-interoperbility-profile-final-specification/) | Why a transmitter is on the list of later work | Found |
| [AuthZEN at OpenFGA](https://openfga.dev/docs/interacting/authzen), [at Cerbos](https://cerbos.dev/blog/openid-authzen-is-official-cerbos-is-ready) | AuthZEN 1.0 is final, and others implement it | Found |

## Products

| Source | Used for | How |
|---|---|---|
| Keycloak: [MCP](https://www.keycloak.org/securing-apps/mcp-authz-server), [26.7](https://www.keycloak.org/2026/07/keycloak-2670-released), [26.8](https://www.keycloak.org/2026/10/keycloak-2680-released) | What a comparable server added this year | Found |
| [Okta network zones](https://help.okta.com/en-us/content/topics/security/network/add-network-zone-signon-policy.htm), [Entra named locations](https://learn.microsoft.com/entra/identity/conditional-access/location-condition) | Rules about networks | Found |
| [Auth0 bulk import](https://auth0.com/docs/manage-users/user-migration/bulk-user-import-database-schema-and-examples) | Moving people in with their password hashes | Found |
| [Zitadel roadmap](https://zitadel.com/docs/product/roadmap), [Ory Kratos changes](https://www.ory.com/docs/self-hosted/oel/kratos/changelog), [SpiceDB changes](https://authzed.com/changelog) | What others work on | Found |
| Releases of OpenFGA, SpiceDB 1.58.0, Zitadel 4.23, Keycloak 26.8.3 and 26.8.4, authentik 2026.11, Kratos 26.2.0 and Cerbos 0.58.0, through GitHub's API; [Cerbos](https://cerbos.dev/blog) | What others added in the last months | Read |
| [Checklist of enterprise readiness](https://startwithidentity.com/templates/enterprise-readiness-checklist-b2b-saas/) | What buyers ask: led to the token in the audit log and to sign-out from the provider | Read |
| [Another one, of WorkOS](https://workos.com/blog/enterprise-readiness-checklist-2026), [comparison of Authgear](https://www.authgear.com/post/best-open-source-identity-providers), [why self-hosting Zitadel felt brittle](https://medium.com/@nirajkvinit/brittle-zitadel-why-self-hosting-feels-brittle-and-what-to-do-next-70566cfc43a1), [Keycloak and Zitadel compared by Cerbos](https://cerbos.dev/blog/keycloak-vs-zitadel) | What people miss. Mostly by sellers, one by a single person | Found |
| [Have I Been Pwned, API 3](https://haveibeenpwned.com/API/v3), [padding](https://www.troyhunt.com/enhancing-pwned-passwords-privacy-with-padding/), [why it is needed](https://blog.cloudflare.com/pwned-passwords-padding-ft-lava-lamps-and-workers) | Asking about a password without telling it | Read |

## Mistakes of others

The published security advisories of 2026 of Zitadel, Keycloak, authentik, better-auth, Logto, OpenFGA and SpiceDB, read through GitHub's API (`gh api repos/OWNER/REPO/security-advisories`). Their classes were compared with this code. [What came of it](SECURITY-GAP-REGISTER.md#mistakes-of-others-looked-for-here).

| Source | Used for | How |
|---|---|---|
| Keycloak, December 2026: [takeover through a broker](https://hivesecurity.gitlab.io/blog/keycloak-cve-2026-127227-identity-brokering-takeover/), [the same from another side](https://securityboulevard.com/2026/12/keycloak-flaws-let-a-brokered-login-become-a-realm-admin/), [list](https://techjacksolutions.com/scc-vendor-rollup/red-hat-keycloak-upstream-vulnerability-rollup-2026-12-21/) | Compared with the state of a sign-in here | Read |
| CVEs of other OpenID Connect software in December | [Pass 18](DISCOVERY-LOG.md#news-of-this-month-looked-at-in-pass-18) | Found |

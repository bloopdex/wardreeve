# Deferred and rejected

What was weighed in this cycle and not built. "Deferred" has something that would change the answer; "rejected" does not belong here.

## Deferred

| What | Asked for by | Why not now | Would change it |
|---|---|---|---|
| Provisioning accounts into other applications (outbound SCIM) | Administrators, in most projects compared | A synchronization with retries, conflicts and deletions against systems that cannot be tried here. Webhooks and `roles` in tokens cover the common half | A first application that needs it, with an account to test against |
| Wardreeve as its own forward-auth proxy | People who run software at home | [oauth2-proxy does it](../integrations/proxy.md), tested. A proxy in the path of every request is another product to keep available | A case that oauth2-proxy cannot serve |
| Approval before a new registration counts | Small organizations | `status: invited` and an invitation do it today by hand | Two people asking |
| "Do not ask on this device again" for the second factor | People | Lowers the assurance that applications are told. Passkeys are one step already | A way to say so honestly in `acr` |
| Signing in on a television with the phone's camera alone | People | Device codes exist. Without a proof of nearness it helps whoever sends the code to somebody ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), device-code phishing) | FIDO cross-device already serves passkeys |
| Pictures of people | People | Files of strangers to store, scan and serve | – |
| Wallets: OpenID4VP and verifiable credentials | Standards of 2026 | No issuer, wallet or verifier to test with | A user with a wallet |
| Token status lists, `private_key_jwt` with a KMS | Standards, enterprises | Nothing to build against | An account at a KMS |
| Operator for Kubernetes | Operators | `wardreeve state` and manifests exist; an operator holds wide rights in the cluster | Several installations in one cluster |
| Rust, Swift, Dart, Ruby, Elixir libraries | Surveys | [Reasons for each](SDK-AND-INTEGRATION-ROADMAP.md#languages) | A user |
| More languages | – | Nobody to check them | [Somebody who can](../languages.md#adding-a-language) |
| Refusing calls of `/login` that do not name the browser's address | Review of the code | Would break applications written for beta.4. It is [documented](../authentication/own-pages.md#what-your-application-has-to-do) what is lost without it | 2.0 |

## Rejected

| What | Why |
|---|---|
| Kerberos, TACACS+, CAS | Another world of clients, each with weaknesses of its own; bridges exist |
| Cryptography of our own | Never |
| A test helper in the libraries that always says yes | It reaches production one day |
| An operator's setting that turns warnings off | The warnings are few and each has a consequence |
| Claiming conformance with FAPI 2.0, a certificate, or compliance with a law | Nobody has examined it. The parts are there, the profile was not run |

## Checked and left as it is

| Concern | Finding |
|---|---|
| CodeQL alert 15: SHA-1 in `internal/authn/breached.go` | Examined again from the password to the end: the hash is made because the list is sorted by it, is compared in memory and never stored; five characters of it leave the server, by TLS, without a redirect; passwords are kept with Argon2id. The alert is a false one and was dismissed with this reason. **The path beside it was not clean:** if the list did not answer, the error in the log named the address, and with it these five characters, beside the request of the person. Corrected, `TestBreachedPasswords` |
| 14 alerts of Dependabot on `main` | OpenTelemetry in two experiments of phase 0 that no release contains |
| `access_token` in `POST /api/v1/login` is taken without the proof that DPoP or mTLS would ask for | The caller has proven itself as the client that the token was issued to. Whoever only stole the token is not that client |

# Conformance

What has been checked against somebody else's test or implementation, how, and what came out. Everything here can be run again; nothing here is a certification. The OpenID Foundation certifies implementations on request of their owner, for a fee, and Wardreeve has not applied.

## OpenID conformance suite

[The Foundation's own suite](https://gitlab.com/openid/conformance-suite), release 5.3.6 (revision `20a8e95`), run on 2026-12-29 against a server with TLS and a PostgreSQL 18 database. [`TestConformance`](../../cmd/wardreeve/conformance_test.go) creates the tenant and the clients, starts every module of the plans below and acts as the person: it signs in with a passkey, consents, signs out.

| Plan | Passed | Review | Skipped | Warning | Failed |
|---|---|---|---|---|---|
| OpenID Provider: Config, Basic, Form Post Basic, RP-Initiated Logout, Back-Channel Logout, Front-Channel Logout | 60 | 16 | 6 | 4 | 0 |
| AuthZEN 1.0 PDP: Discovery, Evaluation, Evaluations with all semantics, Subject, Resource and Action Search (variant `core`) | 180 | 0 | 6 | 0 | 0 |

- **Review** means that the suite wants a human to look at a picture of a page. The test compares the text of the page instead (for example, that an unregistered `redirect_uri` leads to an error page and not to a redirect), and sends an empty picture.
- **Skipped** are modules for optional features: the `address` scope, request objects, pages of search results.
- **Warnings**: the `address` claims are not supported, and claims asked for one by one with the `claims` parameter are not returned. Discovery says so in both cases.
- **AuthZEN identifiers.** The certification scenario fixes names such as `alice` and `record`. Wardreeve has IDs for people and writes types as `app.type`, so the suite talks to a small gateway in the test that translates these names in both directions, and nothing else.
- **AuthZEN variant.** `core` means that properties of a request need not matter. Properties of the resource do matter in Wardreeve when the model declares them. Properties of the subject and action never do: a subject is described by the directory, not by whoever asks. The answer lists such properties under `context.ignored`.

Not run: the dynamic registration plan (Wardreeve registers clients only with an initial access token), and the plans for the implicit and hybrid flows and for FAPI, which Wardreeve does not implement.

To run it, start the suite as its documentation says, then:

```sh
WARDREEVE_TEST_CONFORMANCE=https://localhost:8443 go test ./cmd/wardreeve -run TestConformance -v -timeout 40m
```

`WARDREEVE_TEST_CONFORMANCE_ONLY=authzen` runs only the modules with that text in their name.

## NIST SP 800-63B-4

Compared by the authors on 2027-01-01, requirement by requirement, with the [final text](https://pages.nist.gov/800-63-4/sp800-63b/) of July 2025. **This is a comparison, not an assessment**, and no claim of conformance: the publication is about a whole service with its operation, not about a program.

| Subject | Asked for | Here |
|---|---|---|
| Length of a password | 15 alone, 8 with a second factor; at least 64 possible | The same, up to 1024; one that was short beside a factor is replaced when it is alone |
| Rules for passwords | No composition, no regular change, a list of common ones, one reading of Unicode | The same; the list can be extended by known break-ins |
| Guessing | At most 100 wrong attempts in a row | **Differs:** the count closes for a day at 100 a day for each account, and a browser that is known has its own. Shutting for good would let anybody lock anybody out |
| One-time codes | Each once; codes by mail or SMS at most 10 minutes | The same |
| Recovery codes | 64 bits, stored as hashes, each once | 74 bits, slow hash. Those made until 1.0.0-beta.5 have 50 and work on |
| Notices | For each new or removed authenticator and each recovery, to all addresses | To **one** address. An account has no second one |
| Codes by mail as a factor | Not allowed | **Differs if a tenant switches it on.** Off by default, and never a second factor |
| SMS | Restricted: tell people, offer something else | Off by default, and only for people with nothing better |
| Phishing-resistant method at level 2 | Must be offered | Passkeys, always |
| Length of a session at level 2 | Should be at most 24 hours, and 1 hour without use | **Differs:** 7 days and 12 hours unless the tenant sets less (`session.max_hours`, `session.idle_minutes`) |
| Recovery at level 2 | Two different proofs, or a code and a factor | Mail and the second factor. Without any factor left, an administrator |
| Level 3 | A key in hardware that cannot be copied | Not offered: attestation is not checked |

## OAuth security

Read against [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) and the [draft that extends it](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics-update-03): a client assertion is accepted only with the issuer as its audience (audience injection); each connection to a provider has a return address of its own and answers count only for the sign-in that began there
(mix-up, also by a tool or an application); people are asked every time before a client that nobody registered gets in (one agreement for several clients); and the libraries compare `state` with what the same browser was given (planted sessions). Tests: T9 to T17, T65, T72 and T108 of the [threat model](threat-model.md).

## Other implementations

| With | What | Test |
|---|---|---|
| Keycloak 26.8.4 | signs people in to Wardreeve over OpenID Connect with PKCE; and over SAML 2.0 through `wardreeve-saml`, set up only by exchanging metadata, with signed requests, signed and encrypted assertions | [`TestKeycloak`](../../cmd/wardreeve/keycloak_test.go), 2026-12-29 |
| Keycloak 26.8.4 | takes people from Wardreeve as its identity provider over OpenID Connect (set up from discovery) and over SAML 2.0 (set up from metadata) | same |
| UnboundID LDAP SDK, in-memory server | LDAP bind, search and groups; that StartTLS is not skipped when the server lacks it. A successful TLS connection is not covered | [`internal/federation`](../../internal/federation/federation_test.go), in every run |
| Microsoft Edge (Chromium) | passkeys through the browser's own WebAuthn implementation, with a virtual authenticator | [`TestConsole`](../../cmd/wardreeve/console_test.go), in every run |
| `jose`, PyJWT, Nimbus JOSE+JWT | check the tokens of Wardreeve in the client libraries | [`TestExamples`](../../cmd/wardreeve/sdk_test.go), in every run |

Never tried: Microsoft Entra ID, Okta, Google, GitHub, Active Directory, hardware security keys and a SCIM client of another vendor. The code follows their documentation; expect to adjust settings, and say so in an issue.

`WARDREEVE_TEST_KEYCLOAK=<directory of the unpacked distribution> go test ./cmd/wardreeve -run TestKeycloak -v` runs it. It needs Java.

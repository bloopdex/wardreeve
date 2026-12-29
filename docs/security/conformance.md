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

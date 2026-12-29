# R3 - Standards and security guidance for a solo-built self-hosted IAM platform

Access date for every source: 2026-12-29. Phase 0 research only.

**How to read this.** Tables and bullets are DOCUMENTED FACT (read from the linked source) unless marked **[INTERPRETATION]**. **UNVERIFIED** = could not be confirmed. RFC status comes from the RFC index (https://www.rfc-editor.org/rfc-index.txt); draft status from Datatracker `doc.json` (`https://datatracker.ietf.org/doc/<name>/`). CVE lists were pulled from OSV.dev (`https://osv.dev/vulnerability/<id>`), which mirrors GitHub advisories (`https://github.com/advisories/<GHSA>`). I read the full advisory text only where the text goes beyond the title; other rows rest on the advisory title.

---

## 0. What changed recently (easy to get wrong from memory)

| Change | Date | Source |
|---|---|---|
| WebAuthn **Level 3 is a W3C Recommendation**; Level 4 First Public Working Draft | 25 Aug 2026 / 15 Sep 2026 | https://www.w3.org/TR/webauthn-3/ ; https://www.w3.org/TR/webauthn/ |
| **RFC 10017** OAuth 2.0 for Browser-Based Applications (BCP) | Aug 2026 | https://www.rfc-editor.org/rfc/rfc10017 |
| **RFC 10027** Cross-Device Flows security BCP (BCP 247), covers device grant and CIBA | Aug 2026 | https://www.rfc-editor.org/rfc/rfc10027 |
| **RFC 10070** updates RFC 7521/7522/7523/9126: `private_key_jwt` audience must be the issuer only | Nov 2026 | https://www.rfc-editor.org/rfc/rfc10070 |
| **RFC 10092** Identity and Authorization Chaining Across Domains | Dec 2026 | https://www.rfc-editor.org/rfc/rfc10092 |
| **RFC 9964** ML-DSA for JOSE/COSE | May 2026 | https://www.rfc-editor.org/rfc/rfc9964 |
| **RFC 9864** fully-specified JOSE algorithms (`Ed25519` instead of `EdDSA`) | Oct 2025 | https://www.rfc-editor.org/rfc/rfc9864 |
| **RFC 9865 / 9967** SCIM cursor pagination / SCIM events | Oct 2025 / May 2026 | https://www.rfc-editor.org/rfc/rfc9865 ; https://www.rfc-editor.org/rfc/rfc9967 |
| JWT BCP bis (obsoletes 8725) and "deprecate none and RSA1_5" both in the **RFC Editor queue** | Nov 2026 | https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc8725bis/ ; https://datatracker.ietf.org/doc/draft-ietf-jose-deprecate-none-rsa15/ |
| OpenID **Federation 1.0 final** 17 Feb 2026; **1.1** dated 5 May 2026 and listed as final | 2026 | https://openid.net/specs/openid-federation-1_0.html ; https://openid.net/specs/openid-federation-1_1.html ; https://openid.net/developers/specs/ |
| **AuthZEN Authorization API 1.0 final** | 11 Jan 2026 | https://openid.net/specs/authorization-api-1_0.html |
| OIDF open-source certification **waiver policy tightened** | 29 Oct 2026 | https://openid.net/certification/open-source-project-certification-policy/ |
| MCP spec **2026-07-28**: Client ID Metadata Documents preferred, Dynamic Client Registration deprecated | Jul 2026 | https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization |
| CRA vulnerability/incident **reporting live** 11 Sep 2026; Commission guidance in the OJ 17 Nov 2026 | 2026 | see section 10 |
| NIST IR 8547 (PQC transition) **final** | Oct 2026 | https://csrc.nist.gov/pubs/ir/8547/final |
| FIPS 140-2 certificates moved to the historical list | 22 Sep 2026 | https://csrc.nist.gov/projects/fips-140-3-transition-effort |

---

## 1. OAuth family

### 1.1 Status

| Spec | Status Dec 2026 | URL |
|---|---|---|
| OAuth 2.1 | **Still a draft**: -18, 11 Dec 2026, "I-D Exists" (not in IESG processing), expires 14 Jun 2027 | https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/ |
| RFC 6749 / 6750 | Proposed Standard, both updated by RFC 9700 | https://www.rfc-editor.org/rfc/rfc6749 ; https://www.rfc-editor.org/rfc/rfc6750 |
| RFC 9700 security BCP | BCP 240, Jan 2025 | https://www.rfc-editor.org/rfc/rfc9700 |
| Update to RFC 9700 | draft -03, 6 Jul 2026: audience injection, cross-toolkit account takeover | https://datatracker.ietf.org/doc/draft-ietf-oauth-security-topics-update/ |
| 7636, 8414, 9207, 9126, 9101, 9449, 8705, 8693, 8628, 7009, 7662, 9068, 7523, 8707, 9396, 9470, 7591 | All Proposed Standard | https://www.rfc-editor.org/rfc-index.txt |
| 7592 (DCR management) | **Experimental** | https://www.rfc-editor.org/rfc/rfc7592 |
| 8252 native apps | BCP 212 | https://www.rfc-editor.org/rfc/rfc8252 |
| 9728 Protected Resource Metadata | Proposed Standard, Apr 2025 | https://www.rfc-editor.org/rfc/rfc9728 |
| ID-JAG (Identity Assertion JWT Authorization Grant, "Cross-App Access") | WG draft -06, 31 Oct 2026 | https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/ |
| Attestation-based client auth | WG draft -12, 18 Oct 2026 | https://datatracker.ietf.org/doc/draft-ietf-oauth-attestation-based-client-auth/ |
| Client ID Metadata Document (CIMD) | WG draft -03, 2 Nov 2026 | https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/ |
| Transaction Tokens / First-Party Apps / SPIFFE client auth / RT expiration | drafts -11 / -04 / -03 / -03 | https://datatracker.ietf.org/wg/oauth/documents/ |
| Actor Profile for Delegation; AS metadata `dpop_required` | drafts -00, both 18 Dec 2026 | same |
| Token Status List | RFC Editor queue, 24 Dec 2026 | https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/ |
| FAPI 2.0 Security Profile / Message Signing | Final 22 Feb 2025 / 25 Sep 2025 | https://openid.net/specs/fapi-security-profile-2_0-final.html ; https://openid.net/specs/fapi-message-signing-2_0-final.html |

### 1.2 What OAuth 2.1 removes (draft -18, section 10)
PKCE by default, `plain` method removed; exact redirect matching; implicit and ROPC omitted; no bearer tokens in query strings; public-client refresh tokens sender-constrained or one-time-use; `redirect_uri` dropped from the token request (but an AS serving 2.0 clients MUST still accept and enforce it, 10.2). Section 2.4: clients and AS MUST follow RFC 10070 for `aud`. Section 4.1.2.1: AS MUST reject a public client without `code_challenge`. Section 4.1.3: on code reuse MUST deny and SHOULD revoke issued tokens.
https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-18.txt

**[INTERPRETATION]** Build to "RFC 6749 + RFC 9700 + RFC 10017 + RFC 10070". That is the published equivalent. Say "aligned with the OAuth 2.1 draft", not "OAuth 2.1 compliant".

### 1.3 Requirements binding the authorization server

**RFC 9700** (https://www.rfc-editor.org/rfc/rfc9700)
- 2.1 / 4.1.3: exact string match of redirect URIs; only exception is the port on localhost URIs of native apps.
- 2.1 / 4.11: MUST NOT be an open redirector; 4.11.2 authenticate the user before redirecting.
- 2.1.1: MUST support PKCE, MUST enforce the verifier, MUST make support detectable. 2.1.1 and 4.8.2: reject a `code_verifier` if no `code_challenge` was sent (downgrade).
- 2.1.2: implicit SHOULD NOT be used. 2.4: **ROPC MUST NOT be used**. RFC 10017 7.2 is stricter on implicit: the AS **MUST NOT** issue access tokens in the authorization response.
- 2.2.2 / 4.14.2: public-client refresh tokens MUST be sender-constrained or rotated. On replay of an invalidated token, revoke the active one. RTs MUST be bound to consented scope and resource servers and SHOULD expire on inactivity. AS MAY revoke on password change or logout.
- 2.3: access tokens SHOULD be audience-restricted. 2.5: asymmetric client authentication RECOMMENDED. 2.6: metadata RECOMMENDED; **no CORS at the authorization endpoint**; no `http` redirect URIs except loopback.
- 4.12: never HTTP 307 after a credential POST; use 303. 4.13: the reverse proxy MUST sanitise security-relevant inbound headers. 2.6 and 4.15.1: the AS SHOULD NOT let clients influence `client_id` or other claims in ways that could be confused with a user. 4.16: MUST prevent clickjacking; SHOULD use CSP.

| Spec | Clause binding the AS | URL |
|---|---|---|
| RFC 6749 | 10.10 guess probability MUST be <= 2^-128, SHOULD be <= 2^-160; 4.1.2 code lifetime max 10 min RECOMMENDED | https://www.rfc-editor.org/rfc/rfc6749 |
| RFC 7636 | 4.2 S256 mandatory to implement on the server; 4.4 bind challenge and method to the code; 7.2 `plain` SHOULD NOT be used | https://www.rfc-editor.org/rfc/rfc7636 |
| RFC 8252 | 7 offer 3 redirect options; 7.3 any port for loopback IP; 8.4 native = public client; 8.5 shipped secrets are not proof of identity | https://www.rfc-editor.org/rfc/rfc8252 |
| RFC 8414 | 3 well-known segment inserted between host and path; 3.3 `issuer` MUST be identical to the one used for lookup | https://www.rfc-editor.org/rfc/rfc8414 |
| RFC 9207 | 2 `iss` in all authorization responses **including errors**; 2.3 advertise `authorization_response_iss_parameter_supported` | https://www.rfc-editor.org/rfc/rfc9207 |
| RFC 9126 PAR | 2.1 authenticate the client and validate as a normal request; 2.2 unguessable `request_uri`; 4 SHOULD be one-time; expired MUST be rejected | https://www.rfc-editor.org/rfc/rfc9126 |
| RFC 9101 JAR | 5 / 6.3 use only parameters inside the Request Object; 6.2 verify with a client key and allowed `alg`; 5.2 fetching a `request_uri` = SSRF surface | https://www.rfc-editor.org/rfc/rfc9101 |
| RFC 9449 DPoP | 5 `token_type` DPoP; public-client RT MUST be bound to the key; 5.2 `dpop_bound_access_tokens` enforcement; 8 optional nonce; 10 `dpop_jkt`; 10.1 PAR+DPoP needs both mechanisms | https://www.rfc-editor.org/rfc/rfc9449 |
| RFC 8705 mTLS | 2 `client_id` always sent; 2.1.2 exactly one certificate subject field; 5 endpoint aliases; 7.4 limit trusted CAs | https://www.rfc-editor.org/rfc/rfc8705 |
| RFC 8693 | 2.1 validate `subject_token` and `actor_token` per type; 2.2.2 `invalid_target`; 1.1 delegation (`act`) differs from impersonation; validity rules are **left out of scope** | https://www.rfc-editor.org/rfc/rfc8693 |
| RFC 8628 | 3.3 user-interaction sequence; 5.4 remote phishing: tell the user a device is being authorised and confirm it is theirs | https://www.rfc-editor.org/rfc/rfc8628 |
| RFC 10027 | 2 risk assessment MUST be done before offering cross-device flows; MUST choose mitigations from 6.1; SHOULD include proximity | https://www.rfc-editor.org/rfc/rfc10027 |
| RFC 7009 / 7662 | 7009 2.1 extend search if the hint is wrong; 7662 2.1/4 endpoint MUST require authorization; inactive, unknown and not-allowed all return only `active:false` | https://www.rfc-editor.org/rfc/rfc7009 ; https://www.rfc-editor.org/rfc/rfc7662 |
| RFC 9068 | 2.1 `typ: at+jwt`, never `none`; 3 default `aud` when no `resource`; 3 MUST NOT issue if ambiguous; 5 `sub` collision | https://www.rfc-editor.org/rfc/rfc9068 |
| RFC 7523 + **RFC 10070** | 10070 section 4: client-auth `aud` MUST be the AS issuer as **sole** value; token-endpoint URL MUST NOT be used; AS MUST reject others; SHOULD type as `client-authentication+jwt`, but servers should not reject untyped ones. Section 3: SAML client authentication MUST NOT be used in new applications | https://www.rfc-editor.org/rfc/rfc10070 |
| RFC 8707 | 2 `resource` is an absolute URI without fragment | https://www.rfc-editor.org/rfc/rfc8707 |
| RFC 9396 RAR | 7 return the granted `authorization_details` | https://www.rfc-editor.org/rfc/rfc9396 |
| RFC 9470 | 5 honour `acr_values` / `max_age`; put `acr` and `auth_time` in the token for the RS | https://www.rfc-editor.org/rfc/rfc9470 |
| RFC 7591 | 5 all client metadata is self-asserted (logo/name impersonation); 2 ignore unknown metadata | https://www.rfc-editor.org/rfc/rfc7591 |
| RFC 10017 | 6.3.2.1 enforce PKCE; 6.3.2.3 SHOULD tie RT lifetime to the login session; 6.3.3.1 no shared-secret authentication for SPAs; 6.3.3.4 CORS on the token endpoint | https://www.rfc-editor.org/rfc/rfc10017 |

**Audience injection interop trap.** RFC 10070 bans the token-endpoint URL as client-assertion `aud`. Microsoft Entra's documentation still specifies `aud = https://login.microsoftonline.com/{tenantId}/oauth2/v2.0/token` (https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials). **[INTERPRETATION]** As an AS, accept only the issuer. As an RP to Entra, make `aud` a per-connection setting and use a **separate key pair per upstream IdP** (mitigation 1 in draft-ietf-oauth-security-topics-update-03 section 2.1.2.3).

### 1.4 FAPI 2.0 Security Profile
https://openid.net/specs/fapi-security-profile-2_0-final.html
- 5.3.2.1: confidential clients only; sender-constrained tokens only (mTLS or DPoP); mTLS or `private_key_jwt`; accept only its issuer string as `aud`; reject ROPC; **shall not use refresh token rotation except in extraordinary circumstances**; tolerate `iat`/`nbf` 0-10 s in the future, reject > 60 s.
- 5.3.2.2: PAR required, PKCE S256, `iss` returned, **code lifetime max 60 s**, `request_uri` < 600 s, no 307.
- 5.4.1: RSA >= 2048 bits; >= 128 bits entropy for tokens and codes.
- **Tension:** rotation is one of the two permitted options for public clients (RFC 9700) but prohibited for FAPI clients. Rotation must be a per-client policy, not a global constant.

### 1.5 AI agents: MCP and ID-JAG
MCP authorization, 2026-07-28 (https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization):
- AS MUST implement OAuth 2.1; MUST offer RFC 8414 or OIDC discovery; if using OIDC discovery MUST publish `code_challenge_methods_supported` (clients refuse to proceed otherwise).
- AS and clients SHOULD support **CIMD**; DCR is "deprecated and retained for backwards compatibility".
- Clients MUST send `resource` (RFC 8707) in both requests, whether or not the AS supports it. MCP servers MUST implement RFC 9728 and validate audience.
- `iss` in responses is SHOULD now; the spec expects it to become MUST.
- Official extension "Enterprise-Managed Authorization" uses ID-JAG: IdP does token exchange, then a jwt-bearer grant at the MCP AS (https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization).

CIMD duties (draft -03, https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.txt): `client_id` in the document must equal the URL by simple string comparison (4); no shared secrets (4.1); no redirect following (6); MUST NOT fetch special-use IP addresses (10.7).
ID-JAG duties (draft -06, https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-06.txt): `typ` `oauth-id-jag+jwt` (3.1); IdP MUST authenticate the client and check the ID Token audience equals that client (4.3.3); multi-tenant issuer MUST include `tenant` and receivers key on `iss + tenant + sub` (6.1, 6.3).

**[INTERPRETATION]** MCP is the strongest *new* demand signal in the standards. It costs little if the core already has RFC 8707, RFC 9207 and discovery: the addition is CIMD fetch with a hardened SSRF-safe HTTP client. ID-JAG issuing is a natural second-release differentiator, still a moving draft (-06).

---

## 2. OpenID Connect

### 2.1 Status

| Spec | Status | URL |
|---|---|---|
| Core, Discovery, Dynamic Registration | Final, errata set 2 (15 Dec 2023); also ISO/IEC 26131-26133:2024 | https://openid.net/specs/openid-connect-core-1_0.html ; https://openid.net/developers/specs/ |
| RP-Initiated Logout | Final, 12 Sep 2022 | https://openid.net/specs/openid-connect-rpinitiated-1_0.html |
| Back-Channel Logout | Final, errata 15 Dec 2023 | https://openid.net/specs/openid-connect-backchannel-1_0.html |
| Front-Channel Logout | Final 12 Sep 2022; section 4.1 warns about user agents blocking third-party content | https://openid.net/specs/openid-connect-frontchannel-1_0.html |
| Shared Signals Framework, CAEP, RISC 1.0 | Final (SSF and CAEP dated 29 Aug 2025) | https://openid.net/specs/openid-sharedsignals-framework-1_0.html ; https://openid.net/specs/openid-caep-1_0-final.html |
| CAEP Interoperability Profile | dated 21 Jul 2026; listed under Implementer's Drafts | https://openid.net/specs/openid-caep-interoperability-profile-1_0.html |

### 2.2 OP obligations
- Core 15.1, all OPs MUST: RS256 signing (unless code-flow-only with `none`), `prompt` (`none`, `login`), `auth_time`, `max_age`, `acr_values`; `display`, `ui_locales`, `claims_locales` must not error.
- Core 15.2: only *dynamic* OPs must support `id_token`, `id_token token`, DCR and `request_uri`. **A code-only OP with admin-registered clients avoids all of these.**
- Core 5.7: only `iss + sub` identifies a user. `email`, `phone_number`, `preferred_username`, `name` **MUST NOT** be used as unique identifiers. `sub` is never reassigned and <= 255 ASCII characters (section 2).
- Core 3.1.2.3: CSRF and clickjacking protection. 3.1.2.4: obtain an authorization decision (consent or policy) before release.
- RP-initiated logout: GET and POST; validate `id_token_hint`; with no valid hint MUST ask the user (2); no redirect after errors (4).
- Back-channel: logout token has `events`, `sub` and/or `sid`, and MUST NOT contain `nonce` (2.4); SHOULD revoke refresh tokens issued without `offline_access` (2.7). Requires remembering which RPs are in each session (2.3).

### 2.3 Certification
- Test suite is free to anyone (https://openid.net/certification/), Java + MongoDB, prebuilt Docker images, image version pinnable by `IMAGE_TAG` (https://gitlab.com/openid/conformance-suite/-/wikis/Developers/Build-&-Run). The repository has `scripts/run-test-plan.py` and per-suite expected-failure JSON files, i.e. unattended CI use is how the project itself works (https://gitlab.com/openid/conformance-suite/-/tree/master/.gitlab-ci). Latest release v5.3.6, 22 Dec 2026, **contains a security fix for people running their own instance**. Releases are monthly.
- Profiles for OPs: Basic, Implicit, Hybrid, Config, Dynamic, Form Post, 3rd-party-initiated login, plus logout profiles (https://openid.net/certification/connect_op_testing/). Suites also exist for FAPI 2, FAPI-CIBA, SSF, Federation, AuthZEN, OID4VCI/VP (https://openid.net/certification/how-to-certify-your-implementation/).
- It is **self**-certification of one deployment/version; it does not expire (https://openid.net/certification/what-is-self-certification-faq/).
- Fees: OIDC **USD 700 member / 3,500 non-member** per new deployment, all profiles in a calendar year; FAPI 1,000 / 5,000 (https://openid.net/certification/fees/).
- **Open-source waiver (policy updated 29 Oct 2026):** applicant must be an OIDF member; must assert that **no primary maintainer is compensated** for the project; one waiver per project per year with all profiles of a spec submitted at once; further requests in the year cost USD 100 (https://openid.net/certification/open-source-project-certification-policy/). Individual membership is listed at USD 50 (https://openid.net/foundation/benefits-members/).
- **[INTERPRETATION]** Solo cost is about USD 50/year while unpaid, or about USD 750 once the project pays its maintainer. Run Basic OP + Config OP + RP-initiated + Back-channel plans nightly in CI from the first protocol milestone; certify at release. The suite proves conformance, not security.

### 2.4 OIDC CVE-class pitfalls seen in peers
Code not bound to client (Zitadel CVE-2026-55672); redirect matching by wildcard or path traversal (Keycloak CVE-2026-3872, -7504, CVE-2024-1132), XSS through case-insensitive URI validation (Keycloak CVE-2026-9086); PKCE downgrade (authentik CVE-2024-23647) and `plain`/`none` defaults (better-auth CVE-2026-67336); non-atomic code or refresh redemption (better-auth CVE-2026-53518, -53517; Keycloak CVE-2026-1035); RT accepted without client authentication (better-auth CVE-2026-53512); tokens for disabled users or via disabled IdPs (Keycloak CVE-2025-14559, CVE-2026-3009, CVE-2026-1486; authentik CVE-2025-64521); Host / X-Forwarded-* trust in reset links (Zitadel CVE-2023-49097, CVE-2025-48936). Links in section 13.

---

## 3. WebAuthn, FIDO2, passkeys

- WebAuthn L3 = Recommendation, 25 Aug 2026 (https://www.w3.org/TR/webauthn-3/). L4 is only an FPWD.
- CTAP 2.3 Proposed Standard, 26 Feb 2026; a 2.3.1 working draft exists (https://fidoalliance.org/specifications/download/). CTAP binds authenticators and clients, **not** the server.
- RP duties (WebAuthn L3 sections 7.1, 7.2): verify `type`, challenge, `origin`, `topOrigin`/cross-origin expectation, `rpIdHash`, UP, UV when required, `alg` in the offered list; credentialId <= 1023 bytes and not already registered to any user; in usernameless login the `userHandle` MUST map to the credential's owner. User handle <= 64 bytes and MUST NOT contain PII (14.6.1). Signature counters are a clone signal only and are legitimately always zero on some authenticators (6.1.1). Attestation defaults to `none`.
- NIST SP 800-63B-4 on synced passkeys (App. B, https://pages.nist.gov/800-63-4/sp800-63b/syncable/): usable up to **AAL2**; "syncing violates the non-exportability requirements of AAL3". Verifiers SHALL request UV as at least preferred and **SHALL inspect the UV flag**. BS flag MAY drive policy, but SHOULD NOT condition public-facing acceptance. Missing attestation SHOULD NOT block public-facing use.
- Phishing resistance (63B 3.2.5): OTP and out-of-band codes SHALL NOT be considered phishing-resistant.
- **[INTERPRETATION]** Store per credential: BE, BS, UV at registration, transports, AAGUID, sign count, and derive `amr`/`acr` from the *assertion's* flags. Defer attestation verification and FIDO MDS; device-bound AAL3 is a niche that also requires FIPS 140 validated modules. RP ID is a permanent decision: changing the auth domain orphans every passkey, so multi-tenant custom domains must be settled before the first enrolment.

---

## 4. NIST

### 4.1 SP 800-63-4 (final, July 2025: https://csrc.nist.gov/pubs/sp/800/63/4/final)

**Passwords, 63B 3.1.1** (https://pages.nist.gov/800-63-4/sp800-63b/authenticators/)
- **SHALL be >= 15 characters when used as single factor**; >= 8 only as part of MFA. SHOULD allow at least 64. Unicode code point = one character; NFC normalisation SHOULD be applied.
- SHALL NOT impose composition rules, periodic change, hints or security questions. SHALL force a change on evidence of compromise. SHALL verify the whole password (no truncation). SHALL allow password managers and autofill.
- SHALL check the entire password against a blocklist of common, expected or compromised values, and give the reason on rejection.
- Salted, suitable password-hashing scheme with cost factor; store the scheme and cost. SHOULD add a keyed hash with a secret stored separately (pepper).

**Throttling, 63B 3.2.2**: SHALL limit consecutive failures per authenticator per account to **no more than 100**, then disable that authenticator. MAY use bot checks, delays increasing from 30 s up to 1 hour, and risk signals so attackers cannot lock users out. Generating a new OTP SHALL NOT reset the count (3.1.3).

**AALs, 63B section 2** (https://pages.nist.gov/800-63-4/sp800-63b/aal/)

| | AAL1 | AAL2 | AAL3 |
|---|---|---|---|
| Factors | single or multi | MFA | MFA, non-exportable hardware-protected key |
| Phishing resistance | - | **SHALL offer at least one option** | SHALL |
| Overall timeout | SHOULD <= 30 days | SHOULD <= 24 h | SHALL <= 12 h |
| Inactivity | optional | SHOULD <= 1 h | SHOULD <= 15 min |
| Synced passkey | yes | yes | **no** |

**OTP / email / look-up codes:** an OTP SHALL be accepted only once (3.1.4). **Email SHALL NOT be used for out-of-band authentication** (3.1.3); the text exempts address-validation and recovery codes. SMS/voice is "restricted". Push SHOULD be rate-limited.

**Recovery, 63B 4.2** (https://pages.nist.gov/800-63-4/sp800-63b/events/): saved recovery code >= 64 random bits, stored hashed, throttled. Issued codes >= 6 digits; valid <= 10 min by SMS/voice, <= 24 h by email. **AAL2 accounts need two recovery codes from different methods, or one code plus a bound single-factor authenticator, or repeated proofing.** Every recovery SHALL notify (4.2, 4.6). SHALL support at least two notification addresses. Binding a new authenticator requires authentication at the account's highest available AAL (4.1.2).

**Sessions, 63B 5.1** (https://pages.nist.gov/800-63-4/sp800-63b/session/): secret issued after authentication; cookies SHALL be Secure and minimally scoped, SHOULD be HttpOnly, `__Host-`, Path=/, SameSite Lax or Strict, opaque; SHOULD NOT be in local storage; timeouts enforced server-side; a session never has a higher AAL than its authentication event; an access token is not proof of user presence.

**Federation, 63C** (https://pages.nist.gov/800-63-4/sp800-63c.html): FAL1 signed, audience-restricted, replay-protected. FAL2 adds: single-RP audience, injection protection, RP-initiated, pre-established trust agreement, **no plaintext personal data in the federated identifier**. FAL3 adds holder-of-key or bound authenticator. A proxy SHALL report the lowest FAL along the path. Linking (3.8.1) SHALL require an authenticated session with the existing account.

**[INTERPRETATION]** NIST binds US federal agencies only; it is still the best default. Two product consequences: (1) password-only login should default to 15 characters, (2) magic links and email OTP are a *convenience* method, outside any AAL claim: label them honestly and never let them satisfy an MFA policy.

### 4.2 Other NIST
- SP 800-162 ABAC, Jan 2014, updated 2 Aug 2019: PEP/PDP/PIP/PAP split; 3.3.1 stale cached attributes are less secure than refreshed ones (https://csrc.nist.gov/pubs/sp/800/162/upd2/final).
- SP 800-207 Zero Trust, Aug 2020: section 2.1 tenets, per-session access, dynamic policy; section 3 policy engine/administrator/PEP (https://csrc.nist.gov/pubs/sp/800/207/final).
- SP 800-57 Part 1 Rev 5, May 2020, 5.3.6: private **signature key max about 1-3 years**; symmetric data-encryption key originator use up to 2 years, recipient use up to 3 more years (https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf). Rev 6 is an initial public draft of 5 Dec 2025 (https://csrc.nist.gov/pubs/sp/800/57/pt1/r6/ipd).
- **[INTERPRETATION]** Those are ceilings. The US Cyber Safety Review Board suggests frequent (e.g. monthly) automated rotation for token-signing keys (section 13, key compromise). Default 30-90 days, automated.

---

## 5. Password hashing, OTP, links, lockout

**OWASP** (https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html): Argon2id minimums, stated as equal in strength: 46 MiB/t1/p1; **19 MiB/t2/p1**; 12/t3; 9/t4; 7/t5. Else scrypt N=2^17, r=8, p=1. bcrypt **legacy only**, cost >= 10, **72-byte input limit**; pre-hashing with a bare SHA is "dangerous" (shucking, NUL bytes). FIPS: PBKDF2-HMAC-SHA-256 at **600,000** iterations.
**RFC 9106 section 4** (https://www.rfc-editor.org/rfc/rfc9106): first choice t=1, p=4, **2 GiB**; second choice t=3, p=4, **64 MiB**; 16-byte salt, 32-byte tag.
**bcrypt incident:** Okta AD/LDAP delegated authentication, Oct 2024: bcrypt over `userId+username+password` made cache keys ignore the password when the username was >= 52 characters (https://trust.okta.com/security-advisories/okta-ad-ldap-delegated-authentication-username/).
**FIPS:** NIST decided to revise SP 800-132 (planning note 11 May 2023; https://csrc.nist.gov/pubs/sp/800/132/final). Whether the revision will approve a memory-hard function: UNVERIFIED. Today OWASP treats PBKDF2 as the FIPS option.
**[INTERPRETATION]** Default Argon2id 64 MiB/t3 if the box allows, floor 19 MiB/t2/p1; PHC strings with rehash-on-login. **Bound concurrent hashes with a semaphore**: 50 parallel logins at 64 MiB is 3.2 GiB, an unauthenticated memory DoS. Import foreign hashes, upgrade at login.

**TOTP RFC 6238** (https://www.rfc-editor.org/rfc/rfc6238): 5.2 verifier **MUST NOT accept a second use** of a validated OTP; 30 s step recommended; 5.1 keys should be stored encrypted; unique key per prover (R5). RFC 4226 R6: secret >= 128 bits, 160 recommended. Persist the last accepted time step per device and update it atomically.
**Reset and magic links** (https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html): single use, expiring, no reliance on the Host header, uniform response and timing, no account lockout from reset abuse, `no-referrer`.
**Lockout** (https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html, Account Lockout): count per account, not per IP; exponential delay; avoid DoS by lockout. Real cases: Keycloak CVE-2024-1722 (DoS via lockout), Zitadel CVE-2023-47111 (race in lockout), Authelia CVE-2025-24806 (separate counters for username and email), better-auth CVE-2026-45364 (IPv6 rotation), CVE-2026-110861 (concurrent requests exceed limits).

---

## 6. SAML 2.0

**Status:** OASIS Security Services TC was **closed 8 July 2023** (https://www.oasis-open.org/committees/tc_home.php?wg_abbrev=security). XML Signature 1.1 is a W3C Recommendation of 2013 (https://www.w3.org/TR/xmldsig-core1/). The standard is stable but nobody is hardening it. RFC 10070 section 3 deprecates SAML for OAuth client authentication.

**Root cause:** the verifier checks one node, the application reads another (signature wrapping, XSW), made worse by two parsers, canonicalisation errors, or namespace/DOCTYPE tricks. OWASP rules: validate against a local schema, use a pinned key and ignore KeyInfo, absolute XPath only, check InResponseTo/Recipient/Audience/times (https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html). "The Fragile Lock" shows full bypass in the Ruby and PHP ecosystems via attribute pollution, namespace confusion and void canonicalisation (https://portswigger.net/research/the-fragile-lock). GitHub on the parser differential: https://github.blog/security/sign-in-as-anyone-bypassing-saml-sso-authentication-with-parser-differentials/

**Library CVEs 2024-2026** (source: `https://github.com/advisories/<GHSA>`)

| Library | Language | Advisories |
|---|---|---|
| ruby-saml | Ruby | CVE-2024-45409 crit (GHSA-jw9c-mfg7-9rx2), CVE-2025-25291 / -25292 crit (GHSA-4vc4-m8qh-g8jm, GHSA-754f-8gm6-c4r2), CVE-2025-66567 / -66568 crit (GHSA-9v8j-x534-2fx3, GHSA-x4h9-gwv3-r4m4). -66567 is again a namespace parser differential |
| samlify | Node | CVE-2025-47949 crit XSW (GHSA-r683-v43c-6xqv), CVE-2026-46490 high, XML injection on the **IdP** side (GHSA-34r5-q4jw-r36m) |
| xml-crypto | Node | CVE-2024-32962, CVE-2025-29774, CVE-2025-29775, all crit (GHSA-2xp3-57p7-qf4v, GHSA-9p8x-f768-wp2g, GHSA-x3m8-899r-f7c3) |
| node-saml | Node | CVE-2025-54369, CVE-2025-54419 crit: assertion read from the unsigned document (GHSA-m837-g268-mmv7, GHSA-4mxg-3p6v-xgq3) |
| @xmldom/xmldom | Node | 20 advisories since Apr 2026, 17 rated high (https://osv.dev/list?q=%40xmldom%2Fxmldom) |
| goxmldsig / gosaml2 | Go | CVE-2026-33487 signature bypass via loop variable (GHSA-479m-364c-43vc); unsigned LogoutRequest accepted (GHSA-pcgw-qcv5-h8ch); two unauthenticated panics (GHSA-hwqm-qvj9-4jr2, CVE-2026-128073) |
| crewjam/saml | Go | none of its own since 2023 (CVE-2023-28119, CVE-2023-45683); v0.6.5 on 23 Dec 2026 |
| simplesamlphp/saml2, xmlseclibs, php-saml | PHP | CVE-2025-27773, CVE-2026-49283 cross-IdP bypass, **CVE-2026-110782 incomplete fix of it**, CVE-2025-66578, CVE-2026-32313, php-saml crit GHSA-5j8p-438x-rgg5 |
| OpenSAML C++ | C++ | CVE-2025-31335 forged signed messages (https://shibboleth.net/community/advisories/secadv_20250313.txt) |
| OpenSAML Java, pysaml2, python3-saml, python-xmlsec | Java/Python | No OSV entry since 2024. python3-saml's last release is **9 Oct 2023** (https://pypi.org/project/python3-saml/) |
| samael | Rust | No OSV entry at all. But **0.1.0 was published 21 Dec 2026**, a full rewrite dropping xmlsec1/libxml2/OpenSSL for a new pure-Rust XML-DSig stack (https://crates.io/crates/samael ; https://github.com/njaremko/samael/blob/master/CHANGELOG.md). Absence of CVEs is absence of scrutiny |
| IdPs' own SAML glue | - | authentik XSW CVE-2026-47201 (GHSA-c3m2-jqmq-pvp3); Casdoor: no audience, no time and no InResponseTo checks (CVE-2026-9093, -9096, -9098); Keycloak CVE-2024-8698, CVE-2026-2092, CVE-2026-2603; Zitadel XSS in `/saml-post` CVE-2026-29191 |

Exploited in the wild: Fortinet SAML signature bypass CVE-2025-59718 (KEV 16 Dec 2025) and PAN-OS SAML validation flaw CVE-2026-0342 (DoS/SSRF, KEV 10 Dec 2026) (https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
Peer behaviour: **Dex labels its SAML connector "unmaintained, likely vulnerable to authentication bypass vulnerabilities"** (https://dexidp.io/docs/connectors/saml/).

**Conclusion [INTERPRETATION]: defer SAML; when demanded, bridge it; do not put it in the core process.**
1. Release 1: OIDC upstream only. Entra, Okta and Google all offer OIDC, so inbound SAML is seldom technically required.
2. When a customer needs it: a separate, optional process (for example Ory Polis, formerly SAML Jackson, https://github.com/ory/polis; or Keycloak or authentik as an upstream) that turns SAML into OIDC. A bypass then compromises one connection, not the issuer and key store. The bridge is still a full authentication authority for its tenant, so restrict each connection to that tenant's domains.
3. The two roles carry different risk. **SP role** (consuming assertions) has the auth-bypass history. **IdP role** (issuing to legacy apps) mostly avoids XSW, needing only correct signing, escaping (samlify CVE-2026-46490), strict ACS allowlist, and careful AuthnRequest parsing. If SAML ever enters the core, start with the IdP role.
4. Never write your own XML-DSig.

---

## 7. LDAP/AD, Entra, SCIM, account linking

**LDAP/AD**
- RFC 4513 5.1.2: a simple bind with a DN and **empty password succeeds as unauthenticated**; clients SHOULD disallow empty passwords (https://www.rfc-editor.org/rfc/rfc4513). Reject before binding.
- Filter injection is current: Zitadel CVE-2026-44671 (GHSA-rxvx-hhpj-q6px). Username canonicalisation: Authelia CVE-2026-47203.
- New AD deployments on Windows Server 2025 require LDAP signing by default (https://learn.microsoft.com/en-us/windows-server/get-started/whats-new-windows-server-2025); older defaults were not changed (KB4520412, https://support.microsoft.com/en-us/servicing/os/windows/2020/02/2020-2023-and-2024-ldap-channel-binding-and-ldap-signing-requirements-for-windows-kb4520412). Support LDAPS/StartTLS with certificate validation only.
- **[INTERPRETATION]** LDAP bind sends the user's AD password through Aegis: every Aegis compromise becomes an AD compromise. Prefer Entra OIDC; LDAP second.

**Entra ID via OIDC**
- Key users by **`tid` + `oid`** (or `iss`+`sub`); never `email`, `preferred_username`, `unique_name` or `upn` for authorization (https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation). `xms_edov` signals a verified email domain (https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference).
- The `/common` metadata returns issuer template `https://login.microsoftonline.com/{tenantid}/v2.0`: substitute the *expected* tenant then compare exactly, and honour the per-key `issuer` (https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens). **[INTERPRETATION]** Configure single-tenant issuers per connection and refuse `/common` in release 1.

**Account linking attacks**
- **nOAuth:** attacker sets the email attribute in their own Entra tenant, app merges on email (https://www.descope.com/blog/post/noauth). Semperis found 9 of 104 tested apps vulnerable, disclosed June 2025 (https://www.semperis.com/blog/noauth-abuse-alert-full-account-takeover/).
- **Pre-hijacking:** 5 attack types, at least 35 of 75 popular services vulnerable (USENIX Security 2022, https://www.usenix.org/conference/usenixsecurity22/presentation/sudhodanan).
- In IAM products, 2026: Zitadel CVE-2026-56666 (IdP email verification not checked), CVE-2026-110801 (forged IdP callback pre-creates an account); better-auth CVE-2026-53516, CVE-2026-67327; Keycloak CVE-2026-9087.
- **Rule [INTERPRETATION]:** link only from an authenticated session (63C 3.8.1), re-authenticate first, notify; no silent email auto-link. If an admin wants it, permit it only for a connection authoritative for a DNS-verified domain. When an unverified local account's email is later proven by someone else, destroy its earlier credentials and sessions.

**SCIM 2.0**
- RFC 7643/7644 Proposed Standard, updated by 9865 and 9967. `id` issued by the server, stable, never reassigned (7643 3.1); `userName` unique; `password` never returned (7643 4.1.1). PUT mandatory; **PATCH atomic with rollback** (7644 3.5.2); filters with personal data in URLs are a disclosure risk (7.5.2) (https://www.rfc-editor.org/rfc/rfc7643 ; https://www.rfc-editor.org/rfc/rfc7644).
- **Grafana CVE-2025-41115, CVSS 10.0:** numeric SCIM `externalId` overrode internal user IDs (https://nvd.nist.gov/vuln/detail/CVE-2025-41115). Never let `externalId` reach the internal key. Casdoor SCIM endpoint lacked authorization (CVE-2025-4210).
- **[INTERPRETATION]** SCIM without session/token revocation is not deprovisioning: `active:false` must kill sessions, refresh tokens, API keys and pending invitations in the same transaction. Token must be tenant-scoped and unable to grant platform roles.

---

## 8. Workload identity

- SPIFFE/SPIRE: CNCF **Graduated** since 23 Aug 2022 (https://www.cncf.io/projects/spiffe/). SPIRE v1.17.0, 21 Dec 2026 (https://github.com/spiffe/spire/blob/main/CHANGELOG.md).
- JWT-SVID: `aud` and `exp` MUST be present and checked; one audience recommended; the `alg` list now includes ML-DSA from RFC 9964 (https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md).
- WIMSE: **no RFC yet**. Architecture -09 (17 Nov 2026), Workload Identity Practices -09 (3 Dec 2026), Workload Credentials -03, HTTP Signatures -09, mTLS -03, Workload Proof Token -02, and "AI Identity Management System" -01 (https://datatracker.ietf.org/wg/wimse/documents/).
- Practices -09: use separate tokens per audience, never reuse the platform token at an external STS (4.1, 4.3); no environment variables for credentials where alternatives exist (3.3, 5.1.4); evaluate context claims, e.g. branch (5.3); token lifetime not beyond workload lifetime (5.4) (https://www.ietf.org/archive/id/draft-ietf-wimse-workload-identity-practices-09.txt).
- **GitHub Actions OIDC changed:** repositories created after **15 July 2026** (and renamed/transferred ones) use an immutable subject, `repo:owner@ownerId/repo@repoId:...`; older ones keep the name-only format unless opted in; not on GHES. The stated reason is reuse of recycled names (https://docs.github.com/en/actions/reference/security/oidc). Trust policies must match IDs, not names.
- **[INTERPRETATION]** Release 1 workload identity = service accounts with `client_credentials` + `private_key_jwt` (RFC 7523/10070). Next, federated credentials: a trust record of exact `issuer` + exact `aud` + exact-match claims on immutable IDs, exchanged by RFC 7523 or RFC 8693. mTLS client auth later, because it conflicts with ordinary reverse proxies and header trust. Do not build a SPIFFE server; accept JWT-SVIDs as one more federated issuer.

---

## 9. JWT, keys, PQC, audit

**JWT BCP bis** (draft -10, RFC Editor queue, https://www.ietf.org/archive/id/draft-ietf-oauth-rfc8725bis-10.txt)
- 3.1 explicit algorithm allowlist; each key MUST be used with **exactly one algorithm**; `alg` compared case-sensitively. 3.2 `none` MUST NOT be generated or consumed unless explicitly requested. 3.8 keys must belong to the `iss`. 3.9 `aud` MUST when an issuer serves several recipients. 3.10 `kid` is attacker input (injection); `jku`/`x5u` SSRF: check resolved addresses. 3.11 explicit `typ`. 3.12 **mutually exclusive validation rules per JWT kind**. 3.13 PBES2 count cap, 3.14 reject non-compact input, 3.15 JWE decompression cap.
- Alg confusion is live: Keycloak **CVE-2026-11800** in the JWT authorization grant, Nov 2026 (GHSA-j97h-3f8r-mrjr). Rust `jsonwebtoken` **CVE-2026-25537**: a wrongly typed `exp`/`nbf` was treated as absent (GHSA-h395-gr6q-cpjc): require claims, do not only "validate if present".
- Token kinds needing distinct `typ`: ID token (no standard typ, so handle by exclusion), `at+jwt`, `logout+jwt`, `client-authentication+jwt`, `oauth-id-jag+jwt`, SETs.

**Rotation [INTERPRETATION]:** states `next -> active -> retired -> destroyed`. Publish `next` in JWKS for longer than the JWKS cache time before first signing; keep `retired` published for at least the maximum token lifetime + skew + cache time. Separate keys per purpose; per tenant if tenants have distinct issuers. Emergency path: rotate, revoke all, tell RPs to drop caches. Prefer ES256 plus RS256 (Core 15.1).

**KMS:** OWASP: DEK encrypts data, KEK encrypts DEK, stored separately; when they share a host the benefit is limited (https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html). Retire a KEK by re-wrapping DEKs (https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html). **[INTERPRETATION]** One interface (`wrap`, `unwrap`, optional `sign`); a file/env KEK by default with a documented limit; cloud KMS or PKCS#11 later. Bind tenant ID and record ID as AEAD associated data to stop ciphertext swapping. Back up the KEK separately and test restore.

**Post-quantum:** RFC 9964 registers ML-DSA-44/65/87, key type `AKP`, private key = 32-byte seed. Signature sizes 2420 / 3309 / 4627 bytes (section 5). Composite hybrids are still a draft (https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/). NIST IR 8547 final: RSA, ECDSA and EdDSA deprecated after 2030, disallowed after 2035 (https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf). **[INTERPRETATION]** Safe to defer: signatures on 5-minute tokens have no harvest-now-decrypt-later exposure. Need now: no hard-coded algorithm, multiple active keys, token columns/headers not assuming small JWTs (base64 ML-DSA-65 signature is about 4.4 kB and would strain cookies and 8 kB header limits).

**Audit integrity:** OWASP Logging: build in tamper detection; never log tokens, passwords or raw session IDs (https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html). SP 800-92 Rev 1 is still an initial public draft of Oct 2023 (https://csrc.nist.gov/pubs/sp/800/92/r1/ipd). SCITT gives a standard transparency model (RFC 9943, https://www.rfc-editor.org/rfc/rfc9943; RFC 10103, Dec 2026) but is oversized here. **[INTERPRETATION]** Append-only table with DB grants removing UPDATE/DELETE, per-tenant hash chain, periodic signed checkpoint exported off-host. A chain without an external anchor does not stop an admin who can recompute it. Say "tamper-evident", never "immutable".

---

## 10. Regulation (facts, not legal advice)

**CRA, Regulation (EU) 2024/2847** (http://publications.europa.eu/resource/celex/32024R2847 ; https://eur-lex.europa.eu/eli/reg/2024/2847/oj)
- Art. 71(2): applies 11 Dec 2027; **Art. 14 reporting from 11 Sep 2026**; Chapter IV from 11 Jun 2026. Art. 69(3): Art. 14 also covers in-scope products already on the market.
- **IAM is listed:** Annex III Class I "Identity management systems and privileged access management software and hardware". Implementing Regulation (EU) 2025/2392 defines this to include products providing authentication or authorisation, naming **single sign-on, federated identity management, OTP, authentication and MFA software** (http://publications.europa.eu/resource/celex/32025R2392).
- Art. 32(5): a FOSS manufacturer of an Annex III product may use the ordinary procedures in 32(1) (including internal control, module A) **if the technical documentation is public**. Art. 13(8): support period at least five years unless expected use is shorter.
- Reporting: early warning 24 h, notification 72 h, final report within 14 days of a fix (vulnerability) or one month after the 72 h notice (severe incident), via ENISA's Single Reporting Platform, live since 11 Sep 2026 (https://digital-strategy.ec.europa.eu/en/policies/cra-reporting ; https://portal.cra-srp.enisa.europa.eu/).
- **Commission guidance C/2026/6013, OJ 17 Nov 2026** (https://ec.europa.eu/newsroom/dae/redirection/document/131455):
  - Points 52-53: a paid edition is "placed on the market" and triggers manufacturer duties; the free community edition is a different product. If a **natural person** supplies it, it is **not in scope**; if a **legal person** does, steward duties apply to it.
  - Points 55-57: optional separate consulting or support does not by itself make it commercial; access or maintenance conditioned on payment does.
  - Points 58, 61: a natural person bundling technical assistance to recover costs, *including reasonable living expenses*, is not thereby commercial; donations unlikely to be.
  - Example 27: individual developer with voluntary donations has **no CRA obligations**.
- Steward (Art. 3, 24): legal persons only; security policy, cooperation, limited reporting. Exempt from administrative fines (Art. 64(10), as stated by https://digital-strategy.ec.europa.eu/en/policies/cra-open-source).
- When steward reporting starts: ENISA's page says "manufacturers and, *once applicable*, open-source software stewards" (https://www.enisa.europa.eu/topics/product-security/vulnerability-services/eu-incident-response-and-cyber-crisis-management/single-reporting-platform-srp). Art. 24 falls under the general 11 Dec 2027 date by my reading; exact date UNVERIFIED.
- **[INTERPRETATION]** Unpaid and personal: outside. The switch flips on *paid edition, gated updates or forming a company*, and IAM then lands in the stricter class. Cheap to do now anyway: SECURITY.md, private reporting, SBOM, signed releases, advisory process, stated support window. Take legal advice before selling. Pure SaaS treatment not analysed.
- Harmonised standards: standardisation request M/606 covers 41 standards; the page reports activity on 10 Nov 2026, detail not read (https://digital-strategy.ec.europa.eu/en/policies/cra-standardisation). Availability of a final IAM-specific standard: UNVERIFIED.

**GDPR, Regulation (EU) 2016/679** (https://eur-lex.europa.eu/eli/reg/2016/679/oj)
- Art. 17(1) erasure; 17(3)(b) exception for a legal obligation, 17(3)(e) for legal claims. **No blanket exemption for security logs.** Recital 49: network and information security is a legitimate interest, to the extent strictly necessary and proportionate. Recital 26: pseudonymised data is still personal data. Art. 5(1)(e): storage limitation.
- **[INTERPRETATION]** Audit rows carry an opaque subject ID; names, emails and IPs live in a separate erasable record or are encrypted under a per-subject key whose destruction removes readability. The hash chain covers ciphertext or the pseudonym, so erasure does not break it. Per-tenant retention setting. The *deployer* is normally the controller; Aegis must supply the tools. Whether key destruction fully satisfies Art. 17: UNVERIFIED (no EDPB text read).

---

## 11. (a) Prioritised security requirements for a first release

Selection and priority are **[INTERPRETATION]**; the clause is the documented basis.

### MUST - P0 (a miss = account or tenant takeover)

| # | Requirement | Source clause |
|---|---|---|
| M1 | Authorization code flow only. No implicit, hybrid access tokens or ROPC | RFC 9700 2.4; RFC 10017 7.2 |
| M2 | PKCE S256 required for every client; reject `plain` and verifier-without-challenge | RFC 9700 2.1.1, 4.8.2; RFC 7636 4.2 |
| M3 | Redirect URI exact string match; loopback port only exception; https only; reject `javascript:` etc. No wildcards | RFC 9700 2.1, 2.6, 4.1.3; RFC 8252 7.3, 8.4 |
| M4 | Codes: single use by **atomic** redemption, bound to client + redirect + challenge + tenant, <= 60 s; on reuse revoke descendants | RFC 6749 4.1.2-4.1.3; FAPI 2.0 5.3.2.2 |
| M5 | Refresh tokens: rotation with family revocation, atomic; or DPoP bound. Per-client policy, idle and absolute expiry | RFC 9700 2.2.2, 4.14.2 |
| M6 | All random tokens >= 128 bits (use 256), stored only as hashes | RFC 6749 10.10 |
| M7 | JWT: algorithm allowlist per key, one key one alg, distinct `typ`, required `iss`/`aud`/`exp`, exclusive rules per kind | RFC 8725bis 3.1, 3.8-3.12; RFC 9068 2.1, 4 |
| M8 | `private_key_jwt`: `aud` = issuer only, `jti` replay check, short `exp` | RFC 10070 4; RFC 7523 3 |
| M9 | `iss` in all authorization responses, validated `iss` when acting as RP | RFC 9207 2, 2.4; RFC 9700 2.1 |
| M10 | External identity key = connection + `iss` + `sub` (`tid`+`oid` for Entra). No email auto-link; linking needs an authenticated session | OIDC Core 5.7; SP 800-63C 3.8.1; Microsoft claims-validation |
| M11 | Tenant from server-verified context, enforced in DB (RLS or composite keys) with negative tests on every endpoint | OWASP Multi-Tenant Security, section 1; https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html |
| M12 | Argon2id >= 19 MiB/t2/p1, concurrency bounded, rehash on login | OWASP Password Storage; SP 800-63B 3.1.1.2 |
| M13 | Password: >= 15 sole factor, >= 8 with MFA, no composition or rotation, whole-password blocklist, >= 64 accepted | SP 800-63B 3.1.1 |
| M14 | Per-account + per-authenticator throttling with increasing delay, hard cap <= 100, covering password, OTP, recovery, device codes | SP 800-63B 3.2.2 |
| M15 | TOTP used once; secrets encrypted at rest | RFC 6238 5.1, 5.2 |
| M16 | WebAuthn: every section 7.1/7.2 check; UV flag inspected; `userHandle` ownership; single-use challenges | WebAuthn L3 7.1, 7.2; SP 800-63B App. B |
| M17 | **Adding or removing any authenticator requires a session at the account's highest AAL**; never on an identify-only session | SP 800-63B 4.1.2 |
| M18 | Recovery: hashed single-use codes, 24 h email max, two methods for MFA accounts, always notify, revoke sessions | SP 800-63B 4.2, 4.6 |
| M19 | Session: `__Host-`, Secure, HttpOnly, SameSite; new ID at login and step-up; server-side timeouts; assurance never upgraded silently | SP 800-63B 5.1, 5.2 |
| M20 | Disabled user/client/IdP/tenant checked at **every** issuance: code, refresh, exchange, introspection, federation callback | RFC 7662 4; section 2.4 CVEs |
| M21 | Login/consent: anti-framing CSP, CSRF token, 303 not 307, no CORS at `/authorize` | RFC 9700 2.6, 4.12, 4.16 |
| M22 | Public base URL from configuration, never from Host; X-Forwarded-* only from listed proxies | RFC 9700 4.13; OWASP Forgot Password |
| M23 | One SSRF-guarded HTTP client for JWKS, discovery, webhooks, logos, back-channel logout: resolve-and-check IP, no redirects, size and time caps | RFC 8725bis 3.10; CIMD draft 10.7 |
| M24 | Signing keys encrypted at rest under an external KEK, automated overlap rotation, tested emergency rotation; keys never in logs or dumps | SP 800-57 pt1 5.3.6; RFC 9700 2.6 |
| M25 | Introspection/revocation require authentication, and reveal only tokens for that caller | RFC 7662 2.1, 2.2, 4 |
| M26 | Admin roles cannot grant beyond themselves; platform admin separate from tenant admin; phishing-resistant MFA for admins | SP 800-63B 2.2; section 13 incidents |
| M27 | Security audit log: no secrets, tenant-scoped, tamper-evident | OWASP Logging |

### SHOULD - P1 (first release if possible, else immediately after)

| # | Requirement | Source |
|---|---|---|
| S1 | Discovery at both OIDC and RFC 8414 locations; publish `code_challenge_methods_supported` | RFC 8414 3; RFC 9700 2.1.1; MCP 2026-07-28 |
| S2 | RFC 8707 `resource` and one-audience `at+jwt` tokens, 5-15 min | RFC 9700 2.3; RFC 9068 3 |
| S3 | Asymmetric client authentication offered and recommended | RFC 9700 2.5 |
| S4 | RP-initiated + back-channel logout; revoke non-offline RTs | OIDC logout specs 2; BCL 2.7 |
| S5 | `acr`/`amr`/`auth_time`, `max_age`, step-up | RFC 9470 5; OIDC Core 15.1 |
| S6 | Offer a passkey option on every MFA policy | SP 800-63B 2.2 |
| S7 | DPoP (optional per client) | RFC 9700 2.2.1; RFC 9449 |
| S8 | OIDF conformance suite in CI | section 2.3 |
| S9 | Pepper (HMAC) held outside the DB | SP 800-63B 3.1.1.2 |
| S10 | SBOM, signed releases, SECURITY.md, pinned CI actions, trusted publishing | CRA Annex I direction; section 13 supply chain |
| S11 | Uniform responses/timing for login, reset, registration | OWASP Authentication |

---

## 12. (b) Safe to defer

Reasons are **[INTERPRETATION]**.

| Defer | Why it is safe |
|---|---|
| SAML (both roles) | Section 6: TC closed, continuing criticals; OIDC covers the main upstreams. Bridge on demand |
| Implicit, Hybrid, `form_post`, OIDC Session Management iframe, front-channel logout | Obsolete or broken by third-party-content blocking; only needed for extra certification profiles |
| Open Dynamic Client Registration (7591/7592) | MCP deprecates it for CIMD; 7592 is Experimental; anonymous writes and self-asserted branding are abuse surface |
| JAR `request_uri` by reference | SSRF; PAR gives most of the benefit |
| PAR, FAPI 2.0 profile, message signing, RAR | Regulated/open-banking demand. PAR is cheap, do it second. Keep the data model able to hold `authorization_details` |
| mTLS client auth / bound tokens | TLS termination and proxy-header trust make it hard to self-host safely; DPoP covers binding |
| Device grant | Active phishing (Storm-2372) and RFC 10027 risk-assessment duty. Ship when a CLI needs it, disabled per client by default |
| CIBA, OpenID Federation, OID4VC, SD-JWT | No fit to a self-hosted workforce/app IdP |
| Token exchange (general) | RFC 8693 leaves validity to the implementer; Zitadel, Casdoor and Dex all shipped holes in 2026. Start with narrowly configured workload federation |
| ID-JAG, transaction tokens, attestation client auth, SPIFFE client auth, WIMSE | Still drafts. ID-JAG is the one to watch |
| SSF/CAEP/RISC | Final, but needs receivers. Emit internal events with CAEP-like semantics so mapping is easy |
| SCIM server | Important for selling to organisations, not for a safe first release. Design immutable IDs now |
| LDAP/AD | Entra OIDC first |
| WebAuthn attestation/MDS, AAL3, FIPS mode | Needs validated modules; FIPS 140-2 certificates are now historical |
| PQC signatures | Section 9. Need agility only |
| HSM/PKCS#11 | Keep the interface |

**Not safe to defer** (expensive to retrofit): issuer-per-tenant decision, RP ID/domain decision, `iss+sub` identity keys, tenant ID in every key and constraint, per-purpose key records with `kid`/`alg`, hashed token storage, token families, pseudonymous audit subject.

---

## 13. (c) Attack catalogue

Advisory links: `https://github.com/advisories/<GHSA>`; `https://nvd.nist.gov/vuln/detail/<CVE>`. The defence column is **[INTERPRETATION]**.

| Class | Attack | Real case | Defence |
|---|---|---|---|
| **Authentication** | Passkey enrolled on an identify-only session | **Zitadel CVE-2026-110796** crit, 9 Dec 2026, login name alone sufficed (GHSA-45f2-5q3r-xgg6, also CVE-2026-105212) | M17 |
| | Reset flow completed without the email link | **Keycloak CVE-2026-18963** crit, Aug 2026 (GHSA-4gv3-mc9p-5wqc) | Server-side state machine; M18 |
| | MFA bypass by session reuse or early caching | Zitadel CVE-2026-85056 (GHSA-9993-rfwp-rhwf); better-auth CVE-2026-67337 (GHSA-xg6x-h9c9-2m83); Keycloak CVE-2025-3910 (GHSA-5jfq-x6xp-7rw2) | Pending session is a different type |
| | OTP brute force or lockout race | Zitadel CVE-2025-64102 (GHSA-xrw9-r35x-x878), CVE-2023-47111 (GHSA-7h8m-vrxx-vr4m) | M14, atomic counters |
| | bcrypt 72-byte truncation | Okta, Oct 2024 (https://trust.okta.com/security-advisories/okta-ad-ldap-delegated-authentication-username/) | M12 |
| | Help-desk/MFA-fatigue/SIM-swap; attacker adds an IdP with auto-linking | Scattered Spider, CISA AA23-320A (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a) | M10, M26, alert on new IdP |
| **OAuth/OIDC** | Redirect URI bypass | Keycloak CVE-2026-3872 `..;/` (GHSA-cjm2-j6cm-6p6m), CVE-2024-1132 (GHSA-72vp-xfrc-42xm) | M3 |
| | Code/RT not bound to client | Zitadel CVE-2026-55672 (GHSA-xqxv-4jc2-x56x) | M4 |
| | Concurrent redemption forks token family | better-auth CVE-2026-53517, -53518 (GHSA-392p-2q2v-4372, GHSA-7w99-5wm4-3g79) | One conditional UPDATE; M5 |
| | PKCE downgrade | authentik CVE-2024-23647 (GHSA-mrx3-gxjx-hjqj) | M2 |
| | Client-assertion audience injection | Research disclosed Jan 2025, now RFC 10070 | M8 |
| | Device-code phishing | Storm-2372, from Aug 2024 (https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/); better-auth consent page hid the client, CVE-2026-109346 (GHSA-q84f-53jg-9ppm) | Defer the grant |
| **Federation** | Email-claim takeover (nOAuth) | https://www.descope.com/blog/post/noauth ; Zitadel CVE-2026-56666 (GHSA-992q-9gwp-7r79) | M10 |
| | Pre-hijack via forged IdP callback | Zitadel CVE-2026-110801 crit (GHSA-738m-7888-jfv8, also CVE-2026-105215) | Signed server-held federation transaction |
| | SAML wrapping | authentik CVE-2026-47201 (GHSA-c3m2-jqmq-pvp3); Fortinet CVE-2025-59718 exploited | Section 6 |
| | Missing `aud`/`exp` checks on upstream JWT | Zitadel CVE-2026-55669, -56664, -56665 | M7 |
| | JWT alg confusion | Keycloak CVE-2026-11800 (GHSA-j97h-3f8r-mrjr) | M7 |
| | Disabled IdP still works | Keycloak CVE-2026-3009 (GHSA-m297-3jv9-m927) | M20 |
| **Session** | Session tokens stolen from support HAR files | **Okta 2023**: 134 customers' files accessed via a service account credential (https://sec.okta.com/articles/2023/11/unauthorized-access-oktas-support-case-management-system-root-cause/) | Redacted diagnostics; short admin sessions, re-auth on change |
| | Session fixation | Keycloak CVE-2026-7507 (GHSA-hf67-5vvq-fm3r); Zitadel CVE-2024-28197 (GHSA-mq4x-r2w3-j7mr) | M19 |
| | XSS on the auth origin | Zitadel CVE-2026-29191 crit (GHSA-pr34-2v5x-6qjq), CVE-2025-67495 | No tenant HTML/JS on the issuer origin; strict CSP |
| **Tenant escape** | Token accepted without checking its tenant | **Microsoft Entra CVE-2025-55241** CVSS 10: actor tokens usable in any tenant (https://dirkjanm.io/obtaining-global-admin-in-every-entra-id-tenant-with-actor-tokens/) | M7, M11 |
| | Cross-organisation token exchange | Casdoor CVE-2026-9094 crit (GHSA-c9w5-qp6m-m395) | M11 |
| | IDOR in org/admin API | Zitadel CVE-2025-64431 (GHSA-cpf4-pmr4-w6cx), CVE-2025-27507 crit (GHSA-f3gh-529w-v32x) | RLS as second line |
| | Recycled ID binds user to old tenant | Zitadel CVE-2026-55670 (GHSA-6x8v-2fq5-2229) | Server-made IDs, never reused |
| **Authorization** | Low-privileged user calls admin functions | Keycloak CVE-2024-3656 (GHSA-2cww-fgmg-4jqc); authentik CVE-2024-42490 crit (GHSA-qxqc-27pr-wgc8) | Deny by default; route-to-permission test |
| | Forged pagination token -> SQL injection | Ory Hydra/Kratos/Keto CVE-2026-33504, -33503, -33505 (GHSA-r9w3-57w2-gch2) | Parameterise; authenticate cursors |
| | SCIM `externalId` overrides user ID | Grafana CVE-2025-41115 CVSS 10 | Section 7 |
| **Policy engine** | Timeout yields *allow* | **OpenFGA CVE-2026-137181** high, 1 Dec 2026 (GHSA-637h-v79h-mvqf) | Errors and timeouts deny |
| | Cache-key collision | OpenFGA CVE-2026-34972, -48096, -33729; Ory Oathkeeper CVE-2026-33496 (GHSA-4mq7-pvjg-xp2r) | Structured keys with tenant + issuer + policy version; or no cache |
| | Path normalisation mismatch | Ory Oathkeeper CVE-2026-33494 crit (GHSA-p224-6x5r-fjpm) | Prefer action/resource checks over URL rules |
| | Injection into the policy query | OPA CVE-2025-46569 (GHSA-6m8w-jc87-6cr7) | Sidecar on localhost, input as data |
| **Delegation** | Token exchange widens scope/audience | Zitadel CVE-2026-56668 (GHSA-vrh8-c9cm-wh8v); Dex connector ACL skipped (GHSA-7qjx-gp9h-65qj) | Output = intersection of subject token, client policy and request |
| | Stolen third-party integration tokens | Salesloft Drift, Aug 2025 (https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift) | Short tokens, sender binding, bulk revoke per client |
| | Cross-toolkit OAuth takeover in agent platforms | draft-ietf-oauth-security-topics-update-03 2.2 | Bind flow to provider + tenant + session |
| **Key compromise** | Old signing key forges tokens | **Storm-0558 2023**: a 2016 consumer key, manual rotation stopped in 2021, SDKs did not separate consumer and enterprise keys (CSRB, https://www.cisa.gov/sites/default/files/2025-03/CSRBReviewOfTheSummer2023MEOIntrusion508.pdf). Microsoft **never proved how** the key was taken; its crash-dump theory was corrected (https://www.microsoft.com/en-us/msrc/blog/2023/09/results-of-major-technical-investigations-for-storm-0558-key-acquisition) | M24; keys tied to issuer; issue log to detect unissued tokens |
| | API returns stored client secrets | OneLogin CVE-2025-59363 | Hash; show once |
| **Supply chain** | Compromised CI action | tj-actions CVE-2025-30066, > 23,000 repositories (GHSA-mrrh-fwg8-r2c3) | Pin by commit SHA; least-privilege tokens |
| | Self-replicating npm worm | Shai-Hulud, > 500 packages, Sep 2025 (https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem) | Few dependencies, lockfile, install cooldown, no scripts |
| | Maintainer-trust backdoor | xz CVE-2024-3094 | Reproducible builds, provenance |
| **Admin compromise** | IAM vendor breached to reach customers | JumpCloud 2023, spear-phishing, North Korea-linked, < 5 customers (https://jumpcloud.com/blog/security-update-incident-details) | No remote command channel from vendor to installs |
| | Limited admin becomes realm admin | Keycloak CVE-2026-3121 (GHSA-7xf9-4jfc-wgm4) | M26, escalation tests |
| | Script/extension sandbox escape | Zitadel Actions CVE-2026-85057 (GHSA-fgmf-7rf8-m6vf) | No in-process scripting; signed webhooks |
| | SSRF from admin or login config | Zitadel CVE-2025-67494 crit (GHSA-7wfc-4796-gmg5) | M23 |

**Base rate.** Advisories published in **2026** in my OSV pull: `keycloak-services` **58**, `better-auth` **18**, Zitadel **23**, Casdoor **11** (counted from osv.dev, one package per product, duplicates removed). **[INTERPRETATION]** These are funded teams or widely used projects under active research, often AI-assisted. A solo IAM will ship the same classes, and an advisory/patch process is a core feature. Reuse vetted protocol and crypto libraries; every unshipped feature is removed attack surface.

---

## 14. Unverified or not done
- Whether the SP 800-132 revision will approve memory-hard hashing.
- Exact start date of CRA steward reporting; existence of a final IAM harmonised standard; treatment of a pure SaaS edition.
- Whether crypto-shredding satisfies GDPR Art. 17.
- Whether AI assistance explains the 2026 advisory volume (assumption, no source).
- Entra accepting an issuer-only `aud`: documentation says token endpoint; not tested.
- EUR-Lex blocked automated access; the texts were read from the EU Publications Office (CELLAR) instead.
- OSV coverage differs by ecosystem. Zero entries for OpenSAML Java, python3-saml or samael does not mean zero flaws.
- Individual CVEs were not reproduced. Severity is the advisory's own.
- SP 800-63B was read by keyword extraction, not end to end; 63A (identity proofing) was not analysed because Aegis does not proof identities.
- CTAP, FIDO metadata service, SSF and Federation were checked for status only.

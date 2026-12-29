# R4: Languages, backend frameworks, SDK/API architecture, admin frontend (Aegis Phase 0)

Access date for every URL: **2026-12-29**.
Labels: **[F]** documented fact with source. **[I]** my interpretation. **UNVERIFIED** could not be confirmed.
Registry versions/dates come from the crates.io, proxy.golang.org, Maven Central, NuGet, npm, PyPI and hex.pm APIs (full table with URLs: Appendix A).

> **Added 2026-12-29, after this research:** the owner requires a single language, chosen from Rust, Go or Java, with no mix. The Go + Rust/WASM hybrid discussed below is therefore rejected, and Java is weakened because its Cedar support is a native Rust library. The spike this note asks for was run first; see `experiments/README.md`, EXP-01.
Advisory counts come from the OSV API (`https://api.osv.dev/v1/query`, per package, aliases de-duplicated; Appendix B) and GitHub repo advisory lists (`https://github.com/<repo>/security/advisories`). Notation "9/5" = 9 total, 5 published in 2026.
**Reading advisory counts [I]:** they measure scrutiny, popularity and disclosure culture as well as defect density. Zero advisories on a young or little-used package is *absence of evidence*, not safety.

---------------------------------------------------------------------
## 0. Findings that matter most

1. **[F]** Go, Node and Java have mature embeddable OIDC *provider* libraries. .NET has OpenIddict (no DPoP) and Duende (licence excludes this use). Rust's long-standing library, `oxide-auth`, has had no crates.io release since 2024-06-02 and describes itself as an OAuth2 library, not OIDC.
2. **[F]** Rust changed in 2026: whole OIDC servers in Rust are now OpenID Certified (Issuerd, Nazo Auth, Sovrain), and several OP/AS libraries appeared. The libraries checked were first published between July and December 2026, mostly by a single publisher.
3. **[F]** Policy evaluation is *not* tied to the server language if Cedar is used: Rust reference, official WASM (4.4 MB), official JNI for Java, native Go port, third-party Python binding. **[I]** Rust's embeddability advantage is decisive only if Aegis writes its *own* evaluator or needs Cedar features the Go port lacks.
4. **[F]** A recurring OAuth-server defect in 2026 is non-atomic single-use redemption (code or refresh token): Spring Authorization Server, OpenIddict, Better Auth, Keycloak. **[I]** Memory safety does not prevent it; an atomic database update does. No language choice buys this.
5. **[F]** SAML is the weakest area in every language: critical signature bypasses in Node, high-severity ones in Go, only young unaudited code in Rust. OpenSAML (Java) is the most established, but its maintainers discourage independent use.
6. **[F]** TechEmpower was sunset on 2026-03-24. **[I]** Framework throughput is a poor criterion anyway: password hashing dominates login CPU.

---------------------------------------------------------------------
# TASK A: LANGUAGE ECOSYSTEMS

## A1. OAuth/OIDC PROVIDER libraries (server side)

Certification source for the whole section: https://openid.net/developers/certified-openid-connect-implementations/ . Certification is *per version and per profile*. It is a conformance statement, not a security audit **[I]**.

### Go
| Library | Latest / date | Licence | Maintainers, status | Certification | Features and gaps |
|---|---|---|---|---|---|
| zitadel/oidc v3 | v3.57.1, 2026-12-28 | Apache-2.0 | Company-backed (Zitadel), ~1.9k stars, Go 1.25/1.26 supported | **RP only** (listed as OIDC v0.15.7, "CAOS"). README lists "Certify this library as OP" as still to do | OP: code, implicit, client credentials, refresh, device, token exchange, JWT profile, back-channel logout, RFC 9207. **mTLS "not yet", hybrid "not yet"**. DPoP and PAR are absent from its feature table. https://github.com/zitadel/oidc |
| luikyv/go-oidc | v0.27.0, 2026-12-28 | MIT | **One person** (524 commits, next human 6), 118 stars, v0.x with option renames between minors | Listed: Basic OP (0.4.0), FAPI 1.0 Advanced (>=0.11.0). README claims Basic/Implicit/Hybrid/Config/Dynamic, FAPI 1.0, FAPI 2.0 | Broadest Go feature set: PAR, JAR, JARM, DPoP, mTLS, RAR, resource indicators, CIBA, device, token exchange, OpenID Federation 1.1, RP-initiated logout, OID4VCI. https://github.com/luikyv/go-oidc |
| ory/fosite | v0.49.0, **2024-12-12** | Apache-2.0 | Standalone repo's last commit 2025-07-03. Development continues *inside* the Hydra repo (`/fosite`, commits to 2026-07-22) | n/a (library) | OAuth2/OIDC core, PKCE, PAR. **[I]** treat the standalone module as stale. https://github.com/ory/fosite , https://github.com/ory/hydra/tree/master/fosite |
| authelia/oauth2-provider | v0.4.10, 2026-12-29 (module `authelia.com/provider/oauth2`) | Apache-2.0 | Fork of fosite used by Authelia (30k-star product). Repo itself 16 stars. "API may change until v1.0.0" | none listed | Has an OAuth 2.1 profile helper (`compose.ApplyOAuth21Profile`). https://github.com/authelia/oauth2-provider |
| Hydra (server) | v26.2.0, 2026-03-20 | Apache-2.0, plus a commercial Enterprise License offered "for guaranteed CVE fixes" | Ory; last public push 2026-07-29 | README claims certified OP; **no entry found** in the registry page as fetched, so current listing UNVERIFIED | Service, not a library. 2026: SQL injection via forged pagination tokens GHSA-r9w3-57w2-gch2 (high). https://github.com/ory/hydra |
| dexidp/dex | v2.46.1, 2026-10-21 | Apache-2.0 | Community project | no entry found | Federation broker with an OP front. 2026: GHSA-7qjx-gp9h-65qj (high, token exchange). https://github.com/dexidp/dex |

Advisory worth reading: zitadel/oidc GHSA-j8gq-92xf-382c. Opaque access tokens used *unauthenticated encryption*, so a token could be altered to another user ID; fixed in v3.47.0. https://github.com/zitadel/oidc/security/advisories/GHSA-j8gq-92xf-382c
Other certified Go products: Pocket ID v2.10.0, Signari v0.5.1 (same registry page).

### Java / Kotlin
| Library | Latest / date | Licence | Status and notes |
|---|---|---|---|
| Spring Security OAuth2 Authorization Server | **7.2.1, 2026-12-17** (`org.springframework.security:spring-security-oauth2-authorization-server`) | Apache-2.0 | Spring team. **[F]** The separate project moved into Spring Security 7.0; the old repo is archived in `spring-attic` and 1.5.x is its last generation. https://github.com/spring-attic/spring-authorization-server , https://spring.io/blog/2025/09/11/spring-authorization-server-moving-to-spring-security-7-0 |
| (features, per 1.5 docs) | | | Code, client credentials, refresh, device, PAR, **DPoP**, mTLS, introspection, revocation, discovery, dynamic registration, RP-initiated logout; official multi-tenancy (multiple issuers) guide. https://docs.spring.io/spring-authorization-server/reference/overview.html , https://docs.spring.io/spring-authorization-server/reference/guides/how-to-multitenancy.html . No certification entry found |
| Nimbus OAuth2/OIDC SDK | 11.39.1, 2026-12-02 | Apache-2.0 | Connect2id. Protocol message classes and validation, not a turnkey provider **[I]**. 0 advisories in OSV |
| MITREid Connect | 1.3.4, **2021-12-20** | see repo | Dormant: last push 2024-06. Rule out. https://github.com/mitreid-connect/OpenID-Connect-Java-Spring-Server |
| Keycloak (server) | 26.8.4, 2026-12-21 | Apache-2.0 | Product, extensible through Java SPIs. Listed certifications are for old versions (18.0.0 logout, 15.0.2 FAPI). keycloak-services 104 advisories, 58 in 2026 |

2026 advisories: CVE-2026-59420 (authorization-code reuse race) and CVE-2026-59422 (refresh reuse race), both 2026-12-17, affecting 1.4.0-1.4.12 and 1.5.0-1.5.9. **Fixes 1.4.13/1.5.10 are "Enterprise Support Only".** https://spring.io/security/cve-2026-59420 , https://spring.io/security/cve-2026-59422 . Also CVE-2026-41008 (request_uri validation) and CVE-2026-59276 (non-constant-time comparisons).
**[I]** A non-paying user must stay on the newest line; see support windows in A9.

### C# / .NET
| Library | Latest / date | Licence | Status and notes |
|---|---|---|---|
| OpenIddict | 7.10.1, 2026-12-03 (8.0.0-preview.8 same day) | Apache-2.0 | **Essentially one maintainer** (kevinchalet 1987 commits; next human 9). Framework: you write the authorization controller. Code, device, token exchange, mTLS. **No DPoP**: the maintainer wrote "DPoP isn't supported at all in the client, server and validation stacks" (issue updated 2026-06-18) https://github.com/openiddict/openiddict-core/issues/2483 . Deliberately not certified; ships a conformance sample. https://github.com/openiddict/openiddict-core |
| Duende IdentityServer | 8.1.0, 2026-12-07 | **Proprietary** | Certified as 7.3 for FAPI 2.0 SP. Native SAML IdP and SP. https://docs.duendesoftware.com/identityserver/saml/ |

- Duende licence **[F]**: use "for purposes of the development, provision, or use of a competing software service or product" is restricted, and redistribution needs a separate redistribution tier. https://duendesoftware.com/license/identityserver.pdf . Listed tiers: Lite $480, Standard $1,042, Advanced $2,075 (billing period of these three UNVERIFIED), SAML add-on +$334/mo on Standard, multi-tenancy only on Advanced at +$625/mo. https://duendesoftware.com/pricing . **[I]** Not usable for Aegis without a negotiated agreement; not legal advice.
- 2026 advisories: OpenIddict 5, all in 2026, including two race conditions (GHSA-46m5-h4wg-43f6 refresh rotation bypass, GHSA-7rcv-637m-gmc3) and one high RCE in the *client* OS integration (GHSA-9g9r-8cxh-q5wq). Duende products: 19 total, 17 in 2026, several in the new SAML code. OSV showed 0 for `OpenIddict.Server`, so **watch repo advisories as well as OSV**.

### Node / TypeScript
| Library | Latest / date | Licence | Status and notes |
|---|---|---|---|
| oidc-provider (panva) | 9.16.4, 2026-12-26 | MIT | **One maintainer** (2887 commits), 0 open issues, 2.8M dl/week. **Broadest certification of any library found**: Basic, Implicit, Hybrid, Config, Form Post, 3rd-party-init; back-channel and RP-initiated logout; FAPI 1.0, FAPI-CIBA, FAPI 2.0 SP and Message Signing. PAR, JAR, JARM, DPoP, mTLS, RAR, CIBA, device, resource indicators. **0 advisories** in OSV and in the repo. https://github.com/panva/node-oidc-provider |
| oauth4webapi / openid-client / jose | 3.8.9 / 6.9.1 / 6.3.1 (Nov-Dec 2026) | MIT | Same single maintainer. Client and JOSE side: 28.7M, 26.4M, 254M dl/week |
| Better Auth + @better-auth/oauth-provider | 1.7.32, 2026-12-23 | MIT | 31k stars, fast-moving. **27 advisories, 18 in 2026**; the OAuth provider plugin has 4 in 2026, incl. concurrent code redemption CVE-2026-53518 and refresh family fork CVE-2026-53517. **[I]** Not a base for an IAM product |

### Rust
| Item | Latest / date | Licence | Status and notes |
|---|---|---|---|
| oxide-auth | 0.6.1, **2024-06-02** | MIT/Apache | Repo now `197g/oxide-auth`, sole maintainer with "limited time", last commit 2026-01-31. OAuth2 server library. https://github.com/197g/oxide-auth |
| openidconnect / oauth2 | 4.1.1 / 5.1.0, both 2026-12-29 | MIT; MIT/Apache | **Client (RP) side.** Types partly reusable **[I]** |
| authkestra-op | 0.17.1, 2026-12-25; crate created 2026-07-24 | MIT/Apache | One publisher, 34 stars. OP support plus sqlx stores (Postgres/MySQL/SQLite). Not certified. https://github.com/Authkestra/authkestra |
| oauth-as | 1.2.0, 2026-12-01; created 2026-08-08 | see crate | One publisher. Embeddable OAuth 2.1 AS. https://crates.io/crates/oauth-as |
| oauth-provider (DocSpring) | 0.1.4, 2026-12-03; created 2026-12-01 | see crate | OAuth 2.1 AS core, MCP oriented. https://crates.io/crates/oauth-provider |
| huskarl | 0.11.11, 2026-11-17 | MIT/Apache | Certified **RP** (0.11.3), FAPI 2.0 client, resource-server crate |
| **Issuerd** (server) | 0.5.0, 2026-12-26; repo created 2026-09-23 | Apache-2.0 | 119 stars, one main author (787 commits). **OpenID Certified**: 10 OP profiles on 0.1.17, RP-initiated logout on 0.1.19; README says these do not certify v0.2.x. Keycloak-like realms, DPoP, CIBA, LDAP, passkeys, Postgres/SQLite. https://github.com/issuerd/issuerd |
| Nazo Auth Server | 0.1.0 certified; repo created 2026-05-30 | listing says Apache-2.0, repo says **AGPL-3.0** | 9 stars. Certified Config, Basic, FAPI 2.0 SP variants. https://github.com/nazozero/NazoAuth |
| Sovrain | 1.0.0 | BSL 1.1, MIT after six months | Certified OP plus logout profiles; OIDC and SAML. https://github.com/Warsaw-Dynamics/sovrain |
| Rauthy | 0.38.5, 2026-12-23 | Apache-2.0 | One main author (3012 commits), 1.6k stars. Uses actix-web, aws-lc-rs, webauthn-rs. Pentest by Radically Open Security, Sept 2025: 1 elevated, 3 low, 3 N/A. **16 repo advisories, all 2026**, e.g. predictable email OTP GHSA-r85x-2ff9-58gp, pending-MFA session rebinding GHSA-8ch4-7jmc-49fj. No certification entry found. https://github.com/sebadob/rauthy , audit https://raw.githubusercontent.com/sebadob/rauthy/refs/heads/main/assets/security_audit_report_v0.32.pdf |
| Kanidm | 1.12.4, 2026-12-15 | MPL-2.0 | Two main authors, 5.7k stars. In-house OAuth2/OIDC. 10 repo advisories in 2026, incl. **stack-overflow crashes** via SCIM and LDAP filter parsers (GHSA-2pm5-6m23-h692, GHSA-qcrp-p3rq-pffr). No certification entry found. https://github.com/kanidm/kanidm |
| Also seen | | | FreeIPA `ahdapa` (Rust IdP, created 2026-05, https://codeberg.org/freeipa/ahdapa ), Element's matrix-authentication-service (AGPL-3.0, 1.31.1) |

**[I]** Rust conclusion: "no provider library exists" is no longer literally true. "No provider library with a multi-year record, more than one maintainer and certification" is true. Realistic choices are to write the core, or to adopt/fork young code and own it. Certified solo-built Rust servers cut both ways: they prove feasibility for one person, and they mean Aegis would enter a suddenly crowded niche.

### Others, briefly
- **Elixir:** Boruta 2.3.9 (MIT; certified as 2.1.0; 5 advisories in 2026, one accepting an authorization code as a bearer access token). **Attesto** 2.44.0 / attesto_phoenix 6.3.0 (2026-12-29, MIT): certified for FAPI 2.0 SP and Message Signing, CIBA, core OP, logout, OID4VCI; one author, repo created 2026-05-30, 18 stars. https://github.com/XukuLLC/attesto . SAML: esaml 4.6.0 is from 2024-01 with 6 advisories in 2026.
- **Python:** Authlib 1.10.0 (21/17), oauthlib 4.0.1 (5/4), django-oauth-toolkit 3.4.2 (0). authentik (Python, certified as 2026.8.0) proves viability. **[I]** Weak on footprint, embedding and supply chain.
- **Zig, Swift:** not pursued. I did not search systematically for libraries, so "nothing suitable" is an assumption, UNVERIFIED.

## A2. JOSE, X.509, TLS, FIPS, Argon2id
| | JOSE | TLS/X.509 | FIPS 140-3 | Argon2id |
|---|---|---|---|---|
| Go | go-jose v4.1.9 (7/5, mostly panic/DoS), lestrrat jwx v3.6.0 (0), golang-jwt v5.4.0 (1/0) | std library | **In the toolchain.** Go Cryptographic Module v1.26.0 = CMVP **#5581** (2026-11-13, sunset 2031-11-12), v1.0.0 = #5247. Includes ML-KEM and ML-DSA. v1.26.0 holds 32 MiB for its entropy source. https://go.dev/doc/security/fips140 , https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581 , https://buttondown.com/geomys-fips140/archive/go-and-fips-140-november-update-2027/ | `golang.org/x/crypto/argon2` (Go project, outside std) |
| Rust | jsonwebtoken 12.0.0 (1/1: CVE-2026-25537 type confusion), josekit 0.11.1, jwt-simple 0.15.6 | rustls 0.23.49 (7/5), rustls-webpki (6/5) | Through **aws-lc-rs** 1.20.0. CMVP lists "AWS-LC 3 (static)" #5314 (version **3.1.0**, 2026-06-05) and "AWS-LC 4" #5595/#5596 (2026-11-19). But the aws-lc-rs README says it binds **3.0.x**, "submitted to NIST for certification". Whether the bound version is certified: **UNVERIFIED**. https://github.com/aws/aws-lc-rs , https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5314 | RustCrypto `argon2` 0.6.0 (2026-08-27) |
| Java | Nimbus JOSE 10.11.1 (6/0) | JDK | `bc-fips` 2.1.3; certificate not checked, UNVERIFIED | Bouncy Castle or argon2-jvm (LGPL-3.0). Built into the JDK: UNVERIFIED |
| .NET | Microsoft.IdentityModel 8.26.0 (1/0) | BCL over OS crypto | Delegated to the OS; .NET "does not enforce" approved algorithms. https://learn.microsoft.com/en-us/dotnet/standard/security/fips-compliance | Third party: Konscious 1.3.1 (2024-06), NSec 26.4.0. .NET 11 BCL support: UNVERIFIED |
| Node | jose 6.3.1 (3/0) | OpenSSL | FIPS mode exists, but the docs say it "does not establish that a FIPS provider is loaded or validated". https://nodejs.org/api/crypto.html | **Built in**: `crypto.argon2` since v24.7.0 (same URL) |

- **ring [F]**: latest release 0.17.14, 2025-03-11. RUSTSEC-2025-0007 "unmaintained" was **withdrawn**; commits land to 2026-12-27; README calls itself "an experiment". https://rustsec.org/advisories/RUSTSEC-2025-0007.html . **[I]** aws-lc-rs is the safer default.
- **rsa crate [F]**: the Marvin timing issue RUSTSEC-2023-0071 is now marked fixed in **0.10.0 (2026-11-08)**. https://api.osv.dev/v1/vulns/RUSTSEC-2023-0071
- **aws-lc-sys**: 5 high advisories in March 2026 (PKCS7, CRL, name constraints, AES-CCM timing). Rust with aws-lc still ships C and assembly.
- **DPoP server side**: built into go-oidc, oidc-provider and Spring; absent from OpenIddict; not listed by zitadel/oidc; in Rust only small crates, so mostly hand-written. **[I]** The verifier is small; replay cache and nonce policy are the real work.

## A3. WebAuthn SERVER libraries
| Library | Latest / date | Licence | Notes |
|---|---|---|---|
| webauthn-rs (Rust) | 0.6.3, 2026-12-10 | MPL-2.0 | README: passed a SUSE product-security audit. 1 low advisory (GHSA-22w3-693w-x895). Pre-1.0. https://github.com/kanidm/webauthn-rs |
| go-webauthn (Go) | 0.18.2, 2026-09-19 | BSD-3 | README: conformance-tested; v0, "breaking changes without warning". 0 advisories. One main maintainer. https://github.com/go-webauthn/webauthn |
| java-webauthn-server (Yubico) | 2.10.1, 2026-10-09 | BSD | Vendor-maintained, semver, FIDO MDS module. 0 advisories. https://github.com/Yubico/java-webauthn-server |
| webauthn4j | 0.32.1, 2026-11-30 | Apache-2.0 | 0 advisories |
| Spring Security WebAuthn | 7.2.1 | Apache-2.0 | Framework module |
| Fido2NetLib (.NET) | 4.3.3, 2026-11-11 (5.0 preview) | MIT | .NET Foundation. 0 advisories. https://github.com/passwordless-lib/fido2-net-lib |
| ASP.NET Core Identity passkeys | since .NET 10 | MIT | **[F]** "It isn't intended as a general-purpose WebAuthn library"; no attestation validation by default; Identity only; no built-in 2FA use. https://learn.microsoft.com/en-us/aspnet/core/security/authentication/passkeys/ |
| SimpleWebAuthn (Node) | 14.2.1, 2026-12-15 | MIT | 1 low advisory. One main maintainer. 18.3M dl/week. https://github.com/MasterKale/SimpleWebAuthn |

**[I]** WebAuthn is solved in all five main languages and should not decide anything. (WebAuthn Level 3 became a W3C Recommendation on 2026-08-25: https://www.w3.org/TR/webauthn-3/ .)

## A4. SAML (SP and IdP) and XML signatures
Baseline: "The Fragile Lock" (PortSwigger, 2025-12-10) shows new bypasses in Ruby and PHP stacks through libxml2/REXML parser and canonicalization quirks; the XMLSec library and Shibboleth xmlsectool were *not* vulnerable. https://portswigger.net/research/the-fragile-lock

| Language | Library | Role | Licence | Record |
|---|---|---|---|---|
| Java | OpenSAML **5.3.0** (2026-12-03; on Shibboleth's own Maven repo, Central's opensaml-core is frozen at 4.0.1) | building blocks for both | Apache-2.0 | Most established **[I]**. Maintainers "do not encourage independent use", citing complexity and lack of documentation, and warn against partial use. https://shibboleth.atlassian.net/wiki/spaces/OSAML/overview . Santuario xmlsec 4.0.4: 8/0 |
| Java | Spring Security SAML2 7.2.1 | **SP** (docs cover login, logout, metadata; no IdP section seen) | Apache-2.0 | https://docs.spring.io/spring-security/reference/servlet/saml2/index.html |
| Go | crewjam/saml 0.6.5 (2026-12-23) | both | BSD-2 | 5/1. One main author. https://github.com/crewjam/saml |
| Go | zitadel/saml 0.4.2 (2026-12-01) | IdP; no artifact binding, no response encryption | Apache-2.0 | GHSA-cm94-c633-xw44 (high, 2026): unsigned AttributeQuery answered. https://github.com/zitadel/saml |
| Go | gosaml2 0.13.0 + goxmldsig 1.6.2 (2026-12-27) | SP | Apache-2.0 | gosaml2 9/5 (panics, unsigned Logout accepted). goxmldsig CVE-2026-33487 (high): signature bypass via loop-variable capture |
| .NET | ITfoxtec 4.23.1 | **both** | BSD-3 | 0 advisories. Underlying System.Security.Cryptography.Xml: 15/**12** |
| .NET | Sustainsys.Saml2 2.12.0 | SP | MIT | 3/0 |
| Node | node-saml 5.3.0, samlify 2.15.1, xml-crypto 6.4.0 | SP / both / signatures | MIT | **Critical** bypasses in 2025: CVE-2025-54419, CVE-2025-54369, CVE-2025-47949, CVE-2025-29774/29775; samlify high again in 2026. @xmldom/xmldom 22/20 |
| Rust | samael **0.1.0** (2026-12-21) | both | MIT | Now pure Rust, `forbid(unsafe_code)`, no libxml2/xmlsec. The 0.1.0 line is **eight days old**. 0 advisories. https://github.com/njaremko/samael |
| Rust | saml-rs 0.12.0, saml 0.1.0-alpha.6, bergshamra 0.12.3 and xml-sec 0.11.0 (XML security) | both / see crate / signatures | MPL-2.0 / see crate / BSD-2 / Apache+MIT | All first published Feb-June 2026. saml-rs: "has had **no external security audit**". https://github.com/salasebas/saml-rs , https://github.com/kushaldas/bergshamra |

**[I]** Nobody has a good answer. Java is strongest, but only if OpenSAML is learned properly. Rust moved from "C dependency or nothing" to "plausible but unproven" this year. In any language: isolate SAML in its own component, consume only the canonicalized signed bytes, and deliver it late. SAML being "later" in the plan lowers this row's weight.

## A5. LDAP client and SCIM
| | LDAP | SCIM server side |
|---|---|---|
| Go | go-ldap 3.4.15 (2026-10-07), 0 advisories | elimity-com/scim (untagged commits, last 2026-12-09) |
| Java | UnboundID SDK 7.0.7 (2026-12-04) | UnboundID scim2 6.1.1; Apache SCIMple 1.0.0-M1 (2024) |
| .NET | System.DirectoryServices.Protocols 11.0.1, Novell.Directory.Ldap 4.1.0 | Microsoft's SCIM package last published 2017 |
| Node | ldapts 9.3.11 (ldapjs last released 2023) | scimmy 1.3.5 (2025-03) |
| Rust | ldap3 0.12.1 (**2025-09-18**), kanidm ldap3_proto 0.9.0 | scim_v2 1.1.0 (2026-12-28), kanidm scim_proto 1.12.4 |

**[I]** SCIM means writing most of the server yourself everywhere. The filter parser needs a recursion limit (see the Kanidm crash).

## A6. Database access
| | PostgreSQL | MySQL | SQLite | SQL Server | Migrations |
|---|---|---|---|---|---|
| Go | pgx 5.14.1 (5/3, **two critical memory-safety CVEs 2026**: CVE-2026-33815/33816) | go-sql-driver 1.11.0 | modernc 1.64.0, mattn, ncruces | go-mssqldb 1.12.0 | goose 3.30.2, golang-migrate 4.20.1, atlas, sqlc 1.32 |
| Rust | sqlx 0.9.1, tokio-postgres, diesel 2.4.1, sea-orm 2.0.4 | sqlx, diesel | sqlx, diesel | tiberius 0.13.0 (sqlx support UNVERIFIED) | sqlx, refinery 0.10 |
| Java | pgjdbc 42.7.15 (10/2) | Connector/J 26.10 (GPLv2 + FOSS exception) | sqlite-jdbc | mssql-jdbc (MIT) | Flyway 13.15; Liquibase 5.0.5 is **FSL-1.1**, a source-available licence |
| .NET | Npgsql 11.0 | MySqlConnector 3.1 (Pomelo EF provider last 9.0, 2025-08) | Microsoft.Data.Sqlite 11 | SqlClient 8.0 | EF Core 11, dbup, FluentMigrator |
| Node | pg, postgres | mysql2 | better-sqlite3 | tedious | kysely, drizzle, prisma |

CockroachDB speaks the PostgreSQL wire protocol, so it follows the Postgres driver; dialect and retry handling remain your work **[I]**. **[I]** For a solo engineer, five databases is a test-matrix problem, not a language problem.

## A7. Policy engines
| Engine | Native in | Other languages | Notes |
|---|---|---|---|
| **Cedar** | Rust: cedar-policy 4.16.0 (Apache-2.0, mainly AWS) | **Official WASM** `@cedar-policy/cedar-wasm` 4.16.0, .wasm = 4,424,530 bytes; **Java** 4.11.0, JNI over Rust (`-uber.jar`); **Go** cedar-go 1.9.5, independent native port; Python `cedarpy` 4.12.3 (third party) | Lean formalization plus differential testing of the Rust code: https://github.com/cedar-policy/cedar-spec . Rust partial evaluation (`partial-eval`, `tpe`) is still listed as **experimental**: https://github.com/cedar-policy/cedar/blob/main/cedar-policy/Cargo.toml |
| cedar-go gaps | | | README lists as missing versus Rust: stable validator (experimental in `x/exp`), formatter, **partial evaluation** (an experimental batch variant exists), **policy templates**. Nightly corpus test. https://github.com/cedar-policy/cedar-go |
| **OPA/Rego** | Go: 1.23.3 | Compiles to WASM; npm opa-wasm 1.10.0 (2024-11), opa-java-wasm 1.1.0 | Core maintainers now listed at **Apple** (https://github.com/open-policy-agent/opa/blob/main/MAINTAINERS.md). December 2026 fixes: deny-rule bypass GHSA-5g9p-48c5-fv9h, Wasm memory corruption GHSA-7f3v-xhx9-r8wj |
| **regorus** | Rust, Microsoft. GitHub release 0.10.2 (2026-12-02); crates.io also shows 0.15.0 (2026-11-09): which is canonical is UNVERIFIED | C, C++, C#, Go (cgo), Java, JS (WASM), Python, Ruby | "Mostly compliant" with OPA **1.2.0** tests, so behind OPA 1.23. https://github.com/microsoft/regorus |
| **OpenFGA** | Go: 1.23.1; "can also be embedded as a Go library" | Network SDKs | 28/10, incl. CVE-2026-137181 (high): timeouts can grant access. https://github.com/openfga/openfga |
| **SpiceDB** | Go: 1.58.0 | gRPC SDKs | 18/6. https://github.com/authzed/spicedb |
| cel-go | 0.30.0 | | building block |

- FFI wrappers add their own bugs **[F]**: cedar-java had 3 high advisories in 2026 (policy injection, type confusion, wrong equality), e.g. GHSA-4r9r-4425-74p7. Cedar itself published 3 (one high: parser memory exhaustion GHSA-m84h-6f26-p3p7).
- Performance **[F, vendor-authored]**: the Cedar paper claims far better performance than OpenFGA and Rego https://arxiv.org/abs/2403.04651 ; AWS states 42-60x faster than Rego https://aws.amazon.com/blogs/security/migrating-from-open-policy-agent-to-amazon-verified-permissions . Teleport's comparison focuses on security properties: https://goteleport.com/blog/benchmarking-policy-languages/
- Relationship-based (Zanzibar) checks need graph data, so *local* evaluation in applications suits Cedar/Rego-style policy with supplied entities far better than ReBAC **[I]**.

## A8. Embeddability of your own evaluator into other languages
| Source | Paths | Documented constraints |
|---|---|---|
| **Rust** | C ABI (cbindgen), PyO3 0.30, napi-rs 3.18, jni 0.22, wasm-bindgen, UniFFI 0.33 | No language runtime. UniFFI: Kotlin, Swift, Python, Ruby supported; C#/Go third party; "ready for production use", "a long way from a 1.0". https://github.com/mozilla/uniffi-rs |
| **Go** | `-buildmode=c-shared`, WASM | Carries the Go runtime and GC. Open issues: **musl failure** (https://github.com/golang/go/issues/13492), **no dlclose** (https://github.com/golang/go/issues/11100), missing platforms (#77051, #76867). WASM: smallest about 2 MB, "10MB+ is common" https://go.dev/wiki/WebAssembly |
| **.NET** | NativeAOT shared library | Self-contained, but unloading is unsupported and static libraries are not officially supported. https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries |
| **Java** | GraalVM native shared library | Constraints not checked, UNVERIFIED |
| **Node** | none practical **[I]** | |
| **Any, via WASM** | hosts: wazero 1.12 (Go), Wasmtime for .NET 51 and Python 51, Chicory 1.7.5 (JVM), native in JS | One artifact; data is copied across the boundary **[I]** |

**[I]** Order: Rust clearly first, then .NET NativeAOT, Go, Java. But this row matters *only* for a custom engine. With Cedar, the project and community already ship the artifacts.

## A9. Safety, supply chain, support policy, footprint

**Memory safety [I]:** all candidates are memory-safe for ordinary code. Safe Rust additionally rules out data races and null errors at compile time; Go allows data races and nil panics. The 2026 IAM advisories above are overwhelmingly logic, atomicity, parsing and DoS bugs, which appear in every language, including Rust (Rauthy, Kanidm).

**Supply chain incidents**
- npm **[F]**: Shai-Hulud Sept and Nov 2025; axios March 2026; @bitwarden/cli 2026-04-22; SAP CAP 04-29; TanStack/UiPath/Mistral 05-11; @antv 05-19; @redhat-cloud-services 06-01; AsyncAPI 07-14 (tracker last updated 2026-07-15). https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/ , https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem . Registry hardening since: staged publishing, trusted-publishing changes, an end to direct publishing with 2FA-bypass tokens. https://github.blog/changelog/
- **crates.io is not immune [F]**: on 2026-08-20 `arrayref` 0.3.10, `internment` 0.8.7 and `append-only-vec` 0.1.9 pulled in malicious `proc-macro1`, whose `build.rs` ran malware **at build time**. https://socket.dev/blog/popular-rust-crates-compromised
- NuGet: malicious look-alike packages aimed at ASP.NET developers, Feb 2026 https://thehackernews.com/2026/02/malicious-nuget-packages-stole-aspnet.html . Go: a compromised module reported alongside the Miasma campaign (secondary, UNVERIFIED). Maven: no concrete case confirmed.
- **[I]** Go has the smallest exposure for this domain: large std library, no scripts run on fetch or build of dependencies, and a checksum database (https://go.dev/ref/mod). Rust executes `build.rs` and proc-macros at build. npm is worst.

**Tooling:** Go: govulncheck reports vulnerabilities in functions your code transitively calls (https://go.dev/doc/security/vuln/), native fuzzing, race detector. Rust: cargo-audit 0.23, cargo-deny 0.22.3, cargo-vet 0.10.5, cargo-auditable 0.7.8, cargo-fuzz 0.13.2, proptest 1.12. Java: jqwik 1.10.2. .NET: SharpFuzz 2.3, CsCheck 5.0. Node: fast-check 5.0.

**Support windows [F]** (https://endoflife.date , https://go.dev/doc/devel/release , https://github.com/tokio-rs/tokio )
| | Policy | Current |
|---|---|---|
| Go | each major supported until two newer majors exist (about one year) | 1.27.5 / 1.26.12 (2026-12-08) |
| Rust | 6-weekly, no LTS. Tokio has LTS lines to 2027-03 and 2027-09 | 1.100.1 |
| Java | LTS releases | 25 LTS, EOL 2030-09 (Oracle), 2033-09 (Temurin); 27 current |
| Spring Boot | about **13 months** free per minor | 4.2 to 2027-12; 4.0 ends 2026-12-31 |
| .NET | LTS 3 years | 10 LTS and 11 both end **2028-11-14** |
| Node | LTS | 26 LTS to 2029-04-30 |

**[I]** Many Rust crates above already require Rust 1.88-1.95, so a "stay on an old toolchain" policy is hard.

**Binary and memory evidence**
- Rauthy's own figures: ~35-40 MB single instance, ~65 MB HA (README, self-reported, small user set).
- Keycloak's sizing guide: **1250 MB** base per pod with 10,000 cached sessions; 1 vCPU per 15 password logins/s; it "spends most of the CPU time hashing the password". https://www.keycloak.org/high-availability/multi-cluster/concepts-memory-and-cpu-sizing
- Issuerd (vendor benchmark, one desktop host): 91.5 MiB idle vs 575.5 MiB for Keycloak 26.7; image 34.6 vs 258.2 MiB. https://github.com/issuerd/issuerd/blob/main/docs/PERFORMANCE.md
- These compare *products*, not languages. No credible controlled 2026 comparison of idle RSS and cold start across Rust/Go/JVM/.NET AOT was found: **UNVERIFIED**. Blog numbers conflict and lack methods.
- Single binary **[I]**: natural in Go and Rust. .NET NativeAOT does **not** support MVC, session or "other authentication" (only JWT auth) https://github.com/dotnet/AspNetCore.Docs/blob/main/aspnetcore/fundamentals/native-aot.md , so AOT is unrealistic for an IdP; self-contained JIT publishing remains. Java needs GraalVM native image or a JRE.

**Throughput**
- TechEmpower **[F]**: sunset 2026-03-24, repo archived, last release R23 (2025-03). https://github.com/TechEmpower/FrameworkBenchmarks/issues/10932
- HttpArena **[F]** (repo created 2026-03, labelled "Alpha Round", HTTP/1.1 composite score): actix 5021, vertx 4889, quarkus-jvm 3204, micronaut 2778, axum 2550, aspnet-minimal 2308, fastify 1523, gin 1289, echo 1265, go-stdlib 1218, chi 1214, phoenix 1183, hono-node 1083, spring-boot 1016, nestjs 811, fastapi 811. https://www.http-arena.com/
- **Limits [I]:** alpha, contributor-supplied and partly tuned entries, synthetic, scores normalised to a leader and reduced by house rules. The spread is small next to the cost of one Argon2id hash. Do not use it to choose.

---------------------------------------------------------------------
# TASK B: BACKEND FRAMEWORKS

| Framework | Version / date | Security record (OSV) | Stability | Protocols | Notes |
|---|---|---|---|---|---|
| **axum** | 0.8.9, 2026-04-14 (axum-extra 0.12.7, 12-22) | **0** (deps: hyper 7/0, h2 4/1, tokio 7/2) | Pre-1.0. 0.8.0 broke route syntax; the unreleased section already lists more breaking items https://github.com/tokio-rs/axum/blob/main/axum/CHANGELOG.md | h1, h2; gRPC via tonic 0.14.11; HTTP/3 only through h3 **0.0.9**, "very experimental" https://github.com/hyperium/h3 | Tower middleware; tracing-opentelemetry 0.34, opentelemetry 0.33 (still 0.x) |
| **actix-web** | 4.25.1, 2026-12-28 | actix-web 2/1; actix-http **9/7** incl. request smuggling CVE-2026-134342 and decompression DoS | v4 major unchanged | h1, h2 | Own middleware model, less tower reuse **[I]** |
| Salvo 1.3.1, Rocket 0.5.5, Loco 1.4.0, Poem 3.1.12 (2025-07) | | not checked | | | Smaller communities |
| **Go net/http** | Go 1.27.5 | whole stdlib 188/59 (all packages) | Go 1 compatibility: **strongest here [I]** | h1, h2; HTTP/3 is only a **proposal** (golang/go #70914, #77440 open); quic-go 0.67 third party (8/1) | httptest in std; OTel 1.48 stable |
| chi | 5.5.0 | 7/6 (mostly client-IP spoofing in helper middleware) | v5 since long | as net/http | Thin, std-compatible |
| echo | v5.5.0 / v4.16.6 | v4 17/**15** | new major v5 | | |
| gin | 1.13.0, 2026-12-26 | 5/0 | v1 | | Own context type |
| fiber | 3.8.0 | v2 13/5, incl. critical predictable UUID CVE-2025-66630 | | fasthttp-based, not net/http | **[I]** avoid for IAM |
| connect-go | v2.2.0, 2026-12-09 (v1.21.1) | 0 (v1 path) | v2 is a new major | Connect, gRPC, gRPC-Web | https://github.com/connectrpc/connect-go |
| **Spring Boot / Security** | 4.2.1 / 7.2.1, 2026-12-17 | Boot 5/2; Security core 32/4, web 9/6; critical in 2026: CVE-2026-22732, CVE-2026-40976 | frequent minors, 13-month window | h1, h2; HTTP/3 UNVERIFIED | Deep test support |
| Quarkus | 4.0.2; 3.40 LTS to 2027-09 | vertx-http 5/2, both high auth bypasses | monthly minors | | Native-image focus |
| Micronaut 5.3.3 / Ktor 3.6.3 | | 2/0 / 0 | | | No first-party OIDC *provider* seen (UNVERIFIED) |
| **ASP.NET Core** | 11.0.1 / 10.0.16 LTS | runtime pack 52/**32**; Kestrel CVE-2025-55315 critical | predictable monthly patches, 3-year LTS | h1, h2, **HTTP/3 supported** (MsQuic, opt-in), gRPC | OpenTelemetry .NET 1.22 |
| **Fastify** | 5.12.10 | 17/**12**, several auth or validation bypasses | v5 | h1, h2 | |
| **Hono** | 5.0.6, 2026-12-26 | 58/**50** | new major | multi-runtime | |
| NestJS | 12.7.6 | 2/1 | frequent majors | | Heavy DI |
| Express | 5.3.0 | 5/0 | slow-moving | h1 | |

Kestrel HTTP/3 source: https://learn.microsoft.com/en-us/aspnet/core/fundamentals/servers/kestrel/http3 .
gRPC-Go 7/5, incl. CVE-2026-33186 (critical, authorization bypass through `:path`). Rust `connectrpc` 0.10.0 (official org repo created 2026-03) reports passing the full Connect conformance suite, but is pre-1.0. https://github.com/connectrpc/connect-rust

**[I]** By language: Go: `net/http`, optionally chi (avoid its IP helpers). Rust: axum (cleaner record, tower/tonic reuse); actix is a legitimate alternative used by Rauthy. Java: Spring Boot, because the authorization server lives there. .NET: ASP.NET Core on the **LTS**. Node: Express or Fastify hosting oidc-provider. Terminate HTTP/3 at a reverse proxy regardless.

---------------------------------------------------------------------
# TASK C: SDKs AND API ARCHITECTURE

## C1. Demand
Stack Overflow 2026, languages used (https://survey.stackoverflow.co/2026/technology/data/languages.md ): JavaScript 62.0%, Python 58.0%, TypeScript 43.8%, Java 27.6%, C# 27.1%, Rust 18.0%, PHP 17.7%, Go 16.5%, Kotlin 10.8%, Swift 5.9%, Ruby 5.8%, Elixir 2.6%.
Web frameworks (https://survey.stackoverflow.co/2026/technology/data/web-framework.md ): Node 46.4%, React 41.5%, Next.js 20.6%, ASP.NET Core 19.9%, FastAPI 18.5%, Vue 17.2%, Angular 16.0%, Express 15.6%, Spring Boot 12.8%, Flask 12.5%, Django 11.3%, Svelte 7.8%, Laravel 7.6%, NestJS 5.8%, htmx 5.4%, Axum 3.6%, Fastify 3.5%, SolidJS 1.5%.
JetBrains 2026: Python 65%, first time ahead of JavaScript; Promise Index order TypeScript, Rust, Python; Rust and Go most wanted next. https://blog.jetbrains.com/research/2026/11/state-of-developer-ecosystem-2026/
Octoverse 2026 (secondary source, UNVERIFIED against GitHub): TypeScript, Python, JavaScript top three; Rust fastest percentage growth, +162%. https://www.techrepublic.com/article/news-github-octoverse-2026-typescript-rust/

Auth package downloads (npm and PyPI per week, npm = Dec 21-27 2026; crates 90 days; NuGet lifetime):
| Generic | | Vendor SDK | |
|---|---|---|---|
| jose | 254M | @supabase/auth-js | 66.3M |
| jsonwebtoken | 81.6M | @azure/msal-browser | 28.2M |
| oauth4webapi | 28.7M | @clerk/backend | 8.8M |
| openid-client | 26.4M | @auth0/auth0-spa-js | 3.3M |
| next-auth | 8.7M | keycloak-js | 1.3M |
| oidc-client-ts | 3.5M | @openfga/sdk | 1.1M |
| PyJWT (PyPI) | 189.6M | auth0-python (PyPI) | 1.07M |
| Authlib (PyPI) | 44.2M | @ory/client | 0.16M |
| openidconnect (crates) | 7.4M / 90 d | **@zitadel/client** | **0.02M** |
| Microsoft.AspNetCore.Authentication.OpenIdConnect | 739M lifetime | | |

**Caveat:** counts include CI and transitive installs. **[I]** For a self-hosted, standards-based IdP, generic OIDC libraries carry the load; npm SDKs of comparable self-hosted products are barely used.

## C2. How others build SDKs
- **Ory [F]**: each language "generated from the same OpenAPI": TypeScript, Go, Python, Java, PHP, Dart, Ruby, C#, Rust. https://www.ory.sh/docs/sdk
- **OpenFGA [F]**: protobuf (buf) to OpenAPI v2 to templates based on OpenAPI Generator, in one generator repo. https://github.com/openfga/sdk-generator , https://github.com/openfga/api
- **Auth0 [F]**: Python and Node SDK repos are "Built with Fern" and "generated programmatically". https://github.com/auth0/auth0-python , https://github.com/auth0/node-auth0
- **SpiceDB [F]**: gRPC first, official clients generated from protobuf, HTTP API as an extra. https://authzed.com/docs/spicedb/getting-started/client-libraries
- **Zitadel [F]**: gRPC plus REST; tells users to run `buf generate` for missing languages. New v2 services being Connect-only comes from a forum post, UNVERIFIED. https://zitadel.com/docs/sdk-examples/introduction , https://zitadel.com/docs/apis/introduction
- **[I]** Pattern: generated transport plus a thin handwritten layer for ergonomics, caching and retries. No solo engineer should hand-write more than one or two SDKs.

## C3. REST vs gRPC vs Connect
- **[F]** OpenID **AuthZEN Authorization API 1.0** is Final (11 January 2026) with a normative HTTPS+JSON binding; gRPC only as a possible other profile. https://openid.net/specs/authorization-api-1_0.html
- **Management API [I]:** REST/JSON with OpenAPI. Lowest friction for curl, Terraform, browsers and generators; SCIM is REST anyway.
- **Decision API [I]:** implement AuthZEN over HTTPS/JSON first. Add Connect/gRPC only for a measured batch or streaming need. Real low latency comes from *local* evaluation, not from changing RPC format.
- **Policy/data distribution to local evaluators [I]:** versioned, signed bundles over plain HTTPS with ETag; needs no gRPC.
- Close call: Connect from protobuf gives gRPC and JSON from one schema; established in Go, pre-1.0 in Rust.

## C4. Generic OIDC clients that make an auth SDK unnecessary
JS/TS: openid-client, oidc-client-ts, Auth.js. Python: Authlib, django-allauth 65.23.4. Java: Spring Security OAuth2 client/resource server. .NET: Microsoft.AspNetCore.Authentication.OpenIdConnect and JwtBearer, Duende.IdentityModel.OidcClient (this one is **Apache-2.0**). Go: coreos/go-oidc 3.22.0 + x/oauth2. Rust: openidconnect 4.1.1, huskarl (certified RP). Erlang/Elixir: oidcc 3.9.2 (certified RP).
**[I]** So ship *examples* for login. Limit custom SDK work to (1) a generated management client and (2) a decision client plus local evaluator, starting with TypeScript and Python, then Java/C#/Go by real customer demand.

---------------------------------------------------------------------
# TASK D: FRONTEND

## D1. Admin console
| | Version | Advisories | CSP | Accessible components | Fit **[I]** |
|---|---|---|---|---|---|
| React, client-only SPA | 19.3.1 | react 2/0. **react-server-dom-webpack 9/5**, incl. critical RCE CVE-2026-126187; the earlier RCE is CVE-2025-55182 (CVSS 10) | nonce supported on styles https://react.dev/reference/react-dom/components/style | Largest choice: react-aria-components, shadcn | Strong, but **no Server Components**: React says apps whose React code uses no server are unaffected https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components |
| Next.js | 16.5.3 | **84/51** | | | Wrong tool for an IAM console |
| Vue | 3.5.48 | 1/0 | docs centre on never using untrusted templates https://vuejs.org/guide/best-practices/security.html | reka-ui | Strong, smallest record of the big three |
| Svelte 5.63 / SvelteKit 3.7 | | svelte 14/12 (mostly SSR XSS), kit 24/18 | Kit has built-in hash/nonce CSP https://svelte.dev/docs/kit/configuration | bits-ui | Good as a static SPA; used by Pocket ID |
| Solid | 2.0.6 | 1/0 | not checked | @kobalte/core | Small community, new major |
| Angular | 22.3.4 | 9/8 (sanitizer, i18n XSS) | **Best documented**: nonce, `autoCsp`, Trusted Types https://angular.dev/best-practices/security | @angular/cdk | Batteries included, frequent majors |
| Server HTML + htmx | 2.0.11 | 0 | `allowEval` defaults to **true**; set it false https://htmx.org/docs/ . htmx 4 docs (under construction) add a CSP extension https://four.htmx.org/extensions/hx-csp | your own HTML | Smallest supply chain; complex policy editors and tables get painful |

**[I]** Recommendation: a static, client-only SPA (React or Vue; close call between component choice and a smaller advisory surface), built in CI with a pinned lockfile, install scripts disabled and a release-age cooldown, embedded in the server binary and served with strict CSP. Server HTML + htmx is a credible alternative while the console stays CRUD-shaped, and it can remove npm entirely.

## D2. Login pages (separate decision)
- **[I]** Server-rendered HTML with plain form POSTs. No framework, no npm dependency, `script-src 'none'` or one hashed first-party script.
- **[I]** Password, TOTP, recovery, consent, logout and error pages must work with **no JS**. Passkeys use the browser's JavaScript WebAuthn API (https://www.w3.org/TR/webauthn-3/ ), so one small first-party script is needed; keep it progressive enhancement.
- WCAG 2.2 SC 3.3.8 **[F]**: no cognitive function test without an alternative or assistance; password-manager support and copy/paste count as such mechanisms. **[I]** Do not block paste, also in OTP fields. https://www.w3.org/WAI/WCAG22/Understanding/accessible-authentication-minimum.html
- **[I]** `form-action` and `frame-ancestors 'none'` matter most here. Pocket ID published a double-clickjacking advisory on 2026-12-27 (GHSA-hc9r-cfgp-8fg8, https://github.com/pocket-id/pocket-id/security/advisories ).
- **[I]** Tenant branding should be CSS variables and a logo, never arbitrary HTML/JS. Any mature auto-escaping template engine suffices (Go html/template, askama/maud, Razor, Thymeleaf).

---------------------------------------------------------------------
# E. SCORING (every score is [I], 1 = poor, 5 = excellent)

| Criterion | Rust | Go | Java/Kotlin | C# | Node/TS | Elixir | Python |
|---|---|---|---|---|---|---|---|
| OIDC provider library | 2: only 2026 newcomers | 4: backed one lacks DPoP/PAR; complete one is a one-person v0 | 5: Spring team, DPoP+PAR | 3: OpenIddict, no DPoP, 1 maintainer; Duende excluded | 5: panva, broadest certification, 0 advisories, 1 maintainer | 3: Attesto certified, 7 months old | 2: 17 Authlib advisories in 2026 |
| SAML IdP+SP | 2: pure Rust, unaudited, young | 3: both roles, dsig bypass 2026 | 4: OpenSAML, "not encouraged" | 4: ITfoxtec both roles | 2: repeated criticals | 1: stale, 6 advisories | 2: pysaml2, python3-saml |
| WebAuthn | 5: audited | 4: conformance-tested, v0 | 5: Yubico | 4: Fido2NetLib | 4: SimpleWebAuthn | 3: wax_ | 4: py_webauthn |
| LDAP/SCIM | 3: ldap3 quiet since 2025-09 | 4: go-ldap active | 5: UnboundID | 3: no current SCIM library | 3: small libraries | 2 | 3 |
| Crypto, FIPS, Argon2 | 4: aws-lc, C dependency, exact cert unclear | **5: toolchain module #5581** | 3: separate BC-FIPS | 3: OS-delegated | 3: Argon2 built in, OpenSSL | 3 | 3 |
| Native policy engine | **5: Cedar reference, regorus** | 4: cedar-go, OPA, OpenFGA, SpiceDB | 2: JNI, 3 high advisories | 2: regorus binding | 3: official WASM | 1 | 2: third-party bindings |
| Own evaluator embeddable elsewhere | **5: no runtime, WASM, UniFFI** | 2: runtime, no musl | 2: GraalVM | 3: NativeAOT library | 1 | 1 | 1 |
| Compile-time safety | **5** | 3: races, nil | 4 | 4 | 3 | 3 | 2 |
| Supply-chain exposure | 3: build.rs attack Aug 2026 | **5: std library, no build scripts** | 4 | 4 | 1: repeated worms | 4 | 2 |
| Single binary, footprint | 5 | 5 | 2 | 3: no AOT for an IdP | 2 | 3 | 1 |
| Platform stability, support | 3: many 0.x crates, no LTS | **5** | 3: great JDK, 13-month Spring | 5: 3-year LTS | 3: churn in majors | 4 | 3 |
| Databases and migrations | 4 | 5 | 5 | 4 | 4 | 3 | 4 |
| Unweighted sum (/60) | **46** | **49** | **44** | **42** | **34** | **31** | **29** |

**The sum is not a verdict.** One point either way is noise. Sensitivity:
- If Cedar (or another off-the-shelf engine) is accepted, "own evaluator embeddable" drops out: Go 47, Java 42, Rust 41, C# 39 (of 55).
- If Aegis must ship its **own** engine evaluated in-process in several languages, double that row: Go 51, Rust 51: **a tie**.
- If the OIDC provider row is doubled: Go 53, Java 49, Rust 48.
- Node's low sum hides the best single protocol component in the study.

# F. WHAT EACH LANGUAGE FORCES YOU TO WRITE (most important row) [I, based on section A]

| Component | Rust | Go | Java (Spring) | C# | Node |
|---|---|---|---|---|---|
| OIDC provider core | **Yes, most of it**, or adopt and own a 2026 crate | No, but choose: add DPoP/PAR/mTLS to zitadel/oidc, or depend on a one-person v0 library that has them | No. Tenant, admin and persistence layers | Controllers, **plus DPoP** | No |
| SAML SP | Integrate a new crate, fund a review | Integrate | Built in | Integrate | Integrate, high risk |
| SAML IdP | As above | Integrate zitadel/saml or crewjam; encryption/artifact gaps | **Yes, on OpenSAML 5** | Integrate ITfoxtec | samlify, high risk |
| WebAuthn | No | No | No | No | No |
| SCIM server | Mostly | Mostly | Partly | **Yes** | Partly |
| Policy engine | No (Cedar) | No (cedar-go; no templates or stable partial evaluation) | No, via JNI | Via WASM/FFI | No, via WASM |
| Embeddable evaluator if Cedar is chosen | No; polish wrappers | No; reuse Cedar's artifacts. The server would run a *different implementation* (cedar-go) than Rust/WASM clients: **needs differential tests** | No | Wrapper | No |
| Embeddable evaluator if own engine | Core + thin wrappers | **A second implementation in Rust/WASM is advisable** | Second implementation | NativeAOT or second implementation | Second implementation |
| In every language | Atomic code/refresh redemption, key rotation, tenant isolation, audit log, session model, rate limiting, consent, SCIM filters, conformance runs | | | | |

# G. TOP THREE, STRONGEST ARGUMENTS [I]

**Go**
- FOR: the only ecosystem where every needed part exists natively *and* the crypto is FIPS-validated in the toolchain, with the smallest dependency surface and one static binary. Much comparable open source is Go (Zitadel, Hydra, Dex, Authelia, OpenFGA, SpiceDB, OPA), so prior art can be read and tested against.
- AGAINST: no single OIDC library is both institution-backed and complete. The backed one had a token-forgery flaw disclosed in 2026 and does not list DPoP/PAR/mTLS; the complete one has 118 stars and one maintainer. Go is also poor at exporting an evaluator, so a custom engine means two implementations that could disagree on access decisions.

**Rust**
- FOR: best home for the decision engine. One evaluator codebase, or the Cedar reference implementation, runs in the server and inside other languages with identical semantics. Audited WebAuthn, strongest compile-time guarantees, small footprint.
- AGAINST: the solo engineer personally owns the most dangerous code: OIDC core and SAML would be self-written or months-old crates. Rauthy and Kanidm show that capable Rust teams still ship serious logic and parser bugs (26 repo advisories between them in 2026); memory safety does not address that class.

**Java/Kotlin (Spring)**
- FOR: the only OIDC provider library here maintained by a funded framework team, including DPoP, PAR, mTLS and multi-issuer guidance, plus the strongest SAML, LDAP and WebAuthn libraries, on a JDK LTS supported to 2030+.
- AGAINST: about 13 months of free support per Spring minor, with fixes for the old line enterprise-only; heaviest footprint; weakest export of a local evaluator; and it invites the question of why not extend Keycloak.

**Close calls**
1. *Third place: Java vs C#.* If DPoP is not required, OpenIddict on a .NET LTS may be the better solo experience, with calmer upgrades and an IdP-capable SAML library.
2. *Node.* oidc-provider has the broadest certification found. A split design (Node protocol front, other core) is possible but doubles operations and brings npm risk into the login path.
3. *Go vs Rust* depends mostly on one product question: **use an existing policy language, or invent one?** Existing leans Go. Own engine makes it a tie.
4. *Hybrid:* Go server plus a Rust/WASM evaluator hosted by wazero gives one evaluator everywhere and avoids cedar-go divergence. Cost: two toolchains for one person. Latency and memory of Cedar under wazero were **not measured**; that is the first spike to run.
5. *Neutral context:* existing organisational experience (mostly Rust projects) is a staffing fact, not a technical argument. It lowers ramp-up cost; it is excluded from all scores.

**Settle before deciding:** own engine or Cedar? Is DPoP/FAPI a requirement? Is FIPS a customer requirement? How early is SAML IdP needed? Which application languages need local evaluation first?

---------------------------------------------------------------------
# H. NOT VERIFIED / LIMITS
- CMVP status of the exact AWS-LC version aws-lc-rs binds; Bouncy Castle FIPS certificate.
- Whether Hydra is currently listed as certified.
- Argon2id in the .NET 11 BCL or recent JDKs. GraalVM shared-library constraints.
- Controlled cross-language idle memory and cold start; Cedar under WASM runtimes.
- regorus version discrepancy (crates.io 0.15.0 vs GitHub 0.10.2).
- sqlx SQL Server support; HTTP/3 in Spring/Quarkus.
- Octoverse 2026 figures come from secondary coverage.
- Zitadel v2 REST retention. npm incidents after 2026-07-15 were not systematically collected.
- Keycloak's refresh-token race (CVE-2026-1035) was seen only as a Red Hat Bugzilla search summary: https://bugzilla.redhat.com/show_bug.cgi?id=2430314
- README claims (conformance, audits) were read, not reproduced. No library was compiled, tested or code-audited.
- OSV counts for Hono, Fastify, echo and similar include adapters and middleware an IAM server may never enable.

---------------------------------------------------------------------
# APPENDIX A: REGISTRY SNAPSHOT (2026-12-29)
Format: version, publish date, licence, downloads (dl90 = 90 days, wk = week, dl = lifetime). Lookup errors omitted.
Caveats: some Go modules report old tags through the proxy (dex, zitadel, hydra); use the release versions in section A1. Crates named `oidc-provider` and `openid-client` are unrelated to the npm packages.

## crates
- [oxide-auth](https://crates.io/crates/oxide-auth) 0.6.1 2024-06-02 lic=MIT OR Apache-2.0 dl90=618821  rust=
- [openidconnect](https://crates.io/crates/openidconnect) 4.1.1 2026-12-29 lic=MIT dl90=7429874  rust=1.88
- [oauth2](https://crates.io/crates/oauth2) 5.1.0 2026-12-29 lic=MIT OR Apache-2.0 dl90=22913361  rust=1.71
- [jsonwebtoken](https://crates.io/crates/jsonwebtoken) 12.0.0 2026-11-13 lic=MIT dl90=94556214  rust=1.88.0
- [josekit](https://crates.io/crates/josekit) 0.11.1 2026-11-28 lic=MIT OR Apache-2.0 dl90=812108  rust=
- [jose](https://crates.io/crates/jose) 0.0.2 2025-04-26 lic=MIT OR Apache-2.0 dl90=11436  rust=1.84
- [jwt-simple](https://crates.io/crates/jwt-simple) 0.15.6 2026-12-17 lic=ISC dl90=1787770  rust=1.93
- [jwt-compact](https://crates.io/crates/jwt-compact) 0.8.0 2023-10-12 lic=Apache-2.0 dl90=161190  rust=1.65
- [webauthn-rs](https://crates.io/crates/webauthn-rs) 0.6.3 2026-12-10 lic=MPL-2.0 dl90=5203991  rust=1.89
- [webauthn-rs-core](https://crates.io/crates/webauthn-rs-core) 0.6.3 2026-12-10 lic=MPL-2.0 dl90=6457686  rust=1.89
- [passkey](https://crates.io/crates/passkey) 0.6.0 2026-10-01 lic=MIT OR Apache-2.0 dl90=722095  rust=1.87.0
- [aws-lc-rs](https://crates.io/crates/aws-lc-rs) 1.20.0 2026-12-12 lic=ISC AND (Apache-2.0 OR ISC) dl90=167525759  rust=1.71.0
- [aws-lc-fips-sys](https://crates.io/crates/aws-lc-fips-sys) 0.14.6 2026-12-17 lic=ISC AND (Apache-2.0 OR ISC) AND OpenSSL dl90=7655056  rust=1.71.0
- [ring](https://crates.io/crates/ring) 0.17.14 2025-03-11 lic=Apache-2.0 AND ISC dl90=320306418  rust=1.66.0
- [rustls](https://crates.io/crates/rustls) 0.23.49 2026-12-11 lic=Apache-2.0 OR ISC OR MIT dl90=374314610  rust=1.71
- [rustls-platform-verifier](https://crates.io/crates/rustls-platform-verifier) 0.7.1 2026-09-24 lic=MIT OR Apache-2.0 dl90=160584200  rust=1.85
- [openssl](https://crates.io/crates/openssl) 0.10.83 2026-12-19 lic=Apache-2.0 dl90=102676026  rust=1.80.0
- [x509-parser](https://crates.io/crates/x509-parser) 0.18.1 2026-02-05 lic=MIT OR Apache-2.0 dl90=99348040  rust=1.67.1
- [rcgen](https://crates.io/crates/rcgen) 0.14.12 2026-12-07 lic=MIT OR Apache-2.0 dl90=93165286  rust=1.88
- [argon2](https://crates.io/crates/argon2) 0.6.0 2026-08-27 lic=MIT OR Apache-2.0 dl90=46104880  rust=1.85
- [password-hash](https://crates.io/crates/password-hash) 0.6.1 2026-04-08 lic=MIT OR Apache-2.0 dl90=63345465  rust=1.85
- [rust-argon2](https://crates.io/crates/rust-argon2) 3.0.0 2025-07-17 lic=MIT/Apache-2.0 dl90=4467855  rust=
- [samael](https://crates.io/crates/samael) 0.1.0 2026-12-21 lic=MIT dl90=499710  rust=1.89
- [saml-rs](https://crates.io/crates/saml-rs) 0.12.0 2026-12-26 lic=MPL-2.0 dl90=109462  rust=1.89
- [bergshamra](https://crates.io/crates/bergshamra) 0.12.3 2026-12-15 lic=BSD-2-Clause dl90=241301  rust=1.89
- [xml-sec](https://crates.io/crates/xml-sec) 0.11.0 2026-12-26 lic=Apache-2.0 AND MIT dl90=67525  rust=1.92
- [ldap3](https://crates.io/crates/ldap3) 0.12.1 2025-09-18 lic=MIT/Apache-2.0 dl90=1763191  rust=
- [ldap3_proto](https://crates.io/crates/ldap3_proto) 0.9.0 2026-10-28 lic=MPL-2.0 dl90=211716  rust=1.85
- [scim-server](https://crates.io/crates/scim-server) 0.5.3 2025-09-21 lic=MIT dl90=11976  rust=
- [scim_v2](https://crates.io/crates/scim_v2) 1.1.0 2026-12-28 lic=MIT dl90=231364  rust=1.86
- [scim_proto](https://crates.io/crates/scim_proto) 1.12.4 2026-12-15 lic=MPL-2.0 dl90=14131  rust=1.99
- [sqlx](https://crates.io/crates/sqlx) 0.9.1 2026-11-18 lic=MIT OR Apache-2.0 dl90=76762907  rust=1.94.0
- [sea-orm](https://crates.io/crates/sea-orm) 2.0.4 2026-09-27 lic=MIT OR Apache-2.0 dl90=7242745  rust=1.94.0
- [diesel](https://crates.io/crates/diesel) 2.4.1 2026-12-04 lic=MIT OR Apache-2.0 dl90=15230735  rust=1.88.0
- [diesel-async](https://crates.io/crates/diesel-async) 0.10.1 2026-12-04 lic=MIT OR Apache-2.0 dl90=8713422  rust=1.88.0
- [tokio-postgres](https://crates.io/crates/tokio-postgres) 0.7.19 2026-12-03 lic=MIT OR Apache-2.0 dl90=38486749  rust=1.85
- [refinery](https://crates.io/crates/refinery) 0.10.0 2026-10-02 lic=MIT dl90=4283041  rust=1.92
- [tiberius](https://crates.io/crates/tiberius) 0.13.0 2026-09-25 lic=MIT/Apache-2.0 dl90=1590356  rust=1.88
- [cedar-policy](https://crates.io/crates/cedar-policy) 4.16.0 2026-12-16 lic=Apache-2.0 dl90=6107385  rust=1.89
- [regorus](https://crates.io/crates/regorus) 0.15.0 2026-11-09 lic=MIT AND Apache-2.0 AND BSD-3-Clause dl90=11995414  rust=
- [casbin](https://crates.io/crates/casbin) 3.0.0 2026-12-13 lic=Apache-2.0 dl90=1527665  rust=
- [axum](https://crates.io/crates/axum) 0.8.9 2026-04-14 lic=MIT dl90=220849775  rust=1.80
- [actix-web](https://crates.io/crates/actix-web) 4.25.1 2026-12-28 lic=MIT OR Apache-2.0 dl90=14730275  rust=1.89
- [axum-extra](https://crates.io/crates/axum-extra) 0.12.7 2026-12-22 lic=MIT dl90=18844189  rust=1.80
- [tower](https://crates.io/crates/tower) 0.5.3 2026-01-12 lic=MIT dl90=324099469  rust=1.64.0
- [tower-http](https://crates.io/crates/tower-http) 0.7.1 2026-08-31 lic=MIT dl90=300093925  rust=1.65
- [hyper](https://crates.io/crates/hyper) 1.13.1 2026-12-07 lic=MIT dl90=376465273  rust=1.63
- [h3](https://crates.io/crates/h3) 0.0.9 2026-12-10 lic=MIT dl90=2777814  rust=1.74
- [quinn](https://crates.io/crates/quinn) 0.11.12 2026-09-14 lic=MIT OR Apache-2.0 dl90=206655350  rust=1.85
- [salvo](https://crates.io/crates/salvo) 1.3.1 2026-12-28 lic=Apache-2.0 dl90=1073293  rust=1.95
- [poem](https://crates.io/crates/poem) 3.1.12 2025-07-28 lic=MIT OR Apache-2.0 dl90=942955  rust=1.85
- [rocket](https://crates.io/crates/rocket) 0.5.5 2026-12-27 lic=MIT OR Apache-2.0 dl90=1785042  rust=1.89
- [loco-rs](https://crates.io/crates/loco-rs) 1.4.0 2026-11-30 lic=Apache-2.0 dl90=237962  rust=1.94
- [tonic](https://crates.io/crates/tonic) 0.14.11 2026-12-16 lic=MIT dl90=133756118  rust=1.88
- [prost](https://crates.io/crates/prost) 0.14.6 2026-11-12 lic=Apache-2.0 dl90=216304642  rust=1.85
- [utoipa](https://crates.io/crates/utoipa) 6.0.0 2026-09-22 lic=MIT OR Apache-2.0 dl90=30878297  rust=1.88
- [aide](https://crates.io/crates/aide) 0.15.1 2025-08-19 lic=MIT OR Apache-2.0 dl90=3055437  rust=
- [opentelemetry](https://crates.io/crates/opentelemetry) 0.33.1 2026-10-09 lic=Apache-2.0 dl90=110653021  rust=1.75.0
- [tracing-opentelemetry](https://crates.io/crates/tracing-opentelemetry) 0.34.0 2026-09-23 lic=MIT dl90=77572927  rust=1.75.0
- [uniffi](https://crates.io/crates/uniffi) 0.33.0 2026-11-25 lic=MPL-2.0 dl90=10772702  rust=
- [wasm-bindgen](https://crates.io/crates/wasm-bindgen) 0.2.131 2026-12-24 lic=MIT OR Apache-2.0 dl90=237612974  rust=1.81
- [pyo3](https://crates.io/crates/pyo3) 0.30.1 2026-10-14 lic=MIT OR Apache-2.0 dl90=87417441  rust=1.85
- [napi](https://crates.io/crates/napi) 3.18.0 2026-12-22 lic=MIT dl90=21064245  rust=1.88
- [jni](https://crates.io/crates/jni) 0.22.5 2026-12-15 lic=MIT OR Apache-2.0 dl90=118091439  rust=1.85.0
- [wasmtime](https://crates.io/crates/wasmtime) 52.0.1 2026-12-22 lic=Apache-2.0 WITH LLVM-exception dl90=16631946  rust=1.98.0
- [extism](https://crates.io/crates/extism) 1.42.0 2026-12-07 lic=BSD-3-Clause dl90=289709  rust=
- [cbindgen](https://crates.io/crates/cbindgen) 0.29.4 2026-06-09 lic=MPL-2.0 dl90=23169247  rust=1.74
- [proptest](https://crates.io/crates/proptest) 1.12.0 2026-10-10 lic=MIT OR Apache-2.0 dl90=110860010  rust=1.88
- [cargo-audit](https://crates.io/crates/cargo-audit) 0.23.0 2026-11-10 lic=Apache-2.0 OR MIT dl90=5379142  rust=1.88
- [cargo-vet](https://crates.io/crates/cargo-vet) 0.10.5 2026-12-11 lic=Apache-2.0/MIT dl90=220555  rust=1.86
- [cargo-deny](https://crates.io/crates/cargo-deny) 0.22.3 2026-12-03 lic=MIT OR Apache-2.0 dl90=3483014  rust=1.95.0
- [cargo-auditable](https://crates.io/crates/cargo-auditable) 0.7.8 2026-11-25 lic=MIT OR Apache-2.0 dl90=859317  rust=
- [cargo-fuzz](https://crates.io/crates/cargo-fuzz) 0.13.2 2026-06-09 lic=MIT OR Apache-2.0 dl90=3612802  rust=
- [connectrpc](https://crates.io/crates/connectrpc) 0.10.0 2026-12-10 lic=Apache-2.0 dl90=3736142  rust=1.88
- [authkestra](https://crates.io/crates/authkestra) 0.17.1 2026-12-25 lic=MIT OR Apache-2.0 dl90=3659  rust=
- [huskarl](https://crates.io/crates/huskarl) 0.11.11 2026-11-17 lic=MIT OR Apache-2.0 dl90=7913  rust=1.92
- [oauth2-passkey](https://crates.io/crates/oauth2-passkey) 0.6.2 2026-11-24 lic=MIT OR Apache-2.0 dl90=96  rust=
- [openid-client](https://crates.io/crates/openid-client) 0.2.7 2025-07-02 lic=MIT dl90=268  rust=
- [oidc-provider](https://crates.io/crates/oidc-provider) 0.4.26 2026-03-23 lic=MIT dl90=7  rust=
- [tokio](https://crates.io/crates/tokio) 1.55.1 2026-12-27 lic=MIT dl90=408648636  rust=1.85
- [totp-rs](https://crates.io/crates/totp-rs) 6.0.0 2026-08-06 lic=MIT dl90=4807931  rust=1.88
- [askama](https://crates.io/crates/askama) 0.16.1 2026-09-04 lic=MIT OR Apache-2.0 dl90=22394548  rust=1.88
- [maud](https://crates.io/crates/maud) 0.28.0 2026-12-13 lic=MIT OR Apache-2.0 dl90=2902568  rust=

## go
- [github.com/zitadel/oidc/v3](https://pkg.go.dev/github.com/zitadel/oidc/v3) v3.57.1 2026-12-28
- [github.com/zitadel/zitadel](https://pkg.go.dev/github.com/zitadel/zitadel) v1.87.5 2022-12-20
- [github.com/ory/fosite](https://pkg.go.dev/github.com/ory/fosite) v0.49.0 2024-12-12
- [github.com/ory/hydra/v2](https://pkg.go.dev/github.com/ory/hydra/v2) v2.3.0 2025-01-17
- [github.com/ory/hydra](https://pkg.go.dev/github.com/ory/hydra) v1.11.10 2022-08-25
- [github.com/dexidp/dex](https://pkg.go.dev/github.com/dexidp/dex) v0.6.1 2016-09-29
- [github.com/luikyv/go-oidc](https://pkg.go.dev/github.com/luikyv/go-oidc) v0.27.0 2026-12-28
- [github.com/go-webauthn/webauthn](https://pkg.go.dev/github.com/go-webauthn/webauthn) v0.18.2 2026-09-19
- [github.com/lestrrat-go/jwx/v3](https://pkg.go.dev/github.com/lestrrat-go/jwx/v3) v3.6.0 2026-12-29
- [github.com/go-jose/go-jose/v4](https://pkg.go.dev/github.com/go-jose/go-jose/v4) v4.1.9 2026-11-05
- [github.com/golang-jwt/jwt/v5](https://pkg.go.dev/github.com/golang-jwt/jwt/v5) v5.4.0 2026-11-30
- [github.com/crewjam/saml](https://pkg.go.dev/github.com/crewjam/saml) v0.6.5 2026-12-23
- [github.com/russellhaering/gosaml2](https://pkg.go.dev/github.com/russellhaering/gosaml2) v0.13.0 2026-12-27
- [github.com/russellhaering/goxmldsig](https://pkg.go.dev/github.com/russellhaering/goxmldsig) v1.6.2 2026-12-27
- [github.com/zitadel/saml](https://pkg.go.dev/github.com/zitadel/saml) v0.4.2 2026-12-01
- [github.com/beevik/etree](https://pkg.go.dev/github.com/beevik/etree) v1.8.1 2026-09-23
- [github.com/go-ldap/ldap/v3](https://pkg.go.dev/github.com/go-ldap/ldap/v3) v3.4.15 2026-10-07
- [github.com/elimity-com/scim](https://pkg.go.dev/github.com/elimity-com/scim) v0.0.0-20261209071753-8fd06e39fd23 2026-12-09
- [github.com/cedar-policy/cedar-go](https://pkg.go.dev/github.com/cedar-policy/cedar-go) v1.9.5 2026-12-22
- [github.com/open-policy-agent/opa](https://pkg.go.dev/github.com/open-policy-agent/opa) v1.23.3 2026-12-16
- [github.com/openfga/openfga](https://pkg.go.dev/github.com/openfga/openfga) v1.23.1 2026-12-10
- [github.com/authzed/spicedb](https://pkg.go.dev/github.com/authzed/spicedb) v1.58.0 2026-12-14
- [github.com/jackc/pgx/v5](https://pkg.go.dev/github.com/jackc/pgx/v5) v5.14.1 2026-12-26
- [github.com/go-sql-driver/mysql](https://pkg.go.dev/github.com/go-sql-driver/mysql) v1.11.0 2026-11-27
- [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite) v1.64.0 2026-12-01
- [github.com/mattn/go-sqlite3](https://pkg.go.dev/github.com/mattn/go-sqlite3) v1.14.55 2026-12-13
- [github.com/ncruces/go-sqlite3](https://pkg.go.dev/github.com/ncruces/go-sqlite3) v0.39.1 2026-12-26
- [github.com/microsoft/go-mssqldb](https://pkg.go.dev/github.com/microsoft/go-mssqldb) v1.12.0 2026-11-17
- [github.com/pressly/goose/v3](https://pkg.go.dev/github.com/pressly/goose/v3) v3.30.2 2026-11-25
- [github.com/golang-migrate/migrate/v4](https://pkg.go.dev/github.com/golang-migrate/migrate/v4) v4.20.1 2026-09-09
- [github.com/sqlc-dev/sqlc](https://pkg.go.dev/github.com/sqlc-dev/sqlc) v1.32.0 2026-12-23
- [ariga.io/atlas](https://pkg.go.dev/ariga.io/atlas) v1.4.0 2026-11-17
- [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) v0.62.0 2026-12-15
- [github.com/alexedwards/argon2id](https://pkg.go.dev/github.com/alexedwards/argon2id) v1.0.0 2023-10-21
- [github.com/go-chi/chi/v5](https://pkg.go.dev/github.com/go-chi/chi/v5) v5.5.0 2026-10-14
- [github.com/labstack/echo/v5](https://pkg.go.dev/github.com/labstack/echo/v5) v5.5.0 2026-12-12
- [github.com/labstack/echo/v4](https://pkg.go.dev/github.com/labstack/echo/v4) v4.16.6 2026-11-20
- [github.com/gin-gonic/gin](https://pkg.go.dev/github.com/gin-gonic/gin) v1.13.0 2026-12-26
- [github.com/gofiber/fiber/v3](https://pkg.go.dev/github.com/gofiber/fiber/v3) v3.8.0 2026-12-14
- [connectrpc.com/connect](https://pkg.go.dev/connectrpc.com/connect) v1.21.1 2026-10-14
- [google.golang.org/grpc](https://pkg.go.dev/google.golang.org/grpc) v1.86.0 2026-12-11
- [github.com/quic-go/quic-go](https://pkg.go.dev/github.com/quic-go/quic-go) v0.67.0 2026-12-20
- [github.com/danielgtaylor/huma/v2](https://pkg.go.dev/github.com/danielgtaylor/huma/v2) v2.41.0 2026-11-17
- [go.opentelemetry.io/otel](https://pkg.go.dev/go.opentelemetry.io/otel) v1.48.0 2026-12-03
- [github.com/coreos/go-oidc/v3](https://pkg.go.dev/github.com/coreos/go-oidc/v3) v3.22.0 2026-12-03
- [golang.org/x/oauth2](https://pkg.go.dev/golang.org/x/oauth2) v0.38.0 2026-11-06
- [github.com/tetratelabs/wazero](https://pkg.go.dev/github.com/tetratelabs/wazero) v1.12.0 2026-05-28
- [github.com/google/cel-go](https://pkg.go.dev/github.com/google/cel-go) v0.30.0 2026-07-25
- [github.com/casbin/casbin/v2](https://pkg.go.dev/github.com/casbin/casbin/v2) v2.135.0 2025-12-09
- [golang.org/x/vuln](https://pkg.go.dev/golang.org/x/vuln) v1.11.0 2026-12-10
- [pgregory.net/rapid](https://pkg.go.dev/pgregory.net/rapid) v1.3.0 2026-03-30
- [github.com/a-h/templ](https://pkg.go.dev/github.com/a-h/templ) v0.3.1118 2026-11-12

## mvn
- [org.springframework.security:spring-security-oauth2-authorization-server](https://repo1.maven.org/maven2/org/springframework/security/spring-security-oauth2-authorization-server/) 7.2.1 2026-12-17 lic=Apache License, Version 2.0
- [org.springframework.security:spring-security-core](https://repo1.maven.org/maven2/org/springframework/security/spring-security-core/) 7.2.1 2026-12-17 lic=Apache License, Version 2.0
- [org.springframework.security:spring-security-webauthn](https://repo1.maven.org/maven2/org/springframework/security/spring-security-webauthn/) 7.2.1 2026-12-17 lic=Apache License, Version 2.0
- [org.springframework.boot:spring-boot](https://repo1.maven.org/maven2/org/springframework/boot/spring-boot/) 4.2.1 2026-12-17 lic=Apache License, Version 2.0
- [com.nimbusds:oauth2-oidc-sdk](https://repo1.maven.org/maven2/com/nimbusds/oauth2-oidc-sdk/) 11.39.1 2026-12-02 lic=Apache License, version 2.0
- [com.nimbusds:nimbus-jose-jwt](https://repo1.maven.org/maven2/com/nimbusds/nimbus-jose-jwt/) 10.11.1 2026-12-10 lic=The Apache Software License, Version 2.0
- [org.mitre:openid-connect-server](https://repo1.maven.org/maven2/org/mitre/openid-connect-server/) 1.3.4 2021-12-20 lic=?
- [com.yubico:webauthn-server-core](https://repo1.maven.org/maven2/com/yubico/webauthn-server-core/) 2.10.1 2026-10-09 lic=BSD-license
- [com.webauthn4j:webauthn4j-core](https://repo1.maven.org/maven2/com/webauthn4j/webauthn4j-core/) 0.32.1.RELEASE 2026-11-30 lic=The Apache Software License, Version 2.0
- [org.opensaml:opensaml-core](https://repo1.maven.org/maven2/org/opensaml/opensaml-core/) 4.0.1 2021-02-11 lic=?
- [org.apache.santuario:xmlsec](https://repo1.maven.org/maven2/org/apache/santuario/xmlsec/) 4.0.4 2025-04-07 lic=Apache-2.0
- [com.onelogin:java-saml](https://repo1.maven.org/maven2/com/onelogin/java-saml/) 2.9.0 2022-02-01 lic=?
- [org.springframework.security:spring-security-saml2-service-provider](https://repo1.maven.org/maven2/org/springframework/security/spring-security-saml2-service-provider/) 7.2.1 2026-12-17 lic=Apache License, Version 2.0
- [com.unboundid:unboundid-ldapsdk](https://repo1.maven.org/maven2/com/unboundid/unboundid-ldapsdk/) 7.0.7 2026-12-04 lic=Apache License, Version 2
- [com.unboundid.product.scim2:scim2-sdk-server](https://repo1.maven.org/maven2/com/unboundid/product/scim2/scim2-sdk-server/) 6.1.1 2026-12-03 lic=Apache License, Version 2.0
- [org.apache.directory.scimple:scim-server](https://repo1.maven.org/maven2/org/apache/directory/scimple/scim-server/) 1.0.0-M1 2024-01-09 lic=?
- [com.cedarpolicy:cedar-java](https://repo1.maven.org/maven2/com/cedarpolicy/cedar-java/) 4.11.0 2026-10-29 lic=The Apache License, Version 2.0
- [io.quarkus:quarkus-core](https://repo1.maven.org/maven2/io/quarkus/quarkus-core/) 4.0.2 2026-12-09 lic=?
- [io.quarkus:quarkus-oidc](https://repo1.maven.org/maven2/io/quarkus/quarkus-oidc/) 4.0.2 2026-12-09 lic=?
- [io.micronaut:micronaut-core](https://repo1.maven.org/maven2/io/micronaut/micronaut-core/) 5.3.3 2026-12-21 lic=The Apache Software License, Version 2.0
- [io.ktor:ktor-server-core](https://repo1.maven.org/maven2/io/ktor/ktor-server-core/) 3.6.3 2026-12-17 lic=The Apache Software License, Version 2.0
- [org.bouncycastle:bcprov-jdk18on](https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/) 1.87 2026-11-11 lic=Bouncy Castle Licence
- [org.bouncycastle:bc-fips](https://repo1.maven.org/maven2/org/bouncycastle/bc-fips/) 2.1.3 2026-07-19 lic=Bouncy Castle Licence
- [org.flywaydb:flyway-core](https://repo1.maven.org/maven2/org/flywaydb/flyway-core/) 13.15.0 2026-12-16 lic=?
- [org.liquibase:liquibase-core](https://repo1.maven.org/maven2/org/liquibase/liquibase-core/) 5.0.5 2026-12-09 lic=FSL-1.1-ALv2
- [org.postgresql:postgresql](https://repo1.maven.org/maven2/org/postgresql/postgresql/) 42.7.15 2026-11-23 lic=BSD-2-Clause
- [com.mysql:mysql-connector-j](https://repo1.maven.org/maven2/com/mysql/mysql-connector-j/) 26.10.0 2026-10-20 lic=The GNU General Public License, v2 with Universal FOSS Exception, v1.0
- [org.xerial:sqlite-jdbc](https://repo1.maven.org/maven2/org/xerial/sqlite-jdbc/) 3.55.0.0 2026-12-09 lic=The Apache Software License, Version 2.0
- [com.microsoft.sqlserver:mssql-jdbc](https://repo1.maven.org/maven2/com/microsoft/sqlserver/mssql-jdbc/) 14.1.1.jre11-preview 2026-12-08 lic=MIT License
- [org.jooq:jooq](https://repo1.maven.org/maven2/org/jooq/jooq/) 3.21.10 2026-11-17 lic=Apache License, Version 2.0
- [org.keycloak:keycloak-core](https://repo1.maven.org/maven2/org/keycloak/keycloak-core/) 26.8.4 2026-12-21 lic=?
- [de.mkammerer:argon2-jvm](https://repo1.maven.org/maven2/de/mkammerer/argon2-jvm/) 2.12 2025-03-04 lic=GNU Lesser General Public License, Version 3
- [io.opentelemetry:opentelemetry-api](https://repo1.maven.org/maven2/io/opentelemetry/opentelemetry-api/) 1.69.1 2026-12-17 lic=The Apache License, Version 2.0
- [com.styra.opa:opa-java-wasm](https://repo1.maven.org/maven2/com/styra/opa/opa-java-wasm/) 1.1.0 2026-06-29 lic=?
- [dev.openfga:openfga-sdk](https://repo1.maven.org/maven2/dev/openfga/openfga-sdk/) 0.11.2 2026-11-12 lic=Apache-2.0
- [com.authlete:authlete-java-common](https://repo1.maven.org/maven2/com/authlete/authlete-java-common/) 4.55 2026-12-19 lic=The Apache Software License, Version 2.0
- [net.jqwik:jqwik](https://repo1.maven.org/maven2/net/jqwik/jqwik/) 1.10.2 2026-10-10 lic=Eclipse Public License - v 2.0
- [org.graalvm.sdk:graal-sdk](https://repo1.maven.org/maven2/org/graalvm/sdk/graal-sdk/) 25.6.5.1 2026-11-24 lic=Universal Permissive License, Version 1.0
- [org.jetbrains.kotlin:kotlin-stdlib](https://repo1.maven.org/maven2/org/jetbrains/kotlin/kotlin-stdlib/) 2.5.0 2026-12-02 lic=Apache-2.0
- [org.apereo.cas:cas-server-core](https://repo1.maven.org/maven2/org/apereo/cas/cas-server-core/) 8.0.6 2026-12-17 lic=The Apache Software License, Version 2.0

## nuget
- [OpenIddict](https://www.nuget.org/packages/OpenIddict) 7.10.1 2026-12-03 lic=Apache-2.0 dl=34629594
- [OpenIddict.Server](https://www.nuget.org/packages/OpenIddict.Server) 7.10.1 2026-12-03 lic=Apache-2.0 dl=41857428
- [Duende.IdentityServer](https://www.nuget.org/packages/Duende.IdentityServer) 8.1.0 2026-12-07 lic=https://aka.ms/deprecateLicenseUrl dl=31776305
- [Duende.IdentityModel.OidcClient](https://www.nuget.org/packages/Duende.IdentityModel.OidcClient) 7.1.1 2026-10-16 lic=Apache-2.0 dl=5623395
- [Microsoft.IdentityModel.Tokens](https://www.nuget.org/packages/Microsoft.IdentityModel.Tokens) 8.26.0 2026-12-24 lic=MIT dl=5107941389
- [Microsoft.IdentityModel.JsonWebTokens](https://www.nuget.org/packages/Microsoft.IdentityModel.JsonWebTokens) 8.26.0 2026-12-24 lic=MIT dl=4582823809
- [Fido2](https://www.nuget.org/packages/Fido2) 4.3.3 2026-11-11 lic=MIT dl=12386909
- [Fido2.AspNet](https://www.nuget.org/packages/Fido2.AspNet) 4.3.3 2026-11-11 lic=MIT dl=6075763
- [Sustainsys.Saml2](https://www.nuget.org/packages/Sustainsys.Saml2) 2.12.0 2026-12-15 lic=MIT dl=19967998
- [ITfoxtec.Identity.Saml2](https://www.nuget.org/packages/ITfoxtec.Identity.Saml2) 4.23.1 2026-12-08 lic=BSD-3-Clause dl=19183705
- [Microsoft.IdentityModel.Tokens.Saml](https://www.nuget.org/packages/Microsoft.IdentityModel.Tokens.Saml) 8.26.0 2026-12-24 lic=MIT dl=224342788
- [Konscious.Security.Cryptography.Argon2](https://www.nuget.org/packages/Konscious.Security.Cryptography.Argon2) 1.3.1 2024-06-19 lic=MIT dl=17086535
- [Isopoh.Cryptography.Argon2](https://www.nuget.org/packages/Isopoh.Cryptography.Argon2) 2.0.0 2023-08-17 lic=https://aka.ms/deprecateLicenseUrl dl=5003916
- [libsodium](https://www.nuget.org/packages/libsodium) 1.0.23 2026-12-22 lic=ISC dl=46484755
- [NSec.Cryptography](https://www.nuget.org/packages/NSec.Cryptography) 26.4.0 2026-04-30 lic=MIT dl=24666834
- [System.DirectoryServices.Protocols](https://www.nuget.org/packages/System.DirectoryServices.Protocols) 11.0.1 2026-12-08 lic=MIT dl=310105947
- [Novell.Directory.Ldap.NETStandard](https://www.nuget.org/packages/Novell.Directory.Ldap.NETStandard) 4.1.0 2026-11-21 lic=MIT dl=25859226
- [Npgsql](https://www.nuget.org/packages/Npgsql) 11.0.0 2026-11-20 lic=PostgreSQL dl=1234439535
- [Pomelo.EntityFrameworkCore.MySql](https://www.nuget.org/packages/Pomelo.EntityFrameworkCore.MySql) 9.0.0 2025-08-17 lic=MIT dl=149661792
- [MySqlConnector](https://www.nuget.org/packages/MySqlConnector) 3.1.0 2026-12-25 lic=MIT dl=292293826
- [Microsoft.Data.Sqlite](https://www.nuget.org/packages/Microsoft.Data.Sqlite) 11.0.1 2026-12-08 lic=MIT dl=162304375
- [Microsoft.Data.SqlClient](https://www.nuget.org/packages/Microsoft.Data.SqlClient) 8.0.0 2026-11-26 lic=MIT dl=1894923734
- [Microsoft.EntityFrameworkCore](https://www.nuget.org/packages/Microsoft.EntityFrameworkCore) 11.0.1 2026-12-08 lic=MIT dl=2938051019
- [Dapper](https://www.nuget.org/packages/Dapper) 2.1.100 2026-11-20 lic=Apache-2.0 dl=885824069
- [dbup-core](https://www.nuget.org/packages/dbup-core) 6.1.1 2026-02-23 lic=MIT dl=89599297
- [FluentMigrator](https://www.nuget.org/packages/FluentMigrator) 8.0.1 2026-01-21 lic=Apache-2.0 dl=59759314
- [Microsoft.SystemForCrossDomainIdentityManagement](https://www.nuget.org/packages/Microsoft.SystemForCrossDomainIdentityManagement) 2.0.5.95 2017-05-26 lic=http://www.microsoft.com/license dl=452892
- [Grpc.AspNetCore](https://www.nuget.org/packages/Grpc.AspNetCore) 2.85.0 2026-10-29 lic=Apache-2.0 dl=264261467
- [OpenTelemetry](https://www.nuget.org/packages/OpenTelemetry) 1.22.0 2026-12-14 lic=Apache-2.0 dl=917278615
- [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography) 2.7.0 2026-07-30 lic=MIT dl=624087919
- [Microsoft.AspNetCore.Authentication.OpenIdConnect](https://www.nuget.org/packages/Microsoft.AspNetCore.Authentication.OpenIdConnect) 11.0.1 2026-12-08 lic=MIT dl=739222623
- [Microsoft.Identity.Web](https://www.nuget.org/packages/Microsoft.Identity.Web) 4.19.0 2026-12-10 lic=MIT dl=270599458
- [Auth0.AspNetCore.Authentication](https://www.nuget.org/packages/Auth0.AspNetCore.Authentication) 1.13.0 2026-12-21 lic=MIT dl=5940075
- [SharpFuzz](https://www.nuget.org/packages/SharpFuzz) 2.3.0 2026-06-16 lic=MIT dl=1057337
- [CsCheck](https://www.nuget.org/packages/CsCheck) 5.0.2 2026-11-29 lic=Apache-2.0 dl=3219467
- [FsCheck](https://www.nuget.org/packages/FsCheck) 3.6.1 2026-12-27 lic=BSD-3-Clause dl=21620014
- [OpenFga.Sdk](https://www.nuget.org/packages/OpenFga.Sdk) 0.10.5 2026-11-12 lic=Apache-2.0 dl=5752394
- [Casbin.NET](https://www.nuget.org/packages/Casbin.NET) 2.21.4 2026-12-15 lic=Apache-2.0 dl=2982236

## npm
- [oidc-provider](https://www.npmjs.com/package/oidc-provider) 9.16.4 2026-12-26 lic="MIT" wk=2810837 maint=1
- [oauth4webapi](https://www.npmjs.com/package/oauth4webapi) 3.8.9 2026-11-20 lic="MIT" wk=28678237 maint=1
- [openid-client](https://www.npmjs.com/package/openid-client) 6.9.1 2026-11-20 lic="MIT" wk=26371658 maint=1
- [jose](https://www.npmjs.com/package/jose) 6.3.1 2026-12-08 lic="MIT" wk=254422262 maint=1
- [better-auth](https://www.npmjs.com/package/better-auth) 1.7.32 2026-12-23 lic="MIT" wk=24817927 maint=1
- [@better-auth/oauth-provider](https://www.npmjs.com/package/@better-auth/oauth-provider) 1.7.32 2026-12-23 lic="MIT" wk=7049148 maint=2
- [@simplewebauthn/server](https://www.npmjs.com/package/@simplewebauthn/server) 14.2.1 2026-12-15 lic="MIT" wk=18302617 maint=1
- [@node-saml/node-saml](https://www.npmjs.com/package/@node-saml/node-saml) 5.3.0 2026-12-28 lic="MIT" wk=2526945 maint=2
- [@node-saml/passport-saml](https://www.npmjs.com/package/@node-saml/passport-saml) 5.1.1 2026-09-28 lic="MIT" wk=565036 maint=2
- [samlify](https://www.npmjs.com/package/samlify) 2.15.1 2026-10-21 lic="MIT" wk=3692173 maint=1
- [xml-crypto](https://www.npmjs.com/package/xml-crypto) 6.4.0 2026-10-14 lic="MIT" wk=9544356 maint=5
- [xml-encryption](https://www.npmjs.com/package/xml-encryption) 6.0.2 2026-10-16 lic="MIT" wk=3056501 maint=21
- [ldapts](https://www.npmjs.com/package/ldapts) 9.3.11 2026-12-22 lic="MIT" wk=1163364 maint=1
- [ldapjs](https://www.npmjs.com/package/ldapjs) 3.0.7 2023-12-01 lic="MIT" wk=386987 maint=4
- [scimmy](https://www.npmjs.com/package/scimmy) 1.3.5 2025-03-05 lic="MIT" wk=76102 maint=1
- [scim2-parse-filter](https://www.npmjs.com/package/scim2-parse-filter) 0.4.0 2026-12-23 lic="Unlicense" wk=324218 maint=1
- [@cedar-policy/cedar-wasm](https://www.npmjs.com/package/@cedar-policy/cedar-wasm) 4.16.0 2026-12-16 lic="Apache-2.0" wk=1299493 maint=4
- [@cedar-policy/authorization-for-expressjs](https://www.npmjs.com/package/@cedar-policy/authorization-for-expressjs) 0.3.0 2026-05-07 lic="Apache-2.0" wk=1070 maint=4
- [@open-policy-agent/opa-wasm](https://www.npmjs.com/package/@open-policy-agent/opa-wasm) 1.10.0 2024-11-08 lic="Apache-2.0" wk=177973 maint=3
- [casbin](https://www.npmjs.com/package/casbin) 5.51.1 2026-06-25 lic="Apache-2.0" wk=268237 maint=2
- [@casl/ability](https://www.npmjs.com/package/@casl/ability) 7.1.4 2026-12-01 lic="MIT" wk=2577883 maint=1
- [pg](https://www.npmjs.com/package/pg) 8.23.1 2026-09-30 lic="MIT" wk=119542918 maint=1
- [postgres](https://www.npmjs.com/package/postgres) 4.4.0 2026-12-26 lic="Unlicense" wk=45367986 maint=1
- [mysql2](https://www.npmjs.com/package/mysql2) 3.27.0 2026-12-15 lic="MIT" wk=28342494 maint=1
- [better-sqlite3](https://www.npmjs.com/package/better-sqlite3) 13.2.0 2026-11-14 lic="MIT" wk=18035898 maint=1
- [tedious](https://www.npmjs.com/package/tedious) 20.6.0 2026-12-16 lic="MIT" wk=8893087 maint=6
- [mssql](https://www.npmjs.com/package/mssql) 12.8.9 2026-12-17 lic="MIT" wk=5861510 maint=4
- [kysely](https://www.npmjs.com/package/kysely) 0.29.10 2026-12-17 lic="MIT" wk=35039265 maint=2
- [drizzle-orm](https://www.npmjs.com/package/drizzle-orm) 0.45.4 2026-10-08 lic="Apache-2.0" wk=58268700 maint=4
- [prisma](https://www.npmjs.com/package/prisma) 8.0.1 2026-12-22 lic="Apache-2.0" wk=26832053 maint=1
- [argon2](https://www.npmjs.com/package/argon2) 0.45.3 2026-12-12 lic="MIT" wk=3814475 maint=1
- [@node-rs/argon2](https://www.npmjs.com/package/@node-rs/argon2) 2.2.2 2026-10-06 lic="MIT" wk=3636594 maint=1
- [fastify](https://www.npmjs.com/package/fastify) 5.12.10 2026-12-15 lic="MIT" wk=25715785 maint=5
- [hono](https://www.npmjs.com/package/hono) 5.0.6 2026-12-26 lic="MIT" wk=128920825 maint=1
- [express](https://www.npmjs.com/package/express) 5.3.0 2026-10-09 lic="MIT" wk=209138736 maint=5
- [@nestjs/core](https://www.npmjs.com/package/@nestjs/core) 12.7.6 2026-12-22 lic="MIT" wk=24573001 maint=1
- [elysia](https://www.npmjs.com/package/elysia) 1.4.34 2026-12-19 lic="MIT" wk=2467376 maint=1
- [h3](https://www.npmjs.com/package/h3) 2.1.2 2026-12-18 lic="MIT" wk=44582595 maint=1
- [dpop](https://www.npmjs.com/package/dpop) 2.2.0 2026-12-09 lic="MIT" wk=2564319 maint=1
- [fast-check](https://www.npmjs.com/package/fast-check) 5.0.1 2026-12-17 lic="MIT" wk=67210860 maint=1
- [@opentelemetry/api](https://www.npmjs.com/package/@opentelemetry/api) 1.10.0 2026-10-20 lic="Apache-2.0" wk= maint=6
- [next-auth](https://www.npmjs.com/package/next-auth) 4.24.15 2026-07-20 lic="ISC" wk= maint=3
- [@auth/core](https://www.npmjs.com/package/@auth/core) 0.41.3 2026-07-20 lic="ISC" wk= maint=2
- [oidc-client-ts](https://www.npmjs.com/package/oidc-client-ts) 3.5.0 2026-03-13 lic="Apache-2.0" wk= maint=2
- [@azure/msal-browser](https://www.npmjs.com/package/@azure/msal-browser) 5.32.0 2026-12-18 lic="MIT" wk= maint=3
- [@auth0/auth0-spa-js](https://www.npmjs.com/package/@auth0/auth0-spa-js) 2.32.0 2026-12-16 lic="MIT" wk= maint=21
- [@auth0/nextjs-auth0](https://www.npmjs.com/package/@auth0/nextjs-auth0) 4.35.0 2026-12-15 lic="MIT" wk= maint=21
- [passport](https://www.npmjs.com/package/passport) 0.7.0 2023-11-27 lic="MIT" wk= maint=1
- [jsonwebtoken](https://www.npmjs.com/package/jsonwebtoken) 9.0.3 2025-12-04 lic="MIT" wk= maint=1
- [@openfga/sdk](https://www.npmjs.com/package/@openfga/sdk) 0.9.8 2026-11-12 lic="Apache-2.0" wk= maint=3
- [@authzed/authzed-node](https://www.npmjs.com/package/@authzed/authzed-node) 1.6.1 2025-10-06 lic="Apache-2.0" wk= maint=1
- [@ory/client](https://www.npmjs.com/package/@ory/client) 1.22.66 2026-07-28 lic="Apache-2.0" wk= maint=4
- [@zitadel/client](https://www.npmjs.com/package/@zitadel/client) 1.3.1 2025-07-28 lic="MIT" wk= maint=4
- [@clerk/backend](https://www.npmjs.com/package/@clerk/backend) 3.41.0 2026-12-18 lic="MIT" wk=8829340 maint=6
- [@supabase/auth-js](https://www.npmjs.com/package/@supabase/auth-js) 2.121.0 2026-12-21 lic="MIT" wk= maint=3
- [keycloak-js](https://www.npmjs.com/package/keycloak-js) 26.2.5 2026-10-27 lic="Apache-2.0" wk=1320469 maint=4
- [@connectrpc/connect](https://www.npmjs.com/package/@connectrpc/connect) 2.4.2 2026-12-19 lic="Apache-2.0" wk= maint=2
- [@openauthjs/openauth](https://www.npmjs.com/package/@openauthjs/openauth) 0.4.3 2025-03-04 lic=undefined wk= maint=2
- [react](https://www.npmjs.com/package/react) 19.3.1 2026-10-14 lic="MIT" wk= maint=2
- [vue](https://www.npmjs.com/package/vue) 3.5.48 2026-12-18 lic="MIT" wk=26942834 maint=2
- [svelte](https://www.npmjs.com/package/svelte) 5.63.0 2026-12-20 lic="MIT" wk= maint=3
- [solid-js](https://www.npmjs.com/package/solid-js) 2.0.6 2026-12-20 lic="MIT" wk=13618091 maint=1
- [@angular/core](https://www.npmjs.com/package/@angular/core) 22.3.4 2026-12-17 lic="MIT" wk= maint=2
- [htmx.org](https://www.npmjs.com/package/htmx.org) 2.0.11 2026-09-22 lic="0BSD" wk= maint=1
- [next](https://www.npmjs.com/package/next) 16.5.3 2026-12-17 lic="MIT" wk= maint=4
- [@sveltejs/kit](https://www.npmjs.com/package/@sveltejs/kit) 3.7.0 2026-12-22 lic="MIT" wk=5466536 maint=3
- [lit](https://www.npmjs.com/package/lit) 3.3.3 2026-05-14 lic="BSD-3-Clause" wk=9950121 maint=8
- [preact](https://www.npmjs.com/package/preact) 11.3.0 2026-12-05 lic="MIT" wk= maint=6
- [openapi-typescript](https://www.npmjs.com/package/openapi-typescript) 7.13.0 2026-02-11 lic="MIT" wk= maint=2
- [@hey-api/openapi-ts](https://www.npmjs.com/package/@hey-api/openapi-ts) 0.99.0 2026-06-22 lic="MIT" wk= maint=1
- [@openapitools/openapi-generator-cli](https://www.npmjs.com/package/@openapitools/openapi-generator-cli) 2.45.0 2026-12-24 lic="Apache-2.0" wk=1565000 maint=4
- [arctic](https://www.npmjs.com/package/arctic) 3.7.0 2025-05-21 lic="MIT" wk=1558517 maint=1
- [@oslojs/webauthn](https://www.npmjs.com/package/@oslojs/webauthn) 1.0.0 2024-09-19 lic="MIT" wk= maint=1
- [@ory/elements-react](https://www.npmjs.com/package/@ory/elements-react) 1.5.0 2026-11-30 lic="Apache License 2.0" wk=27492 maint=4

## pypi
- [Authlib](https://pypi.org/project/Authlib/) 1.10.0 2026-12-21 lic=BSD-3-Clause wk=44174786
- [oauthlib](https://pypi.org/project/oauthlib/) 4.0.1 2026-10-31 lic=BSD-3-Clause wk=52253380
- [joserfc](https://pypi.org/project/joserfc/) 1.8.0 2026-11-03 lic=BSD-3-Clause wk=47287062
- [PyJWT](https://pypi.org/project/PyJWT/) 2.15.1 2026-09-28 lic=MIT wk=189607497
- [python-jose](https://pypi.org/project/python-jose/) 3.5.0 2025-05-28 lic=MIT wk=5540168
- [webauthn](https://pypi.org/project/webauthn/) 3.1.0 2026-12-18 lic=BSD-3-Clause wk=4203155
- [pysaml2](https://pypi.org/project/pysaml2/) 7.5.5 2026-09-17 lic= wk=486967
- [python3-saml](https://pypi.org/project/python3-saml/) 1.16.0 2023-10-09 lic=MIT wk=1577659
- [signxml](https://pypi.org/project/signxml/) 5.6.1 2026-12-21 lic=Apache Software License wk=1223054
- [ldap3](https://pypi.org/project/ldap3/) 2.9.1 2021-07-18 lic=LGPL v3 wk=3826316
- [bonsai](https://pypi.org/project/bonsai/) 1.6.0 2026-11-30 lic=MIT wk=12955
- [scim2-server](https://pypi.org/project/scim2-server/) 0.11.0 2026-11-28 lic=Apache License wk=10321
- [scim2-models](https://pypi.org/project/scim2-models/) 0.12.7 2026-11-26 lic=Apache-2.0 wk=123838
- [django-oauth-toolkit](https://pypi.org/project/django-oauth-toolkit/) 3.4.2 2026-12-03 lic=Copyright (c) 2013, Massimilia wk=1139468
- [cedarpy](https://pypi.org/project/cedarpy/) 4.12.3 2026-12-21 lic= wk=974344
- [regopy](https://pypi.org/project/regopy/) 1.5.2 2026-07-06 lic=MIT wk=70658
- [argon2-cffi](https://pypi.org/project/argon2-cffi/) 25.1.0 2025-06-03 lic=MIT wk=20231418
- [fastapi](https://pypi.org/project/fastapi/) 0.170.1 2026-12-28 lic=MIT wk=133904866
- [django](https://pypi.org/project/django/) 6.1.4 2026-12-02 lic=BSD-3-Clause wk=11953278
- [msal](https://pypi.org/project/msal/) 1.40.0 2026-12-09 lic=MIT wk=39250799
- [pyoidc](https://pypi.org/project/pyoidc/) 0.1.0 2026-02-21 lic= wk=24
- [oidc-provider](https://pypi.org/project/oidc-provider/) 2.3.4 2022-01-31 lic=Apache 2.0 wk=14
- [auth0-python](https://pypi.org/project/auth0-python/) 6.12.1 2026-12-17 lic=MIT wk=1065804
- [openfga-sdk](https://pypi.org/project/openfga-sdk/) 0.11.0 2026-12-02 lic=Apache-2.0 wk=618016
- [authzed](https://pypi.org/project/authzed/) 1.25.0 2026-07-14 lic=Apache-2.0 wk=205765
- [ory-client](https://pypi.org/project/ory-client/) 1.22.106 2026-12-18 lic=Apache 2.0 wk=11671
- [fastapi-users](https://pypi.org/project/fastapi-users/) 15.0.5 2026-03-27 lic= wk=336198
- [django-allauth](https://pypi.org/project/django-allauth/) 65.23.4 2026-12-27 lic=MIT wk=1849021
- [cryptography](https://pypi.org/project/cryptography/) 51.0.1 2026-12-04 lic=Apache-2.0 OR BSD-3-Clause wk=347092519

## hex
- [boruta](https://hex.pm/packages/boruta) 2.3.9 2026-12-10 lic=MIT dl90=153652
- [oidcc](https://hex.pm/packages/oidcc) 3.9.2 2026-11-03 lic=Apache-2.0 dl90=287956
- [oauth2](https://hex.pm/packages/oauth2) 2.1.1 2026-06-03 lic=MIT dl90=874814
- [joken](https://hex.pm/packages/joken) 2.8.0 2026-11-13 lic=Apache-2.0 dl90=3054111
- [jose](https://hex.pm/packages/jose) 1.11.13 2026-10-26 lic=MIT dl90=5124832
- [wax_](https://hex.pm/packages/wax_) 0.7.2 2026-12-08 lic=Apache-2.0 dl90=568626
- [wax](https://hex.pm/packages/wax) 1.1.5 2026-07-21 lic=Apache-2.0 dl90=2384
- [samly](https://hex.pm/packages/samly) 1.4.0 2024-01-29 lic=MIT dl90=76789
- [assent](https://hex.pm/packages/assent) 0.4.0 2026-11-07 lic=MIT dl90=788801
- [guardian](https://hex.pm/packages/guardian) 2.6.1 2026-12-29 lic=MIT dl90=731219
- [phoenix](https://hex.pm/packages/phoenix) 1.8.19 2026-12-14 lic=MIT dl90=8327885
- [ash_authentication](https://hex.pm/packages/ash_authentication) 4.15.4 2026-12-10 lic=MIT dl90=466222
- [argon2_elixir](https://hex.pm/packages/argon2_elixir) 5.0.0 2026-11-23 lic=Apache-2.0 dl90=806252
- [ecto_sql](https://hex.pm/packages/ecto_sql) 3.15.0 2026-11-30 lic=Apache-2.0 dl90=7255175
- [esaml](https://hex.pm/packages/esaml) 4.6.0 2024-01-29 lic=BSD dl90=174695
- [exldap](https://hex.pm/packages/exldap) 0.7.0 2026-09-19 lic=MIT dl90=20192
- [rustler](https://hex.pm/packages/rustler) 0.38.0 2026-05-25 lic=MIT,Apache-2.0 dl90=1196467
- [paddle](https://hex.pm/packages/paddle) 0.1.4 2018-10-25 lic=MIT dl90=716

# APPENDIX B: OSV ADVISORY SNAPSHOT (2026-12-29)
Advisory URL pattern: https://osv.dev/vulnerability/<ID> . Up to six most recent advisories since 2025 per package.

```
crates.io	oxide-auth	total=0 2025=0 2026=0
crates.io	openidconnect	total=0 2025=0 2026=0
crates.io	jsonwebtoken	total=1 2025=0 2026=1
    2026-02-03 GHSA-h395-gr6q-cpjc CVE-2026-25537 MODERATE jsonwebtoken has Type Confusion that leads to potential authorization bypass
crates.io	josekit	total=0 2025=0 2026=0
crates.io	webauthn-rs	total=0 2025=0 2026=0
crates.io	webauthn-rs-core	total=1 2025=0 2026=1
    2026-05-06 GHSA-22w3-693w-x895  LOW webauthn-rs-core/webauthn-authenticator-rs: Origin validation mismatch possible when subdomains are allowed
crates.io	aws-lc-rs	total=0 2025=0 2026=0
crates.io	aws-lc-sys	total=5 2025=0 2026=5
    2026-03-20 GHSA-9f94-5g5w-gf6r CVE-2026-4428 HIGH CRL Distribution Point Scope Check Logic Error in AWS-LC
    2026-03-20 GHSA-394x-vwmw-crm3  HIGH AWS-LC X.509 Name Constraints Bypass via Wildcard/Unicode CN
    2026-03-03 GHSA-hfpc-8r3f-gw53 CVE-2026-3338 HIGH AWS-LC has PKCS7_verify Signature Validation Bypass
    2026-03-03 GHSA-65p9-r9h6-22vj CVE-2026-3337 HIGH AWS-LC has Timing Side-Channel in AES-CCM Tag Verification
    2026-03-03 GHSA-vw5v-4f2q-w9xf CVE-2026-3336 HIGH AWS-LC has PKCS7_verify Certificate Chain Validation Bypass
crates.io	ring	total=2 2025=2 2026=0
    2025-03-07 GHSA-4p46-pwfr-66x6 CVE-2025-4432 MODERATE Some AES functions may panic when overflow checking is enabled in ring
    2025-03-05 RUSTSEC-2025-0010   Versions of *ring* prior to 0.17 are unmaintained.
crates.io	rustls	total=7 2025=0 2026=5
    2026-10-27 GHSA-vp88-798v-h67f CVE-2026-123612 LOW rustls: ECH rejection can expose buffered application data to authenticated outer server before `ech_required` alert
    2026-10-27 GHSA-w44r-93j7-qv28 CVE-2026-123611 LOW rustls: An unauthenticated ServerHello poisons the per-name key-exchange record, so later ClientHellos carry only a classical X255
    2026-10-27 GHSA-c8m5-c952-6cm4 CVE-2026-123609 MODERATE Rustls: Session Debug formatting exposes TLS master secrets and resumption PSKs
    2026-10-27 GHSA-h2v8-394m-p7vv CVE-2026-123610 LOW Rustls: Brotli certificate decompression can allocate an attacker-controlled amount of memory up to 1 GiB before authentication.
    2026-10-05 GHSA-2mjx-qc3c-rqvc CVE-2026-123613 MODERATE Rustls: TLS 1.3 handshake messages incorrectly accepted across encryption level boundaries
crates.io	rustls-webpki	total=6 2025=0 2026=5
    2026-10-20 RUSTSEC-2026-0382 CVE-2026-111943  Certificate verification may accept distrusted intermediates
    2026-04-24 GHSA-82j2-j2ch-gfr8 CVE-2026-93599 HIGH rustls-webpki: Denial of service via panic on malformed CRL BIT STRING
    2026-04-16 GHSA-xgp8-3hg3-c2mh CVE-2026-93601 LOW webpki: Name constraints were accepted for certificates asserting a wildcard name
    2026-04-16 GHSA-965h-392x-2mh5 CVE-2026-93600 LOW webpki: Name constraints for URI names were incorrectly accepted
    2026-03-20 GHSA-pwjx-qhcg-rvj4 CVE-2026-93602 MODERATE webpki: CRLs not considered authoritative by Distribution Point due to faulty matching logic
crates.io	argon2	total=0 2025=0 2026=0
crates.io	samael	total=0 2025=0 2026=0
crates.io	saml-rs	total=0 2025=0 2026=0
crates.io	bergshamra	total=0 2025=0 2026=0
crates.io	ldap3	total=0 2025=0 2026=0
crates.io	sqlx	total=1 2025=0 2026=0
crates.io	cedar-policy	total=1 2025=0 2026=1
    2026-10-29 GHSA-c33x-vcv4-vg3g  LOW Cedar: JSON template is in scope missing slot-id validation allows link panic and decision divergence
crates.io	regorus	total=0 2025=0 2026=0
crates.io	axum	total=0 2025=0 2026=0
crates.io	actix-web	total=2 2025=0 2026=1
    2026-11-06 RUSTSEC-2026-0447 CVE-2026-128242  Compressed request bodies can exhaust memory before extractor limits apply
crates.io	actix-http	total=9 2025=0 2026=7
    2026-11-16 RUSTSEC-2026-0552 CVE-2026-150303  Bare LF in chunked trailers can consume pipelined requests or stall body decoding
    2026-11-16 RUSTSEC-2026-0553 CVE-2026-140392  Malformed quoted chunk extensions can end HTTP/1.1 request bodies early
    2026-11-16 RUSTSEC-2026-0554 CVE-2026-140393  Partial requests on keep-alive connections can bypass the request header timeout
    2026-11-06 RUSTSEC-2026-0446 CVE-2026-134342  Request smuggling through malformed chunked request trailers
    2026-11-06 RUSTSEC-2026-0448 CVE-2026-128242  Unbounded decompression can exhaust memory and CPU resources
    2026-11-06 RUSTSEC-2026-0455 CVE-2026-134341  Large-window Brotli bodies bypass decompression memory limits
crates.io	hyper	total=7 2025=0 2026=0
crates.io	h2	total=4 2025=0 2026=1
    2026-08-17 RUSTSEC-2026-0258   h2 unbounded empty DATA frames
crates.io	tokio	total=7 2025=1 2026=2
    2026-10-23 GHSA-5wjr-9356-4wc8 CVE-2026-115567 MODERATE Tokio: Race condition in `tokio::time::Interval`
    2026-10-13 RUSTSEC-2026-0386   `AsyncFd::new` and related constructors violate I/O safety
    2025-04-07 GHSA-rr8g-9fpq-6wmg  LOW Tokio broadcast channel calls clone in parallel, but does not require `Sync`
crates.io	tower-http	total=2 2025=0 2026=0
crates.io	tonic	total=1 2025=0 2026=0
crates.io	openssl	total=18 2025=2 2026=8
    2026-05-19 GHSA-phqj-4mhp-q6mq CVE-2026-45784 MODERATE rust-openssl: Potential out-of-bounds write in `CipherCtxRef::cipher_update_inplace` for AES-KW-PAD ciphers
    2026-05-07 GHSA-xv59-967r-8726 CVE-2026-44662 MODERATE rust-openssl vulnerable to heap buffer overflow when encrypting with AES key-wrap-with-padding
    2026-05-05 GHSA-xp3w-r5p5-63rr CVE-2026-42327 HIGH rust-openssl has undefined behavior in X509Ref::ocsp_responders for certificates with non-UTF-8 OCSP URLs
    2026-04-22 GHSA-pqf5-4pqq-29f5 CVE-2026-41676 HIGH rust-openssl: Deriver::derive and PkeyCtxRef::derive can overflow short buffers on OpenSSL 1.1.1
    2026-04-22 GHSA-xmgf-hq76-4vx2 CVE-2026-41677 LOW rust-opennssl has an Out-of-bounds read in PEM password callback when returning an oversized length
    2026-04-22 GHSA-8c75-8mhr-p7r9 CVE-2026-41678 HIGH rust-openssl has incorrect bounds assertion in aes key wrap
crates.io	quinn-proto	total=12 2025=0 2026=10
    2026-09-30 RUSTSEC-2026-0523   MAX_STREAM_DATA frame can open streams beyond the stream limit
    2026-09-30 RUSTSEC-2026-0524   Long Retry token can panic or exhaust memory in a QUIC client
    2026-09-14 RUSTSEC-2026-0338   Remote peer can panic quinn-proto with zero-length STREAM frames during unordered reads
    2026-09-14 RUSTSEC-2026-0340 CVE-2026-145176  Peer minimum ACK delay can panic quinn-proto when ACK_FREQUENCY transmission is enabled
    2026-09-14 RUSTSEC-2026-0343   Outgoing datagram buffer accounting can panic the sender in quinn-proto
    2026-08-17 RUSTSEC-2026-0339   Unbounded growth of pending connection ID retirements in quinn-proto
crates.io	rsa	total=2 2025=0 2026=1
    2026-01-06 GHSA-9c48-w39g-hm26 CVE-2026-21895 LOW rsa crate has potential panic on a prime being equal to 1
Go	github.com/zitadel/oidc/v3	total=1 2025=0 2026=1
    2026-12-09 GO-2026-6822   GHSA-j8gq-92xf-382c in github.com/zitadel/oidc
Go	github.com/ory/fosite	total=4 2025=0 2026=0
Go	github.com/ory/hydra/v2	total=1 2025=0 2026=1
    2026-03-20 GHSA-r9w3-57w2-gch2 CVE-2026-33504 HIGH Ory Hydra has a SQL injection via forged pagination tokens
Go	github.com/ory/hydra	total=3 2025=0 2026=1
    2026-03-20 GHSA-r9w3-57w2-gch2 CVE-2026-33504 HIGH Ory Hydra has a SQL injection via forged pagination tokens
Go	github.com/dexidp/dex	total=4 2025=0 2026=1
    2026-06-09 GHSA-7qjx-gp9h-65qj  HIGH Dex: Token-exchange endpoint is missing AllowedConnectors enforcement
Go	github.com/luikyv/go-oidc	total=0 2025=0 2026=0
Go	github.com/go-webauthn/webauthn	total=0 2025=0 2026=0
Go	github.com/lestrrat-go/jwx/v3	total=0 2025=0 2026=0
Go	github.com/go-jose/go-jose/v4	total=7 2025=1 2026=5
    2026-12-09 GO-2026-6813   Panics in JSON parsing and CBC-HMAC processing in github.com/go-jose/go-jose
    2026-10-28 GHSA-vvm8-gf78-28g4 CVE-2026-116586 MODERATE Go JOSE: Panics in JSON parsing
    2026-10-28 GHSA-4w3g-jfj2-cw2q CVE-2026-116585 MODERATE Go JOSE: Panic during CBC-HMAC processing
    2026-10-27 GHSA-mgcc-cww5-fp2q CVE-2026-116587 HIGH Go JOSE: DoS when parsing JWKs that contain RSA keys
    2026-04-03 GHSA-78h2-9frx-2jm8 CVE-2026-34986 HIGH Go JOSE Panics in JWE decryption
    2025-02-24 GHSA-c6gw-w398-hv78 CVE-2025-27144 MODERATE DoS in go-jose Parsing
Go	github.com/golang-jwt/jwt/v5	total=1 2025=1 2026=0
    2025-03-21 GHSA-mh63-6h87-95cp CVE-2025-30204 HIGH jwt-go allows excessive memory allocation during header parsing
Go	github.com/crewjam/saml	total=5 2025=0 2026=1
    2026-11-05 GO-2026-6909   Nil-pointer panic in validateAssertion and namespace-blind Subject.NameID in github.com/crewjam/saml
Go	github.com/russellhaering/gosaml2	total=9 2025=0 2026=5
    2026-12-09 GO-2026-6819   Allocation amplification via XML round-trip validation in github.com/russellhaering/gosaml2
    2026-12-09 GO-2026-6820   Unsigned SAML LogoutResponse acceptance in github.com/russellhaering/gosaml2
    2026-11-19 GHSA-5hj8-q7fv-qrj6 CVE-2026-128073 HIGH gosaml2: Unauthenticated panic decrypting an EncryptedAssertion with a short or empty CipherValue
    2026-03-18 GHSA-pcgw-qcv5-h8ch  HIGH Unsigned SAML LogoutRequest Acceptance in gosaml2
    2026-03-18 GHSA-hwqm-qvj9-4jr2  HIGH gosaml2 CBC Padding Panic — Unauthenticated Process Crash
Go	github.com/russellhaering/goxmldsig	total=6 2025=0 2026=2
    2026-12-09 GO-2026-6821   Quadratic memory amplification in SignedInfo canonicalization in github.com/russellhaering/goxmldsig
    2026-03-18 GHSA-479m-364c-43vc CVE-2026-33487 HIGH validateSignature Loop Variable Capture Signature Bypass in goxmldsig
Go	github.com/zitadel/saml	total=0 2025=0 2026=0
Go	github.com/zitadel/zitadel	total=55 2025=12 2026=24
    2026-12-09 GHSA-93hm-8q29-c8cr CVE-2026-105214 LOW ZITADEL: Server-Side Request Forgery (SSRF) in Organization Domain HTTP Verification
    2026-12-09 GHSA-45f2-5q3r-xgg6 CVE-2026-105212 CRITICAL ZITADEL: Unauthenticated account takeover via passkey enrollment on Login V1 and Login V2
    2026-12-09 GHSA-738m-7888-jfv8 CVE-2026-105215 CRITICAL ZITADEL: Unauthenticated Account Pre-Hijacking via Forged External Identity Provider Callback in Login V1
    2026-09-24 GHSA-9993-rfwp-rhwf CVE-2026-85056 HIGH ZITADEL: MFA bypass via session reuse in Login V2
    2026-09-24 GHSA-fgmf-7rf8-m6vf CVE-2026-85057 HIGH ZITADEL: Actions V1 sandbox escape: host file read via require()
    2026-09-14 GHSA-v859-c572-qh5p CVE-2026-76081 MODERATE ZITADEL: Improper Role Revocation on Granted Projects during Multiple Role Deletions
Go	github.com/go-ldap/ldap/v3	total=0 2025=0 2026=0
Go	github.com/cedar-policy/cedar-go	total=0 2025=0 2026=0
Go	github.com/open-policy-agent/opa	total=6 2025=1 2026=0
    2025-05-01 GHSA-6m8w-jc87-6cr7 CVE-2025-46569 HIGH OPA server Data API HTTP path injection of Rego
Go	github.com/openfga/openfga	total=28 2025=6 2026=10
    2026-12-01 GHSA-637h-v79h-mvqf CVE-2026-137181 HIGH OpenFGA: Request timeouts can cause OpenFGA to grant unauthorized access
    2026-09-16 GHSA-g3pg-frfm-pr2m CVE-2026-61709 MODERATE OpenFGA: ListUsers returns a deliberately-excluded user when a `but not` exclusion under a type-bound wildcard is intersected (`an
    2026-06-19 GHSA-hcxc-wf8j-23hv CVE-2026-55689 MODERATE OpenFGA: OIDC audience validation skipped when --authn-oidc-audience is unset
    2026-06-18 GHSA-cf98-j28v-49v6 CVE-2026-55170 LOW OpenFGA Improper Policy Enforcement
    2026-06-11 GHSA-8396-jffm-qx4w CVE-2026-48096 MODERATE OpenFGA has cache-key delimiter injection in shared-iterator and v2 iterator that caches enables intra-store authorization-decisio
    2026-04-22 GHSA-57j5-qwp2-vqp6 CVE-2026-41131 MODERATE OpenFGA has Improper Policy Enforcement
Go	github.com/authzed/spicedb	total=18 2025=3 2026=6
    2026-12-16 GO-2026-7125   Improper IPv4-mapped IPv6 handling in in_cidr caveat in github.com/authzed/spicedb
    2026-11-23 GO-2026-6992   Expired relationships included in permission checks in github.com/authzed/spicedb
    2026-06-19 GHSA-4vrg-r928-h5vv CVE-2026-55866 LOW SpiceDB: Checks involving relations with caveats can result in unconditional permission when conditional permission is expected
    2026-05-21 GHSA-mqcf-gqvg-rmhm CVE-2026-46668 LOW SpiceDB: Caveat structures with nested lists can result in improper cache reuse
    2026-04-14 GHSA-jf4f-rr2c-9m58 CVE-2026-40091 MODERATE SpiceDB's SPICEDB_DATASTORE_CONN_URI is leaked on startup logs
    2026-02-06 GHSA-vhvq-fv9f-wh4q  LOW LookupResources Cursor section tampering can crash SpiceDB process via tuple.MustParse panic
Go	github.com/jackc/pgx/v5	total=5 2025=0 2026=3
    2026-04-22 GHSA-j88v-2chj-qfwx CVE-2026-41889 LOW pgx: SQL Injection via placeholder confusion with dollar quoted string literals
    2026-04-07 GHSA-xgrm-4fwx-7qm8 CVE-2026-33815 CRITICAL pgx contains memory-safety vulnerability
    2026-04-07 GHSA-9jj7-4m8r-rfcm CVE-2026-33816 CRITICAL Memory-safety vulnerability in github.com/jackc/pgx/v5.
Go	stdlib	total=188 2025=24 2026=59
    2026-12-08 GO-2026-7037 CVE-2026-97048  Excessive allocations in media type parsing in net/http, net/http/httputil, and mime/multipart
    2026-12-08 GO-2026-7038 CVE-2026-97050  Excessive memory consumption from unused JSON errors in decoding in encoding/json
    2026-12-08 GO-2026-7039 CVE-2026-97049  Small field names can pin large Content-Disposition headers in memory in mime/multipart
Go	golang.org/x/crypto	total=32 2025=4 2026=17
    2026-09-02 GO-2026-6354 CVE-2026-78662  Prevent DoS on deadlocked undecided channel in golang.org/x/crypto/ssh
    2026-09-02 GO-2026-6355 CVE-2026-56855  Prevent DoS on deadlocked established channel in golang.org/x/crypto/ssh
    2026-08-28 GO-2026-6303 CVE-2026-56854  Source-address critical option not enforced for non-public-key auth callbacks in golang.org/x/crypto/ssh
    2026-07-07 GO-2026-5932   The golang.org/x/crypto/openpgp package is unmaintained, unsafe by design, and has known security issues
    2026-06-25 GHSA-x527-x647-q7gg CVE-2026-46595 CRITICAL golang.org/x/crypto: Invoking VerifiedPublicKeyCallback permissions skip enforcement
    2026-06-25 GHSA-5cgq-3rg8-m6cv CVE-2026-42508 CRITICAL golang.org/x/crypto vulnerable to auth bypass via unenforced @revoked status
Go	github.com/go-chi/chi/v5	total=7 2025=1 2026=6
    2026-12-09 GO-2026-6824 CVE-2026-118681  Route context mutation in SupressNotFound middleware in github.com/go-chi/chi
    2026-10-23 GHSA-j6qf-3m9c-vwj3 CVE-2026-114437 MODERATE chi: Client IP spoofing in ClientIPFromXFF via X-Forwarded-For
    2026-07-24 GO-2026-5775 CVE-2026-72817  Chi Middleware vulnerable to IP spoofing via X-Forwarded-For header in github.com/go-chi/chi
    2026-06-25 GHSA-3fxj-6jh8-hvhx CVE-2026-72815 MODERATE chi Has an IP Spoofing Vulnerability in `middleware.RealIP`
    2026-06-25 GHSA-rjr7-jggh-pgcp CVE-2026-72816 HIGH chi's RealIP Middleware allows IP spoofing via unvalidated X-Forwarded-For header
    2026-01-14 GHSA-mqqf-5wvp-8fh8 CVE-2025-69725 MODERATE chi has an open redirect vulnerability in the RedirectSlashes middleware
Go	github.com/labstack/echo/v4	total=17 2025=0 2026=15
    2026-10-28 GHSA-2ffq-g2xg-c22p CVE-2026-118657 MODERATE Echo: HTTPS Redirect and HSTS Bypass via Unconditional Trust of Forwarded Scheme Headers
    2026-10-28 GHSA-3pmx-cf9f-34xr CVE-2026-118654 MODERATE Echo static file middleware route protection bypass via encoded dot-dot traversal
    2026-10-28 GHSA-xwq5-6cqp-vx96 CVE-2026-118655 MODERATE Echo has a Static Middleware Double-Unescape Path Traversal
    2026-10-28 GHSA-v753-g4cw-jm48 CVE-2026-118656 MODERATE Echo has Open Redirect via Control-Character Prefix Defeating sanitizeURI
    2026-10-28 GHSA-23wf-92cp-8pcj CVE-2026-118658 MODERATE Echo has Arbitrary Scheme Injection in WWWRedirect/NonWWWRedirect Middlewares via X-Forwarded-Proto
    2026-10-28 GHSA-375p-5qhx-8wq4 CVE-2026-118650 HIGH Echo's middleware.Static: `%2F`-encoded path bypasses route/group middleware guarding a statically-served path
Go	github.com/gin-gonic/gin	total=5 2025=0 2026=0
Go	github.com/gofiber/fiber/v2	total=13 2025=2 2026=5
    2026-10-30 GHSA-g5jq-qmqr-qrwf CVE-2026-119285 MODERATE Fiber: CORS wildcard origins matched without a dot boundary, allowing credentialed cross-origin reads
    2026-07-02 GHSA-gcfq-8gqf-4876 CVE-2026-45045 MODERATE GoFiber Vulnerable to X-Real-IP Spoofing via Header.Add() in BalancerForward
    2026-05-05 GHSA-qjv7-627w-8qjv CVE-2026-42554 MODERATE Fiber vulnerable to XSS in AutoFormat Content Negotiation
    2026-02-24 GHSA-mrq8-rjmw-wpq3 CVE-2026-25882 MODERATE Fiber has a Denial of Service Vulnerability via Route Parameter Overflow
    2026-02-09 GHSA-68rr-p4fp-j59v CVE-2025-66630 CRITICAL Fiber has an insecure fallback in utils.UUIDv4() / utils.UUID() — predictable / zero‑UUID on crypto/rand failure
    2025-08-05 GHSA-qx2q-88mx-vhg7 CVE-2025-54801 HIGH Fiber Crashes in BodyParser Due to Unvalidated Large Slice Index in Decoder
Go	google.golang.org/grpc	total=7 2025=0 2026=5
    2026-09-08 GHSA-2v4p-qf9q-27wj CVE-2026-84445 HIGH gRPC-Go xDS servers: Denial of Service (DoS) via crash due to missing `:authority` and `Host` headers
    2026-09-08 GHSA-qc2q-p7wx-3px3 CVE-2026-84303 MODERATE gRPC-Go: xDS RBAC HTTP Filter bypass via mixed-case Header Matching and gRFC A41 validation evasion
    2026-09-01 GHSA-vp52-pcj8-j9qc CVE-2026-84304 HIGH gRPC-Go: Heap Memory Exhaustion (OOM) via HTTP/2 DATA Frame Fragmentation
    2026-07-21 GHSA-hrxh-6v49-42gf  HIGH gRPC-Go: xDS RBAC and HTTP/2 Vulnerabilities
    2026-03-18 GHSA-p77j-4mvh-x3m3 CVE-2026-33186 CRITICAL gRPC-Go has an authorization bypass via missing leading slash in :path
Go	connectrpc.com/connect	total=0 2025=0 2026=0
Go	github.com/quic-go/quic-go	total=8 2025=3 2026=1
    2026-06-03 GHSA-vvgj-x9jq-8cj9 CVE-2026-40898 MODERATE quic-go: HTTP/3 QPACK Trailer Expansion Memory Exhaustion 
    2025-12-11 GHSA-g754-hx8w-x2g6 CVE-2025-64702 MODERATE quic-go HTTP/3 QPACK Header Expansion DoS
    2025-10-10 GHSA-47m2-4cr7-mhcw CVE-2025-59530 HIGH quic-go: Panic occurs when queuing undecryptable packets after handshake completion
    2025-06-03 GHSA-j972-j939-p2v3 CVE-2025-29785 HIGH quic-go Has Panic in Path Probe Loss Recovery Handling
Maven	org.springframework.security:spring-security-oauth2-authorization-server	total=3 2025=0 2026=2
    2026-08-27 GHSA-vj7f-9q44-g5xv CVE-2026-59276 MODERATE Spring Security uses non-constant-time comparisons for security-sensitive values
    2026-06-10 GHSA-4r8w-73jc-3m7q CVE-2026-41008 MODERATE Spring Security OAuth2 Authorization Server: Authorization endpoint performs insufficient validation of the request_uri parameter
Maven	org.springframework.security:spring-security-core	total=32 2025=3 2026=4
    2026-08-27 GHSA-vj7f-9q44-g5xv CVE-2026-59276 MODERATE Spring Security uses non-constant-time comparisons for security-sensitive values
    2026-04-22 GHSA-vxf7-qj7q-83fh CVE-2026-22746 LOW Spring Security Vulnerable to User Attribute Enumeration when Using DaoAuthenticationProvider
    2026-04-21 GHSA-x2wq-9x2f-fhj7 CVE-2026-22751 MODERATE Spring Security Core has a TOCTOU race condition when One-Time Token login with JdbcOneTimeTokenService is configured
    2026-01-22 GHSA-vqxh-445g-37fc CVE-2025-22234 MODERATE Spring Security has a broken timing attack mitigation implemented in DaoAuthenticationProvide
    2025-09-16 GHSA-8v5q-rhf3-jphm CVE-2025-41248 HIGH Spring Security annotation detection mechanism has authorization bypass
    2025-05-21 GHSA-9pp5-9c7g-4r83 CVE-2025-41232 CRITICAL Spring Security authorization bypass for method security annotations on private methods
Maven	org.springframework.security:spring-security-web	total=9 2025=0 2026=6
    2026-12-02 GHSA-jvvm-h938-83p5 CVE-2026-59273 MODERATE Spring Security ELRequestMatcher permits code execution through unrestricted SpEL evaluation
    2026-08-27 GHSA-vj7f-9q44-g5xv CVE-2026-59276 MODERATE Spring Security uses non-constant-time comparisons for security-sensitive values
    2026-06-10 GHSA-293q-567p-wmwq CVE-2026-47838 MODERATE Spring Security Vulnerable to Unauthorized User Impersonation when Using X.509 Client Certificates
    2026-06-10 GHSA-x2r2-rvhq-2mqv CVE-2026-41706 MODERATE Spring Security: Open Redirect via Unvalidated Post-Login Redirect URL Stored in CookieRequestCache
    2026-04-22 GHSA-2jrg-rf5x-568g CVE-2026-22747 MODERATE Spring Security Vulnerable to Unauthorized User Impersonation when Using X.509 Client Certificates
    2026-03-20 GHSA-mf92-479x-3373 CVE-2026-22732 CRITICAL Spring Security HTTP Headers Are not Written Under Some Conditions
Maven	org.springframework.boot:spring-boot	total=5 2025=1 2026=2
    2026-04-28 GHSA-wwpq-f5c3-7hvx CVE-2026-40973 HIGH Spring Boot accepts predictable temp directory without ownership verification
    2026-04-28 GHSA-8v8j-3hxp-93wr CVE-2026-40976 CRITICAL Spring Boot's default security filter chain has no authorization rule with Actuator but without Health
    2025-04-28 GHSA-rc42-6c7j-7h5r CVE-2025-22235 HIGH Spring Boot EndpointRequest.to() creates wrong matcher if actuator endpoint is not exposed
Maven	com.nimbusds:oauth2-oidc-sdk	total=0 2025=0 2026=0
Maven	com.nimbusds:nimbus-jose-jwt	total=6 2025=1 2026=0
    2025-07-11 GHSA-xwmg-2g98-w7v9 CVE-2025-53864 MODERATE Nimbus JOSE + JWT is vulnerable to DoS attacks when processing deeply nested JSON
Maven	com.yubico:webauthn-server-core	total=0 2025=0 2026=0
Maven	com.webauthn4j:webauthn4j-core	total=0 2025=0 2026=0
Maven	org.opensaml:opensaml-core	total=0 2025=0 2026=0
Maven	org.apache.santuario:xmlsec	total=8 2025=0 2026=0
Maven	com.onelogin:java-saml	total=0 2025=0 2026=0
Maven	com.cedarpolicy:cedar-java	total=3 2025=0 2026=3
    2026-07-28 GHSA-4r9r-4425-74p7 CVE-2026-55771 HIGH Cedar-Java has policy injection, type confusion, and incorrect equality comparison vulnerabilities
    2026-06-19 GHSA-qmch-v2q9-wg4p CVE-2026-55773 HIGH CedarJava has policy injection vulnerability
    2026-06-19 GHSA-93g4-m6xv-cmvr CVE-2026-55772 HIGH CedarJava has type confusion vulnerability 
Maven	io.quarkus:quarkus-vertx-http	total=5 2025=0 2026=2
    2026-07-29 GHSA-qcxp-gm7m-4j5v CVE-2026-50559 HIGH Quarkus: Authentication/Authorization Bypass via Advanced Path Normalization Vulnerabilities
    2026-05-04 GHSA-rc95-pcm8-65v9 CVE-2026-39852 HIGH Quarkus has Authentication/Authorization bypasses
Maven	io.micronaut:micronaut-http-server-netty	total=2 2025=0 2026=0
Maven	io.ktor:ktor-server-core	total=0 2025=0 2026=0
Maven	org.bouncycastle:bcprov-jdk18on	total=13 2025=1 2026=6
    2026-08-03 GHSA-qp49-qgx5-5m26 CVE-2026-13506 HIGH Bouncy Castle: Lazy ASN.1 sequence forcing resets nesting-depth guard
    2026-08-03 GHSA-cggx-vw4r-j93f CVE-2026-12860 HIGH Bouncy Castle Java RSA PKCS#1 verification skips final hash bytes for NULL-omitted DigestInfo
    2026-08-03 GHSA-9pwp-9qqc-pr26 CVE-2026-8763 CRITICAL Bouncy Castle: Name Constraints bypass via trailing dot in rfc822Name and URI
    2026-04-17 GHSA-p93r-85wp-75v3 CVE-2026-5598 HIGH Bouncy Castle Has Covert Timing Channel Vulnerability
    2026-04-17 GHSA-c3fc-8qff-9hwx CVE-2026-0636 MODERATE Bouncy Castle has an LDAP injection
    2026-04-17 GHSA-574f-3g2m-x479 CVE-2025-14813 CRITICAL Bouncy Castle for Java GOST 28147 CTR mode reuses keystream after 255 blocks
Maven	org.keycloak:keycloak-services	total=104 2025=11 2026=58
    2026-11-03 GHSA-j97h-3f8r-mrjr CVE-2026-11800 HIGH Keycloak has authentication bypass via jwt algorithm confusion
    2026-10-29 GHSA-v3f7-2p4r-mwfw CVE-2026-9086 HIGH Keycloak vulnerable to cross-site scripting (xss) via case-insensitive uri validation bypass
    2026-10-29 GHSA-9jrw-8xf7-xqhq CVE-2026-9083 MODERATE Keycloak vulnerable to information disclosure through arbitrary filesystem path probing
    2026-10-29 GHSA-w3p3-7cjg-vgfw CVE-2026-9799 MODERATE Keycloak allows unauthorized access to resources via uma permission ticket bypass
    2026-10-29 GHSA-f5p5-6xmx-p252 CVE-2026-9800 HIGH Keycloak vulnerable to authorization bypass via incorrect uri comparison
    2026-10-29 GHSA-r7rc-c989-86g6 CVE-2026-9705 MODERATE Keycloak: Attacker can re-enable and take over disabled clients via registration access token
Maven	org.postgresql:postgresql	total=10 2025=1 2026=2
    2026-07-21 GHSA-j92g-9f8w-j867 CVE-2026-54291 HIGH PostgreSQL JDBC Driver: Silent channel-binding authentication downgrade via unsupported certificate algorithms
    2026-05-05 GHSA-98qh-xjc8-98pq CVE-2026-42198 HIGH pgjdbc: Unbounded PBKDF2 iterations in SCRAM authentication allows CPU exhaustion DoS
    2025-06-11 GHSA-hq9p-pm7w-8p54 CVE-2025-49146 HIGH pgjdbc Client Allows Fallback to Insecure Authentication Despite channelBinding=require Configuration
NuGet	OpenIddict.Server	total=0 2025=0 2026=0
NuGet	Duende.IdentityServer	total=2 2025=0 2026=0
NuGet	Fido2	total=0 2025=0 2026=0
NuGet	Sustainsys.Saml2	total=3 2025=0 2026=0
NuGet	ITfoxtec.Identity.Saml2	total=0 2025=0 2026=0
NuGet	Microsoft.IdentityModel.JsonWebTokens	total=1 2025=0 2026=0
NuGet	System.IdentityModel.Tokens.Jwt	total=1 2025=0 2026=0
NuGet	System.Security.Cryptography.Xml	total=15 2025=0 2026=12
    2026-10-13 GHSA-c399-9853-6jmj CVE-2026-96959 HIGH Microsoft Security Advisory CVE-2026-96959 - .NET and Visual Studio Denial of Service Vulnerability
    2026-10-13 GHSA-vrv5-2jg9-4mmr CVE-2026-96222 HIGH Microsoft Security Advisory CVE-2026-96222 - .NET Spoofing Vulnerability
    2026-10-13 GHSA-7hqp-7c5m-4vq6 CVE-2026-96960 HIGH Microsoft Security Advisory CVE-2026-96960 - .NET and Visual Studio Denial of Service Vulnerability
    2026-10-13 GHSA-r955-8q5j-3h83 CVE-2026-96958 HIGH Microsoft Security Advisory CVE-2026-96958 - .NET and Visual Studio Denial of Service Vulnerability
    2026-07-28 GHSA-6588-8gv4-xfgh CVE-2026-32203 HIGH Microsoft Security Advisory CVE-2026-32203 – .NET and Visual Studio Denial of Service Vulnerability
    2026-07-21 GHSA-mmjf-rqrv-855v CVE-2026-50527 HIGH Microsoft Security Advisory CVE-2026-50527 – .NET Denial of Service Vulnerability
NuGet	Microsoft.AspNetCore.App.Runtime.linux-x64	total=52 2025=2 2026=32
    2026-12-10 GHSA-fq9x-gv3c-8fxr CVE-2026-133289 HIGH Microsoft Security Advisory CVE-2026-133289 - ASP.NET Core Denial of Service Vulnerability
    2026-12-10 GHSA-cxwx-m655-xx65 CVE-2026-133291 MODERATE Microsoft Security Advisory CVE-2026-133291 - ASP.NET Core Denial of Service Vulnerability
    2026-12-10 GHSA-c5hg-8685-jpp7 CVE-2026-133296 LOW Microsoft Security Advisory CVE-2026-133296 - ASP.NET Core Denial of Service Vulnerability
    2026-12-10 GHSA-c35g-x539-955v CVE-2026-133298 HIGH Microsoft Security Advisory CVE-2026-133298 - ASP.NET Core Denial of Service Vulnerability
    2026-12-10 GHSA-47mj-p88x-hjwc CVE-2026-133299 MODERATE Microsoft Security Advisory CVE-2026-133299 - ASP.NET Core Denial of Service Vulnerability
    2026-12-10 GHSA-vq9m-jrff-ch65 CVE-2026-133302 MODERATE Microsoft Security Advisory CVE-2026-133302 - ASP.NET Core Denial of Service Vulnerability
NuGet	Npgsql	total=1 2025=0 2026=0
NuGet	Microsoft.AspNetCore.Server.Kestrel.Core	total=6 2025=1 2026=0
    2025-10-14 GHSA-5rrx-jjjq-q2r5 CVE-2025-55315 CRITICAL Microsoft Security Advisory CVE-2025-55315: .NET Security Feature Bypass Vulnerability
npm	oidc-provider	total=0 2025=0 2026=0
npm	oauth4webapi	total=0 2025=0 2026=0
npm	jose	total=3 2025=0 2026=0
npm	better-auth	total=27 2025=8 2026=18
    2026-12-22 GHSA-q747-mqgr-4gh7 CVE-2026-134322 HIGH better-auth: Phone numbers can be claimed before they are verified
    2026-10-27 GHSA-44jh-23m7-hpcf CVE-2026-110861 LOW @better-auth/drizzle-adapter: Concurrent requests can exceed rate limits on PostgreSQL
    2026-10-27 GHSA-r4xp-prcw-77qf CVE-2026-110864 HIGH better-auth: OAuth Proxy lets an attacker sign in as another user
    2026-10-27 GHSA-965c-763c-88jm CVE-2026-110862 CRITICAL better-auth: OAuth state can be used as a Magic Link to sign in as another user
    2026-10-27 GHSA-q84f-53jg-9ppm CVE-2026-109346 HIGH better-auth: Device login approval does not show the requesting client or permissions
    2026-07-24 GHSA-qq9h-g4jm-xgf3 CVE-2026-67327 HIGH Better Auth: Account takeover via pre-account hijacking on magic-link and email-OTP sign-in
npm	@better-auth/oauth-provider	total=4 2025=0 2026=4
    2026-07-07 GHSA-7w99-5wm4-3g79 CVE-2026-53518 HIGH @better-auth/oauth-provider's OAuth authorization-code grant allows concurrent redemption when two token requests race the find-th
    2026-07-07 GHSA-392p-2q2v-4372 CVE-2026-53517 HIGH Better Auth: OAuth refresh-token rotation forks the token family on concurrent redemption
    2026-07-07 GHSA-p2fr-6hmx-4528 CVE-2026-67332 MODERATE @better-auth/oauth-provider may provide access tokens for unauthorized audiences via unbound resource indicators
    2026-04-16 GHSA-xr8f-h2gw-9xh6 CVE-2026-41427 HIGH OAuth 2.1 Provider: Unprivileged users can register OAuth clients
npm	@simplewebauthn/server	total=1 2025=0 2026=1
    2026-09-04 GHSA-6hxq-p678-4hr2 CVE-2026-160498 LOW SimpleWebAuthn: Registration verification does not sufficiently ensure that attestation certificates chain to a trust anchor
npm	@node-saml/node-saml	total=4 2025=2 2026=0
    2025-07-28 GHSA-4mxg-3p6v-xgq3 CVE-2025-54419 CRITICAL Node-SAML SAML Signature Verification Vulnerability
    2025-07-25 GHSA-m837-g268-mmv7 CVE-2025-54369 CRITICAL Node-SAML SAML Authentication Bypass
npm	samlify	total=3 2025=1 2026=1
    2026-05-21 GHSA-34r5-q4jw-r36m CVE-2026-46490 HIGH samlify: XML Injection in AttributeValue Allows Privilege Escalation in Signed SAML Assertions
    2025-05-19 GHSA-r683-v43c-6xqv CVE-2025-47949 CRITICAL samlify SAML Signature Wrapping attack
npm	xml-crypto	total=4 2025=2 2026=0
    2025-03-14 GHSA-x3m8-899r-f7c3 CVE-2025-29775 CRITICAL xml-crypto Vulnerable to XML Signature Verification Bypass via DigestValue Comment
    2025-03-14 GHSA-9p8x-f768-wp2g CVE-2025-29774 CRITICAL xml-crypto Vulnerable to XML Signature Verification Bypass via Multiple SignedInfo References
npm	@xmldom/xmldom	total=22 2025=0 2026=20
    2026-09-08 GHSA-c7q8-3ch8-vqpv CVE-2026-83616 HIGH xmldom: Processing Instruction Target Injection Bypasses requireWellFormed
    2026-09-08 GHSA-jxjr-3g7g-3944 CVE-2026-83617 HIGH xmldom: requireWellFormed element/attribute name validation is bypassable via an embedded line terminator
    2026-09-08 GHSA-27p8-2357-5qqv CVE-2026-83608 HIGH xmldom: DocType `name` Injection Bypasses requireWellFormed
    2026-09-08 GHSA-3px3-54cx-rmw9 CVE-2026-83609 HIGH xmldom: Creation-time XML Name/QName validation is bypassable via an embedded line terminator, allowing injection on the default s
    2026-09-08 GHSA-vr34-hp96-76pp CVE-2026-83618 HIGH xmldom: requireWellFormed DocType publicId/systemId validation is bypassable via an embedded line terminator
    2026-09-08 GHSA-6h8r-xr42-gp59 CVE-2026-83611 MODERATE xmldom: Parser silently accepts a not-well-formed end tag whose name is followed by a line break and trailing content
npm	xml-encryption	total=0 2025=0 2026=0
npm	fastify	total=17 2025=1 2026=12
    2026-10-22 GHSA-389g-gv7q-r4x8 CVE-2026-107832 LOW fastify is vulnerable to header validation bypass via case-sensitive propertyNames
    2026-09-30 GHSA-4mh8-r7rc-xpvc CVE-2026-92081 MODERATE fastify vulnerable to Denial of Service via unhandled exception on HTTP/2 trailer responses
    2026-09-30 GHSA-667r-xxjv-c9mm CVE-2026-84504 HIGH fastify vulnerable to request body replacement via an async validation result collision
    2026-09-30 GHSA-p68q-wchp-6fh7 CVE-2026-76169 HIGH fastify vulnerable to authentication bypass via malformed URLs reaching encapsulated not-found handlers
    2026-09-30 GHSA-hwr6-493r-vm6h CVE-2026-84469 HIGH fastify vulnerable to request validation bypass via skipped boolean false schemas
    2026-09-30 GHSA-9q9j-q6p8-xq58 CVE-2026-84428 HIGH fastify vulnerable to header validation bypass via incomplete schema case normalization
npm	hono	total=58 2025=4 2026=50
    2026-12-22 GHSA-fchq-xxfc-3c5m CVE-2026-154431 LOW Hono: AWS Lambda adapters put the `Host` header into the request URL without a check, leading to path confusion behind an Applicat
    2026-11-12 GHSA-46wx-v44x-9hh2 CVE-2026-126355 MODERATE Hono: `csrf()` does not check requests sent by hyperlink auditing (`text/ping`)
    2026-11-12 GHSA-4h7h-rv7c-7m2v CVE-2026-126356 MODERATE Hono: `validator('form')` skips validation for `multipart/form-data` requests with extra parameters
    2026-11-12 GHSA-4m76-xfj5-7975 CVE-2026-126357 MODERATE Hono: `mount()` and `app.mount()` can forward a path that bypasses middleware scoped inside the mount prefix
    2026-11-12 GHSA-h7mg-cq63-vhpq CVE-2026-126358 MODERATE Hono: RegExpRouter skips wildcard middleware for some route sets and for paths with an encoded line terminator
    2026-11-12 GHSA-3gg2-335m-rxc6 CVE-2026-126359 LOW Hono: `css` helper does not escape a closing tag split between the template and an interpolated value, allowing HTML injection
npm	express	total=5 2025=0 2026=0
npm	@nestjs/core	total=2 2025=0 2026=1
    2026-04-06 GHSA-36xv-jgw5-4q75 CVE-2026-35515 MODERATE @nestjs/core Improperly Neutralizes Special Elements in Output Used by a Downstream Component ('Injection')
npm	elysia	total=5 2025=2 2026=3
    2026-09-23 GHSA-9643-4qgh-g8mx CVE-2026-56669 HIGH elysia has Inefficient Algorithmic Complexity and Interpretation Conflict
    2026-03-17 GHSA-8hq9-phh3-p2wp CVE-2026-31865 MODERATE Elysia Cookie Value Prototype Pollution
    2026-03-10 GHSA-f45g-68q3-5w8x CVE-2026-30837 HIGH Elysia has a string URL format ReDoS
    2025-12-09 GHSA-8vch-m3f4-q8jf CVE-2025-66457 HIGH Elysia affected by arbitrary code injection through cookie config
    2025-12-09 GHSA-hxj9-33pp-j2cc CVE-2025-66456 CRITICAL Elysia vulnerable to prototype pollution with multiple standalone schema validation
npm	ldapts	total=0 2025=0 2026=0
npm	pg	total=1 2025=0 2026=0
npm	react	total=2 2025=0 2026=0
npm	react-server-dom-webpack	total=9 2025=4 2026=5
    2026-11-10 GHSA-xqc2-xf4c-x3h3 CVE-2026-126187 CRITICAL React: Unauthenticated Remote Code Execution in React Server Components
    2026-07-24 GHSA-wx67-qw84-cm4g CVE-2026-44907 HIGH react-server-dom: Denial of Service in Server Functions
    2026-05-11 GHSA-rv78-f8rc-xrxh CVE-2026-23870 HIGH Facebook React has a Denial of Service Vulnerability in React Server Components
    2026-04-10 GHSA-479c-33wc-g2pg CVE-2026-23869 HIGH React Server Components have a Denial of Service Vulnerability
    2026-01-29 GHSA-83fc-fqcc-2hmg CVE-2026-23864 HIGH React Server Components have multiple Denial of Service Vulnerabilities
    2025-12-12 GHSA-7gmr-mq3h-m5h9 CVE-2025-67779 HIGH Denial of Service Vulnerability in React Server Components
npm	vue	total=1 2025=0 2026=0
npm	svelte	total=14 2025=0 2026=12
    2026-05-14 GHSA-f3cj-j4f6-wq85  MODERATE Svelte: SSR XSS via Insecure Promise Serialization in hydratable
    2026-05-14 GHSA-rcqx-6q8c-2c42 CVE-2026-42573 MODERATE Svelte Vulnerable to XSS via DOM Clobbering of Internal Framework State
    2026-05-14 GHSA-9rmh-mm8f-r9h6 CVE-2026-42567 MODERATE Svelte: ReDoS in `<svelte:element>` Tag Validation
    2026-05-14 GHSA-pr6f-5x2q-rwfp CVE-2026-42599 MODERATE Svelte SSR vulnerable to cross-site scripting via spread attributes
    2026-02-26 GHSA-qgvg-pr8v-6rr3 CVE-2026-27902 MODERATE Svelte: XSS via HTML Comment Injection in SSR Error Boundary Hydration Markers
    2026-02-26 GHSA-phwv-c562-gvmh CVE-2026-27901 MODERATE Svelte vulnerable to XSS during SSR with contenteditable `bind:innerText` and `bind:textContent`
npm	@sveltejs/kit	total=24 2025=1 2026=18
    2026-11-16 GHSA-m9j8-jcmv-hp69 CVE-2026-128118 HIGH SvelteKit: Build-time server-only module import guard could fail, resulting in server secrets being statically replaced in client 
    2026-11-16 GHSA-3r8g-jcqq-3p5j CVE-2026-128120 HIGH SvelteKit: DoS while parsing form data from a remote functions `form`
    2026-11-16 GHSA-6cf5-gc4q-fm3x CVE-2026-128119 MODERATE SvelteKit: Private `query.batch` functions could collide, producing unexpected parameter / function combinations
    2026-11-16 GHSA-rqp5-r3wg-vg35 CVE-2026-128116 MODERATE SvelteKit: Protocol-relative module import during server-side route resolution allows cross-origin script execution
    2026-11-13 GHSA-mw6w-2fmv-pvw3 CVE-2026-128117 MODERATE SvelteKit: adapter-node crashes with an unhandled URIError when `reroute` rewrites malformed pathnames
    2026-10-23 GHSA-pfhg-q3qv-9q6r CVE-2026-114060 LOW SvelteKit: URL redirection to untrusted site via enhanced form submission
npm	solid-js	total=1 2025=1 2026=0
    2025-02-25 GHSA-3qxh-p7jc-5xh6 CVE-2025-27109 HIGH Solid Lacks Escaping of HTML in JSX Fragments allows for Cross-Site Scripting (XSS)
npm	@angular/core	total=9 2025=0 2026=8
    2026-09-10 GHSA-hh8m-fm6v-7cvg CVE-2026-88057 MODERATE Angular: Sanitization bypass via directive host bindings on concrete host elements in @angular/core and @angular/compiler
    2026-08-03 GHSA-jj27-h5hq-8x99 CVE-2026-69151 HIGH Angular i18n: Cross-Site Scripting (XSS) via event-handler attributes
    2026-06-15 GHSA-f3m7-gqxr-g87x CVE-2026-50557 MODERATE Angular: Template and Attribute Namespace Sanitization Bypass (XSS)
    2026-06-15 GHSA-692r-grfm-v8x7 CVE-2026-52725 MODERATE @angular/core: Angular Template and Dynamic Component Namespace Bypass leading to Cross-Site Scripting (XSS)
    2026-06-15 GHSA-rgjc-h3x7-9mwg CVE-2026-54267 HIGH Angular Client Hydration DOM Clobbering & Response-Cache Poisoning
    2026-03-13 GHSA-g93w-mfhg-p222 CVE-2026-32635 HIGH Angular vulnerable to XSS in i18n attribute bindings
npm	htmx.org	total=0 2025=0 2026=0
npm	next	total=84 2025=14 2026=51
    2026-11-19 GHSA-f3mh-rxg3-f5g2 CVE-2026-119346 MODERATE Next.js: HttpOnly cookie exposure through internal response header on Next.js Edge runtime routes
    2026-11-19 GHSA-7qx7-33qx-rqx2 CVE-2026-119347 MODERATE Next.js: SVG rejection bypass in the image optimization
    2026-11-19 GHSA-pc58-hwjq-p385 CVE-2026-119348 MODERATE Next.js: Cross-client response injection and disclosure in self-hosted Next.js applications forwarding fetched responses
    2026-11-19 GHSA-rhh4-g77r-r9qj CVE-2026-119349 MODERATE Next.js: Cross-user cache disclosure and poisoning in Next.js use cache with binary arguments
    2026-11-19 GHSA-vvgp-ww4w-46vf CVE-2026-119350 MODERATE Next.js: Cache poisoning of shared fallback shells in Cache Components via request-supplied placeholder route params
    2026-11-17 GHSA-vc7v-qv4w-wrv8 CVE-2026-119351 MODERATE Next.js: Cache leak across root param values in nested 'use cache' functions via delayed inner stream metadata
PyPI	authlib	total=21 2025=3 2026=17
    2026-10-30 GHSA-c73q-w75p-j82v CVE-2026-116672 HIGH Authlib RFC 7592 examples omit registration-access-token client binding
    2026-10-27 GHSA-8m4g-j4wp-wgcg CVE-2026-114616 HIGH Authlib accepts an empty HMAC key, allowing JWS/JWT signature forgery (HS256/HS384/HS512)
    2026-10-27 GHSA-x4rv-c3wx-4cr8 CVE-2026-114620 MODERATE Authlib: Unvalidated request_uri fetch in JWT-secured authorization request (JAR) leading to SSRF
    2026-10-27 GHSA-c5mf-xmp2-59rc CVE-2026-114617 MODERATE Authlib: ID token can disable its own nonce validation via the nonce_supported claim
    2026-10-27 GHSA-fch4-3c6x-j4gc CVE-2026-114618 MODERATE Authlib: Default JWT bearer grant accepts assertions for the wrong audience
    2026-10-27 GHSA-q686-2qmg-hqc7 CVE-2026-114619 MODERATE Authlib: OpenID implicit grant checks raw scope instead of allowed scope before issuing ID tokens
PyPI	oauthlib	total=5 2025=0 2026=4
    2026-10-30 GHSA-7984-qgvg-3j9c CVE-2026-118669 HIGH OAuthLib: Token grants can use attacker-supplied client_id for authorization after authenticating a different client
    2026-10-27 GHSA-3jp2-3mrg-2vxc CVE-2026-49272 HIGH OAuthLib: Bearer token can be retrieved as long as client knows a valid client ID for device workflow
    2026-09-29 GHSA-xpv3-w29h-x7cv CVE-2026-49265 MODERATE Oauthlib: Timing Attack Vulnerability in PKCE code_verifier Comparison (CWE-208)
    2026-09-29 GHSA-hj66-6f7g-4r5v CVE-2026-49264 MODERATE Oauthlib : Unsafe JSONP callback injection in RevocationEndpoint allows arbitrary JavaScript response generation
PyPI	pysaml2	total=7 2025=0 2026=0
PyPI	python3-saml	total=0 2025=0 2026=0
PyPI	signxml	total=2 2025=2 2026=0
    2025-06-05 GHSA-6vx8-pcwv-xhf4 CVE-2025-48994 MODERATE SignXML's signature verification with HMAC is vulnerable to an algorithm confusion attack
    2025-06-05 GHSA-gmhf-gg8w-jw42 CVE-2025-48995 MODERATE SignXML's signature verification with HMAC is vulnerable to a timing attack
PyPI	django-allauth	total=3 2025=2 2026=1
    2026-03-05 GHSA-2jpr-83rg-v67j CVE-2026-27982 MODERATE django-allauth has an open redirect vulnerability
    2025-12-15 GHSA-qhmc-3mvr-f2j4 CVE-2025-65430 MODERATE django-allauth does not reject access tokens for inactive users
    2025-12-15 GHSA-8m3c-c723-h4p4 CVE-2025-65431 MODERATE django-allauth's Okta and NetIQ implementations used a mutable identifier for authorization decisions
PyPI	django-oauth-toolkit	total=0 2025=0 2026=0
PyPI	python-jose	total=4 2025=1 2026=0
    2025-12-17 PYSEC-2025-185 CVE-2024-29370  In python-jose 3.3.0 (specifically jwe.decrypt), a vulnerability allows an attacker to cause a Denial-of-Service (DoS) condition b
PyPI	pyjwt	total=25 2025=1 2026=21
    2026-10-22 GHSA-pxh4-856f-4h89  HIGH PyJWT: HS256/384/512 verify accepts empty HMAC key via oct JWK (PyJWK/PyJWKClient) enabling token forgery
    2026-10-05 GHSA-x33g-cr3x-6449 CVE-2026-102275 MODERATE PyJWT accepts inconsistent OKP x/d JWKs, causing public/private key identity confusion
    2026-09-30 GHSA-gvp8-978c-rx2q CVE-2026-103001 MODERATE PyJWT.decode() reintroduces options-dict mutation, enabling silent claim-verification bypass on dict reuse
    2026-09-30 GHSA-42vr-xj54-vc7v CVE-2026-101918 MODERATE PyJWT: Unauthenticated RecursionError DoS in pre-verification payload parse (PyJWKClient.get_signing_key_from_jwt / verify_signatu
    2026-09-30 GHSA-jwrc-g2q2-pq5p CVE-2026-102270 MODERATE PyJWT: ReDoS vulnerability when calling the `is_pem_format` function.
    2026-09-29 GHSA-9j54-fg26-wv3r CVE-2026-102266 HIGH PyJWT: PyJWK accepts empty HMAC keys, bypassing PyJWT's empty-key validation
Hex	boruta	total=5 2025=0 2026=5
    2026-12-21 EEF-CVE-2026-49758 CVE-2026-49758  Missing client ownership check in Boruta OAuth token revocation
    2026-12-16 EEF-CVE-2026-147604 CVE-2026-147604  Authorization code is accepted as a bearer access token in boruta
    2026-07-30 EEF-CVE-2026-53431 CVE-2026-53431  Boruta accepts expired JWT client assertions due to missing exp claim validation
    2026-07-30 EEF-CVE-2026-65635 CVE-2026-65635  Boruta dynamic client registration allows creation of over-privileged OAuth clients
    2026-07-30 EEF-CVE-2026-54885 CVE-2026-54885  Server-side request forgery in Boruta OAuth request_uri and OpenID jwks_uri fetching
Hex	oidcc	total=2 2025=0 2026=1
    2026-08-30 EEF-CVE-2026-75759 CVE-2026-75759  Encrypted ID token or JARM response accepted without a nested signature in erlef oidcc
Hex	esaml	total=6 2025=0 2026=6
    2026-12-15 EEF-CVE-2026-135638 CVE-2026-135638  Namespace prefix re-declaration hides signed assertion elements in esaml
    2026-12-15 EEF-CVE-2026-150250 CVE-2026-150250  XML comments remove or split signed assertion values in esaml
    2026-10-22 EEF-CVE-2026-93471 CVE-2026-93471  Unbounded SAML message decompression in esaml allows memory exhaustion
    2026-10-22 EEF-CVE-2026-86696 CVE-2026-86696  Unbounded atom creation from unsigned LogoutResponse status codes in esaml allows atom table exhaustion
    2026-10-22 EEF-CVE-2026-105270 CVE-2026-105270  Unbounded atom creation while parsing SAML messages in esaml allows atom table exhaustion
    2026-03-23 GHSA-4g2h-vm7x-747c CVE-2026-28809 MODERATE esaml XXE vulnerability allows local file disclosure and SSRF via crafted SAML messages
Hex	samly	total=2 2025=0 2026=2
    2026-08-20 EEF-CVE-2026-53424 CVE-2026-53424  Missing one-time-use enforcement in Samly allows replay of SAML bearer assertions
    2026-08-20 EEF-CVE-2026-53425 CVE-2026-53425  Missing InResponseTo validation in Samly allows acceptance of unsolicited SAML responses
Hex	phoenix	total=8 2025=0 2026=6
    2026-12-10 EEF-CVE-2026-121807 CVE-2026-121807  Excessive memory use when decoding socket messages
    2026-11-21 EEF-CVE-2026-128361 CVE-2026-128361  Unsanitized presence key crashes Presence tracker
    2026-11-21 EEF-CVE-2026-129344 CVE-2026-129344  Client-selected V1 serializer crashes shared broadcast dispatch on binary payloads
    2026-09-03 GHSA-6983-jfq8-485w CVE-2026-56811 HIGH Phoenix: Unbounded channel joins per transport enables DoS over few connections
    2026-09-03 GHSA-63mc-hw7g-86rr CVE-2026-56812 MODERATE Phoenix: Presence keys colliding with `Object.prototype` members break existence checks
    2026-05-08 GHSA-628h-q48j-jr6q CVE-2026-32689 HIGH Phoenix: Long-poll NDJSON body splitting causes large memory allocation
Hex	plug	total=12 2025=0 2026=9
    2026-12-22 EEF-CVE-2026-135639 CVE-2026-135639  Unlimited number of header lines per multipart part in Plug.Parsers.MULTIPART allows memory exhaustion
    2026-12-22 EEF-CVE-2026-130409 CVE-2026-130409  Memory exhaustion from deeply nested parameter keys in Plug.Conn.Query
    2026-12-22 EEF-CVE-2026-155471 CVE-2026-155471  Uploaded files can be read by every local user (Plug.Upload temporary directory)
    2026-11-17 EEF-CVE-2026-120287 CVE-2026-120287  Multipart `:length` limit not charged for part and header framing in Plug.Parsers.MULTIPART
    2026-10-23 EEF-CVE-2026-105963 CVE-2026-105963  Secret key base exposed in stack trace arguments on wrong-typed Plug.Crypto arguments
    2026-09-23 GHSA-j43x-5hjq-rgxf CVE-2026-54892 HIGH  Plug: quadratic-time decoding of nested query/body parameters enables denial of service
Hex	ash_authentication	total=28 2025=2 2026=26
    2026-12-15 EEF-CVE-2026-143876 CVE-2026-143876  One unstorable event drops a batch of AshAuthentication audit log entries
    2026-12-08 EEF-CVE-2026-140445 CVE-2026-140445  AshAuthentication audit log brute_force_strategy never locks out TOTP, OTP and recovery code attempts
    2026-12-08 EEF-CVE-2026-142372 CVE-2026-142372  OAuth2 sign-in falls back to matching an account by its upsert identity when a user lookup returns nothing in AshAuthentication
    2026-12-04 EEF-CVE-2026-139967 CVE-2026-139967  Plaintext API keys stored in AshAuthentication audit log entries
    2026-11-03 EEF-CVE-2026-110826 CVE-2026-110826  AshAuthentication log_out_everywhere leaves sessions valid after a password reset or non-atomic password change
    2026-11-03 EEF-CVE-2026-118505 CVE-2026-118505  AshAuthentication brute_force_strategy does not limit sign-in and request actions defined on the resource
```

# APPENDIX C: REPOSITORY STATUS SNAPSHOT (2026-12-29)
Source pattern: https://api.github.com/repos/<owner>/<repo>

```
197g/oxide-auth archived=false push=2026-01-31 stars=790 issues=30 lic=none lang=Rust created=2017-11-29
    rel:  
ramosbugs/openidconnect-rs archived=false push=2026-12-29 stars=648 issues=87 lic=MIT lang=Rust created=2018-04-01
    rel: 4.1.1 2026-12-29
sebadob/rauthy archived=false push=2026-12-28 stars=1583 issues=35 lic=Apache-2.0 lang=Rust created=2023-07-01
    rel: v0.38.5 2026-12-23
kanidm/kanidm archived=false push=2026-12-27 stars=5723 issues=288 lic=MPL-2.0 lang=Rust created=2019-02-02
    rel: v1.12.4 2026-12-15
kanidm/webauthn-rs archived=false push=2026-12-24 stars=736 issues=33 lic=MPL-2.0 lang=Rust created=2019-04-11
    rel: v0.5.2 2025-07-30
zitadel/oidc archived=false push=2026-12-28 stars=1941 issues=44 lic=Apache-2.0 lang=Go created=2019-11-15
    rel: v3.57.1 2026-12-28
zitadel/zitadel archived=false push=2026-12-28 stars=15930 issues=1104 lic=AGPL-3.0 lang=Go created=2020-03-16
    rel: v4.23.2 2026-12-22
ory/fosite archived=false push=2025-11-20 stars=2641 issues=66 lic=Apache-2.0 lang=Go created=2015-12-25
    rel: v0.49.0 2024-12-12
ory/hydra archived=false push=2026-07-29 stars=17742 issues=80 lic=Apache-2.0 lang=Go created=2015-05-22
    rel: v26.2.0 2026-03-20
ory/kratos archived=false push=2026-07-29 stars=14071 issues=243 lic=Apache-2.0 lang=Go created=2018-05-29
    rel: v26.2.0 2026-03-20
dexidp/dex archived=false push=2026-12-28 stars=11356 issues=214 lic=Apache-2.0 lang=Go created=2015-08-17
    rel: v2.46.1 2026-10-21
luikyv/go-oidc archived=false push=2026-12-29 stars=118 issues=7 lic=MIT lang=Go created=2024-03-15
    rel: v0.27.0 2026-12-28
go-webauthn/webauthn archived=false push=2026-12-27 stars=1383 issues=13 lic=BSD-3-Clause lang=Go created=2021-12-15
    rel: v0.18.2 2026-09-19
spring-attic/spring-authorization-server archived=true push=2026-08-26 stars=5082 issues=26 lic=Apache-2.0 lang=Java created=2020-03-17
    rel: 1.5.8 2026-06-09
spring-projects/spring-security archived=false push=2026-12-28 stars=9686 issues=1645 lic=Apache-2.0 lang=Java created=2012-01-10
    rel: 7.2.1 2026-12-18
mitreid-connect/OpenID-Connect-Java-Spring-Server archived=false push=2024-06-05 stars=1505 issues=259 lic=NOASSERTION lang=Java created=2011-10-31
    rel:  
openiddict/openiddict-core archived=false push=2026-12-25 stars=5320 issues=12 lic=Apache-2.0 lang=C# created=2015-08-21
    rel: 8.0.0-preview.8 2026-12-03
DuendeSoftware/products archived=false push=2026-12-18 stars=1612 issues=0 lic=NOASSERTION lang=C# created=2020-10-01
    rel: is-8.1.1-preview.1 2026-12-18
panva/node-oidc-provider archived=false push=2026-12-26 stars=3879 issues=0 lic=MIT lang=JavaScript created=2015-12-02
    rel: v9.16.4 2026-12-26
better-auth/better-auth archived=false push=2026-12-29 stars=31252 issues=1137 lic=MIT lang=TypeScript created=2024-05-19
    rel: v1.7.32 2026-12-23
Yubico/java-webauthn-server archived=false push=2026-12-14 stars=573 issues=30 lic=NOASSERTION lang=Scala created=2018-05-08
    rel: 2.10.1 2026-10-09
webauthn4j/webauthn4j archived=false push=2026-12-25 stars=605 issues=10 lic=Apache-2.0 lang=Java created=2018-05-20
    rel: 0.32.1.RELEASE 2026-11-30
passwordless-lib/fido2-net-lib archived=false push=2026-11-11 stars=1465 issues=10 lic=MIT lang=C# created=2018-05-31
    rel: 5.0.0-preview.10 2026-11-11
MasterKale/SimpleWebAuthn archived=false push=2026-12-22 stars=2431 issues=12 lic=MIT lang=TypeScript created=2020-05-22
    rel: v14.2.1 2026-12-15
njaremko/samael archived=false push=2026-12-21 stars=111 issues=0 lic=MIT lang=Rust created=2020-02-22
    rel:  
crewjam/saml archived=false push=2026-12-28 stars=1120 issues=14 lic=BSD-2-Clause lang=Go created=2015-11-30
    rel:  
russellhaering/gosaml2 archived=false push=2026-12-28 stars=371 issues=67 lic=Apache-2.0 lang=Go created=2016-03-15
    rel: v0.13.0 2026-12-27
zitadel/saml archived=false push=2026-12-01 stars=71 issues=15 lic=Apache-2.0 lang=Go created=2022-04-26
    rel: v0.4.2 2026-12-01
beevik/etree archived=false push=2026-09-23 stars=1674 issues=12 lic=BSD-2-Clause lang=Go created=2013-06-15
    rel: v1.8.1 2026-09-23
inejge/ldap3 archived=false push=2025-09-18 stars=262 issues=15 lic=Apache-2.0 lang=Rust created=2017-03-24
    rel:  
cedar-policy/cedar archived=false push=2026-12-23 stars=1996 issues=205 lic=Apache-2.0 lang=Rust created=2023-04-25
    rel: v4.16.0 2026-12-16
cedar-policy/cedar-go archived=false push=2026-12-22 stars=266 issues=24 lic=Apache-2.0 lang=Go created=2024-02-23
    rel: v1.9.5 2026-12-22
cedar-policy/cedar-java archived=false push=2026-12-15 stars=86 issues=29 lic=Apache-2.0 lang=Java created=2023-04-25
    rel: v4.11.0 2026-10-29
microsoft/regorus archived=false push=2026-12-29 stars=389 issues=111 lic=NOASSERTION lang=Rust created=2023-02-09
    rel: regorus-v0.10.2 2026-12-02
open-policy-agent/opa archived=false push=2026-12-24 stars=12661 issues=271 lic=Apache-2.0 lang=Go created=2015-12-28
    rel: v1.23.3 2026-12-16
openfga/openfga archived=false push=2026-12-27 stars=6342 issues=296 lic=Apache-2.0 lang=Go created=2022-06-08
    rel: v1.23.1 2026-12-10
authzed/spicedb archived=false push=2026-12-23 stars=7307 issues=206 lic=Apache-2.0 lang=Go created=2021-08-16
    rel: v1.58.0 2026-12-14
briansmith/ring archived=false push=2026-12-27 stars=4219 issues=67 lic=NOASSERTION lang=Assembly created=2015-07-22
    rel:  
aws/aws-lc-rs archived=false push=2026-12-28 stars=709 issues=70 lic=NOASSERTION lang=Rust created=2022-11-01
    rel: v1.20.0 2026-12-12
rustls/rustls archived=false push=2026-12-26 stars=7967 issues=95 lic=NOASSERTION lang=Rust created=2016-05-02
    rel: v/0.23.49 2026-12-11
tokio-rs/axum archived=false push=2026-12-29 stars=28369 issues=118 lic=MIT lang=Rust created=2021-05-30
    rel: axum-extra-v0.12.7 2026-12-22
actix/actix-web archived=false push=2026-12-28 stars=25100 issues=155 lic=Apache-2.0 lang=Rust created=2017-09-30
    rel: actix-web-v4.25.1 2026-12-28
connectrpc/connect-go archived=false push=2026-12-28 stars=4193 issues=36 lic=Apache-2.0 lang=Go created=2021-08-02
    rel: v2.2.0 2026-12-09
connectrpc/connect-rust archived=false push=2026-12-28 stars=557 issues=51 lic=Apache-2.0 lang=Rust created=2026-03-04
    rel: v0.10.0 2026-12-10
kushaldas/bergshamra archived=false push=2026-12-22 stars=13 issues=4 lic=BSD-2-Clause lang=HTML created=2026-02-22
    rel: v0.12.3 2026-12-15
authelia/authelia archived=false push=2026-12-29 stars=30045 issues=95 lic=Apache-2.0 lang=Go created=2016-12-07
    rel: v4.39.28 2026-09-17
goauthentik/authentik archived=false push=2026-12-29 stars=26816 issues=1098 lic=NOASSERTION lang=Python created=2019-12-30
    rel: version/2026.11.1 2026-12-17
keycloak/keycloak archived=false push=2026-12-28 stars=38794 issues=3877 lic=Apache-2.0 lang=Java created=2013-07-02
    rel: nightly 2022-09-27
malach-it/boruta_auth archived=false push=2026-12-10 stars=100 issues=15 lic=MIT lang=Elixir created=2023-01-08
    rel:  
erlef/oidcc archived=false push=2026-12-27 stars=244 issues=15 lic=Apache-2.0 lang=Erlang created=2016-02-03
    rel: v3.9.2 2026-11-03
wazero/wazero archived=false push=2026-12-07 stars=6531 issues=91 lic=Apache-2.0 lang=Go created=2020-05-04
    rel: v1.12.0 2026-05-29
pocket-id/pocket-id archived=false push=2026-12-28 stars=11314 issues=79 lic=BSD-2-Clause lang=Go created=2024-08-11
    rel: v3.5.0 2026-12-27
authelia/oauth2-provider archived=false push=2026-12-29 stars=16 issues=3 lic=Apache-2.0 lang=Go created=2023-12-14
    rel:  
logto-io/logto archived=false push=2026-12-29 stars=15097 issues=112 lic=MPL-2.0 lang=TypeScript created=2021-06-19
    rel: v1.47.0 2026-12-07
casdoor/casdoor archived=false push=2026-12-28 stars=15182 issues=85 lic=Apache-2.0 lang=Go created=2020-10-22
    rel: v4.38.0 2026-12-19
element-hq/matrix-authentication-service archived=false push=2026-12-17 stars=298 issues=253 lic=AGPL-3.0 lang=Rust created=2024-09-06
    rel: v1.31.1 2026-12-17
node-saml/xml-crypto archived=false push=2026-12-24 stars=214 issues=66 lic=MIT lang=TypeScript created=2012-05-20
    rel: v6.4.0 2026-10-14
Sustainsys/Saml2 archived=false push=2026-12-18 stars=1009 issues=188 lic=NOASSERTION lang=C# created=2013-09-16
    rel: v2.12.0 2026-12-15
elimity-com/scim archived=false push=2026-12-09 stars=255 issues=16 lic=MIT lang=Go created=2019-03-26
    rel: v0.1 2024-03-17
TechEmpower/FrameworkBenchmarks archived=true push=2026-03-24 stars=8094 issues=1 lic=NOASSERTION lang=C++ created=2013-03-22
    rel: R23 2025-03-03
transact-rs/sqlx archived=false push=2026-12-29 stars=17905 issues=810 lic=Apache-2.0 lang=Rust created=2019-12-28
    rel:  
hyperium/h3 archived=false push=2026-12-10 stars=913 issues=72 lic=MIT lang=Rust created=2020-06-12
    rel: h3-webtransport-v0.1.3 2026-12-10
mozilla/uniffi-rs archived=false push=2026-12-28 stars=5278 issues=347 lic=MPL-2.0 lang=Rust created=2020-06-10
    rel:  
cedar-policy/cedar-for-agents archived=false push=2026-12-23 stars=69 issues=16 lic=Apache-2.0 lang=Rust created=2025-10-09
    rel: mcp-tools-sdk-v0.6.0 2026-12-17
```

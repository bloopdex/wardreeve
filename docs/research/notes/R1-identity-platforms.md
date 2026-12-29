# R1 - Identity platform competitive research (Aegis Phase 0)

Access date for EVERY URL below: 2026-12-29. Tags: **[F]** documented fact, **[I]** my interpretation, **UNVERIFIED** = could not confirm.
Source shorthand: `GH-API` = `api.github.com/repos/<repo>` (repo, `/releases/latest`, `/contributors?anon=true`, `/security-advisories`, GraphQL commit history since 2025-12-29). Advisory counts are *repo-published GitHub advisories only*; they are not normalised for auditing effort, so a high count is not proof of lower quality.

## 0. Bottom line

1. [I] "Native login + fine-grained authorization in one self-hosted product" is **no longer an empty category**. Two direct hits: **Authorizer** (Apache-2.0, one Go binary, OpenFGA embedded in-process since v2.3.0, 2026-06) and **FusionAuth + Permify** (acquired 2025-11-20). Ory has offered the parts for years. Keycloak has had policy authz for years and got an experimental AuthZEN PDP in 26.7.
2. [I] What I did **not** find: an open-source product where the identity store's own users/groups/orgs *are* relations in the authz graph, committed in the same transaction, with a per-decision explanation and what-if simulation. Everyone examined either asks the app to write tuples itself (Authorizer docs, FusionAuth docs), or syncs asynchronously with documented drift (Auth0 Relationship Sync, Early Access). Closest: WorkOS FGA (closed SaaS, native subjects) and Casdoor (Casbin over its own users/roles, no explain output found). That is a narrow gap, not a category gap.
3. [I] The strongest negative evidence is security cost: in 2026 GitHub advisories, Zitadel published 67, authentik 35, better-auth 39, Logto 36, Authorizer 39, Keycloak 18, Rauthy 16, Kanidm 10. Most are ordinary OAuth/SAML/MFA/tenant-isolation logic errors, i.e. exactly what a solo builder would write.

## 1. Capability matrix

Y = documented; P = preview/experimental/early access; $ = paid tier or add-on; N = documented absent; ? = UNVERIFIED.

| | Keycloak 26.8.4 | Auth0 | Okta | Ory 26.2.0 (OSS) | Zitadel 4.23.2 | FusionAuth 1.72.2 | Entra ID |
|---|---|---|---|---|---|---|---|
| Model | self-host | SaaS / managed private cloud | SaaS | self-host OSS / OEL / SaaS | self-host + SaaS | self-host + SaaS | SaaS |
| Language | Java (Quarkus) | closed | closed | Go (Polis: TypeScript) | Go + TS login UI | Java 25 | closed |
| Licence | Apache-2.0 | proprietary | proprietary | Apache-2.0; OEL commercial | AGPL-3.0 since v3 | proprietary | proprietary |
| OIDC | Y | Y | Y | Y | Y | Y | Y |
| Device flow | Y | Y | Y | Y (config: spec/config.json) | Y | Y | Y |
| PAR | Y | $ (HRI add-on) | Y | ? | N (open issue #10239) | ? | not in metadata |
| DPoP | Y | Y | Y | N found (#3235 closed 2022, no support in README) | N (open issue #5402) | $ Enterprise | N found in metadata |
| mTLS (RFC 8705) | Y | $ (HRI add-on) | not in metadata | ? | ? | ? | Y (metadata) |
| Token exchange 8693 | Y (standard v2) | $ plan-gated (custom TE) | Y | N (issue #1218 open since 2018) | Y | $ Enterprise | OBO flow (own extension) |
| SAML IdP / SP | Y / Y | Y / Y | Y / Y | via Polis (bridge) | Y / Y | Y / Y | Y / Y |
| SCIM server | Y (supported 26.8) | Y (inbound, enterprise conns) | Y | Polis dir-sync; native SCIM in Network/organizations | Y | $ Enterprise | outbound client; inbound ? |
| LDAP | federation source | connector | agent | N found | as IdP | connector $ | via Domain Services |
| Built-in authz beyond roles | policy PDP (RBAC/ABAC/JS/time/UMA) | FGA, separate contract | policies for app access; FGA = Auth0 FGA | Keto ReBAC (separate server) | N (roles + metadata) | Permify (separate server) | Azure ABAC conditions, Conditional Access |
| ReBAC | N | Y (separate) | Y (same product) | Y | N | Y (separate) | N |
| Explain / simulate | Evaluate tab + per-policy results | Expand, playground, model tests | Access Testing Tool (app sign-on policy) | Expand API | N | Permify tooling | Conditional Access What If |
| Tenancy | realms, organizations | Organizations, tenants | orgs | OSS single-tenant | instances > orgs > projects | tenants | tenants |
| Databases | PG, MySQL, MariaDB, MSSQL, Oracle... | n/a | n/a | PG, MySQL, CRDB, (SQLite dev) | PostgreSQL 14-18 only | PostgreSQL 15+, MySQL 8+ | n/a |

Sources are in the sections below. Metadata-based cells: Okta <https://okta.okta.com/.well-known/openid-configuration>; Entra <https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration>.

## 2. Keycloak

- **Version/repo** [F]: 26.8.4 (2026-12-21); repo created 2013-07-02; Java; Apache-2.0; ~38.8k stars; 2,048 contributors incl. anonymous; 33,196 commits; 3,375 commits in the last 12 months. GH-API keycloak/keycloak.
- **Architecture** [F]: Quarkus-based server; embedded Infinispan caches, JGroups discovery through the database (`jdbc-ping`) by default. <https://www.keycloak.org/server/caching>
- **Authentication** [F]: passkeys, WebAuthn, recovery codes, step-up, Kerberos, update-email, impersonation all default-enabled. <https://www.keycloak.org/server/features>
- **Protocols** [F]: implements PAR (9126), DPoP (9449), mTLS (8705), token exchange (8693), device flow (8628), CIBA, JAR (9101), DCR, SCIM 7643/7644, AuthZEN 1.0, OID4VCI. <https://www.keycloak.org/securing-apps/specifications>. Standard token exchange v2 supported; legacy v1 preview and deprecated. <https://www.keycloak.org/securing-apps/token-exchange>. SCIM server API: preview in 26.7, **supported in 26.8**. <https://www.keycloak.org/docs/latest/release_notes/index.html>. Resource indicators (8707), CIMD, SSF, client types: EXPERIMENTAL per source. <https://raw.githubusercontent.com/keycloak/keycloak/26.8.4/common/src/main/java/org/keycloak/common/Profile.java>
- **Authorization** [F]: "Authorization Services" is default-enabled. Policy types: user, role, client, group, client scope, regex, time, aggregated, JavaScript; docs claim ABAC, RBAC, UBAC, CBAC, rule-based, time-based and custom SPI. UMA 2 permission tickets. <https://www.keycloak.org/docs/latest/authorization_services/index.html>
  - No relationship model is documented there (full page text searched: no "ReBAC", "Zanzibar", "OpenFGA").
  - **Policy language**: none dedicated; UI/JSON policy objects plus JavaScript policies that must be deployed to the server as a JAR.
  - **Explain/simulate** [F]: the "Evaluate" tab lets you "simulate authorization requests and view the result". The response class carries per-resource results, the list of policies, each policy's PERMIT/DENY and nested associated policies. <https://raw.githubusercontent.com/keycloak/keycloak/26.8.4/core/src/main/java/org/keycloak/representations/idm/authorization/PolicyEvaluationResponse.java>. [I] So an admin-side explanation already exists for policy authz; it is not returned to the calling app.
  - **AuthZEN** [F]: from 26.7.0, experimental, "Do not use this feature in production"; Evaluation and Evaluations endpoints only (no Search API described). <https://www.keycloak.org/securing-apps/authzen-authorization>, <https://www.keycloak.org/2026/05/authzen-as-experimental-feature>. Open defects include subject.properties overwriting server-resolved identity attributes (#53328). GH issues keycloak/keycloak 53328, 54848, 49016 (preview tracking).
  - **OpenFGA** [F]: no official integration found. Community event publishers only: <https://github.com/embesozzi/keycloak-openfga-event-publisher> (61 stars), workshop (143 stars).
- **Multi-tenancy** [F]: realms; "as many realms as there is space for in the database". <https://www.keycloak.org/docs/latest/server_admin/index.html>. Organizations inside a realm: default-enabled; 26.7 added org-management roles and FGAP resource type; 26.8 lets one IdP link to multiple orgs (release notes).
  - Realm scaling, THIRD-PARTY measurement (Skycloak, hosting vendor; KC 26.6): 2000 empty realms ~2 GiB heap, but full restart 7.5 min and `GET /admin/realms` 39 s at 3000 realms; "practical operating limit is a few hundred"; login latency flat. <https://skycloak.io/blog/keycloak-realm-scaling-how-many-realms-per-cluster/>. No official numeric limit for organizations found: UNVERIFIED.
- **Databases** [F]: PostgreSQL 14-18, EDB 17-18, Aurora PG 15-17, MySQL 8.0/8.4, MariaDB 10.6-11.8, SQL Server 2019/2022, Oracle 19c/23, Azure SQL. **Galera explicitly not supported**; `dev-file`/`dev-mem` dev only; TiDB experimental. CockroachDB not listed; map-storage CRDB work was removed in 2023 (#24095), open requests #37949, #54844. <https://www.keycloak.org/server/db>
- **HA** [F]: single cluster and multi-cluster. 26.8 makes `stateless` (sessions in DB only) supported but off by default and deprecates `multi-site` (external Infinispan). Release notes above.
- **Sizing** [F]: 1 vCPU per 15 password logins/s (tested to 300/s); 1 vCPU per 120 client-credential grants/s (to 2000/s); 1 vCPU per 120 refresh/s (to 435/s); 150% CPU headroom; 1250 MB base RAM per pod incl. 10k cached sessions; DB 1400 write IOPS and 0.35-0.7 vCPU per 100 login/logout/refresh req/s. Conditions: c7g.2xlarge, 3 pods, two sites active/active, Aurora PG, 1M users, 20k clients, **Argon2 with 5 iterations, 7 MiB**, OpenJDK 21. <https://www.keycloak.org/high-availability/multi-cluster/concepts-memory-and-cpu-sizing>. 26.4 benchmark reached 2,000 logins/s + 10,000 refresh/s on 100k users. <https://www.keycloak.org/2025/10/keycloak-benchmark>
  - Hash defaults: Argon2 (non-FIPS), PBKDF2-SHA512 at 210,000 iterations (FIPS). server_admin guide.
- **SDKs** [F]: recommends generic OIDC libraries; own adapters "last resort". <https://www.keycloak.org/securing-apps/overview>
- **Security** [F]: 2024: 25, 2025: 16, 2026: 18 repo advisories. Notable: CVE-2026-18963 critical 9.1, unauthenticated takeover through reset-credentials, fixed 26.4.15 / 26.6.6 / 26.7.2 (<https://github.com/keycloak/keycloak/security/advisories/GHSA-6qm4-x97f-55fh>); CVE-2026-11800 JWT algorithm confusion; CVE-2026-9099 group-admin to realm-admin; CVE-2026-2092 encrypted SAML assertion validation; CVE-2024-8698 SAML signature.
- **Admin UI** full console + account console; **Extensibility** Java SPIs, themes, workflows, JS (preview), user federation SPI. <https://www.keycloak.org/server/configuration-provider>
- **Ops complexity** [I]: JVM + Infinispan tuning + DB; easing with DB-only sessions.
- **Vendor-documented limitations** [F]: DPoP not for implicit/hybrid; token exchange not for public clients; SCIM `/Users` returns only locally stored users, not federated ones; admin console exports unsuitable for backups; Galera unsupported (URLs above).

## 3. Auth0 (Okta Customer Identity)

- **Architecture** [F]: managed service; Private Cloud on AWS and Azure. Not self-hostable by customers. <https://auth0.com/docs/deploy-monitor/deploy-private-cloud.md>. Implementation language and databases: not published in what I read, UNVERIFIED.
- **Protocols** [F]: DPoP <https://auth0.com/docs/secure/sender-constraining/demonstrating-proof-of-possession-dpop.md>; **PAR and mTLS require Enterprise plan + Highly Regulated Identity add-on**, PAR not for public apps <https://auth0.com/docs/get-started/authentication-and-authorization-flow/authorization-code-flow/authorization-code-flow-with-par.md>, <https://auth0.com/docs/secure/sender-constraining/mtls-sender-constraining.md>; custom token exchange on B2C/B2B Professional and Enterprise <https://auth0.com/docs/authenticate/custom-token-exchange.md>; device flow; inbound SCIM on enterprise connections <https://auth0.com/docs/authenticate/protocols/scim/configure-inbound-scim.md>; SAML IdP and SP <https://auth0.com/docs/authenticate/protocols/saml.md>.
- **Authorization** [F]: core = RBAC. <https://auth0.com/docs/manage-users/access-control.md>. **Auth0 FGA is a separate product** (own dashboard, docs.fga.dev, API keys, stores) based on OpenFGA; "An enterprise contract is required". <https://docs.fga.dev/openfga-vs-auth0-fga>, <https://docs.fga.dev/subscription-plans.md>
  - Language: OpenFGA DSL with conditions; ReBAC tuples. Explain: "Expand is used for debugging and to understand why a user has a particular relationship". <https://docs.fga.dev/writing-data/advanced/check-read-expand.md>. Model tests via `.fga.yaml`.
  - Limits [F]: free trial 20 checks/s, 50k tuples, 100 MAU, 10 stores; enterprise default per store 500 checks/s, 150 writes/s, 20 ListObjects/s, 5 ListUsers/s (raisable). Marketing/test claim 1M RPS and 100B tuples.
  - **Auth0 Relationship Sync** [F]: Early Access, on request; turns Auth0 events into tuples. <https://docs.fga.dev/relationship-sync/overview.md>. Documented drift: "A change in Auth0 could fail to produce an event"; events can arrive out of order; "If a removal event never reaches FGA ... the user keeps access they no longer have"; removing a user from an org does not clean up role tuples; "Compare FGA with Auth0 periodically and reconcile". <https://docs.fga.dev/relationship-sync/limitations.md>. **[I] Best published evidence that bolted-together authn+authz has a real correctness problem.**
- **Tenancy/limits** [F]: 100,000 orgs per tenant and 100,000 members per org (raisable to 2M each on public cloud); 10 connections per org; 1,000 roles per tenant; 50 roles per user. <https://auth0.com/docs/troubleshoot/customer-support/operational-policies/entity-limit-policy>. Enterprise public cloud 100 RPS sustained. <https://auth0.com/docs/troubleshoot/customer-support/operational-policies/rate-limit-policy/rate-limit-configurations/enterprise-public.md>. Private cloud tiers to 10,000 RPS (docs index <https://auth0.com/docs/llms.txt>).
- **Security** [F]: published CVEs are mostly SDKs: nextjs-auth0 CVE-2025-46344, 48947, 67490, 67716, CVE-2026-40155; auth0-PHP CVE-2025-47275 and 48951 (both critical), CVE-2026-34236. <https://api.github.com/advisories?ecosystem=npm&affects=@auth0/nextjs-auth0>
- **SDKs** broad official set; **Extensibility** Actions (Node.js), with documented size/cache limits <https://auth0.com/docs/customize/actions/limitations.md>; **Admin UI** yes; **Ops** none (SaaS), but heavy deprecation cadence: seven dated EOLs between 2026-10 and 2027-06 seen at <https://auth0.com/docs/troubleshoot/product-lifecycle/deprecations-and-migrations>.
- **Sizing**: no per-vCPU numbers (SaaS).

## 4. Okta (Workforce Identity)

- **Architecture** [F]: multi-tenant SaaS; "each org is an isolated container" of users, groups, apps. <https://developer.okta.com/docs/concepts/multi-tenancy/>. Language/DB UNVERIFIED.
- **Protocols** [F] from live metadata of okta.okta.com: authorization_code, implicit, refresh, password, device_code, CIBA (poll), token-exchange, PAR endpoint, DPoP algorithms, private_key_jwt, spiffe_jwt, CIMD, ID-JAG chaining. No mTLS entries present. SAML and SCIM documented <https://developer.okta.com/docs/concepts/saml/>, <https://developer.okta.com/docs/concepts/scim/>. Custom authorization servers need the API Access Management add-on (via search, <https://developer.okta.com/docs/concepts/auth-servers/>).
- **Authorization** [F]: policies with rules over user, group, device, location, time, for apps and APIs. <https://developer.okta.com/docs/concepts/policies/>. Not a general app PDP. `okta.com/products/fine-grained-authorization` now serves the **Auth0 FGA** page. So "Okta FGA" and "Auth0 FGA" are the same product. <https://www.okta.com/products/fine-grained-authorization/>
- **Simulation** [F]: Access Testing Tool shows whether a user would get into an app and which rules matched. <https://help.okta.com/oie/en-us/content/topics/identity-engine/policies/access-testing-tool.htm>
- **Limits** [F, via search extract of Okta support pages]: 2,000 group rules per org; 100-group cap on groups claim for custom authorization servers; >100 policies per authorization server may degrade performance. <https://support.okta.com/help/s/article/groups-group-push-and-group-rules-limits>. Rate limits are bucketed <https://developer.okta.com/docs/reference/rate-limits/>.
- **Security** [F]: very active advisory page (at least 25 entries between 2026-10-13 and 2026-12-15, mostly SDKs, agents, Access Gateway). 2024: AD/LDAP delegated auth cache-key flaw, usernames >= 52 characters could log in without password under conditions (live 2024-07-23 to 2024-10-30). <https://trust.okta.com/security-advisories/>
- **Pricing** [F]: suites from $6 and $17 per user/month, $1,500 annual minimum; customer identity from $3,000/month. <https://www.okta.com/pricing/>

## 5. Ory (Kratos / Hydra / Keto / Polis)

- **Shape** [F]: separate Go servers: Kratos (identity), Hydra (OAuth/OIDC), Keto (Zanzibar), Oathkeeper (proxy), Polis (TypeScript, ex-BoxyHQ Jackson: SAML to OIDC bridge and SCIM directory sync), and new Talos (API keys). All at v26.2.0, released 2026-03-20; no newer OSS release by 2026-12-29. GH-API; <https://raw.githubusercontent.com/ory/polis/main/README.md>; <https://raw.githubusercontent.com/ory/docs/master/docs/talos/index.md>
- **Licence split** [F]: OSS Apache-2.0; "Enterprise features (e.g. multi-tenancy, ROPC)" not in OSS; management of OSS is CLI only (no GUI); CVE patching for OSS "self-managed". <https://raw.githubusercontent.com/ory/docs/master/src/components/Shared/deploy-intro/deploy-compare.mdx>. Vendor positions OSS as "evaluation, prototyping, and full-control self-hosting"; "Community-only updates can lag". <https://raw.githubusercontent.com/ory/docs/master/docs/oel/getting-started/index.mdx>
- **Multi-tenancy** [F]: "The Ory Kratos open-source version is intended for single-tenant use only. Its data model isn't architected to support the data isolation, scalability, and operational needs of a multi-tenant environment." <https://raw.githubusercontent.com/ory/docs/master/docs/kratos/guides/multi-tenancy-multitenant.md>
- **Protocols** [F]: Hydra README lists 6749, 6819, 7009, 7662, 7591/7592, 7636, 7523. Token exchange issue #1218 open since 2018; no DPoP listed; RFC 8707 requested 2026-12 (#4157). <https://raw.githubusercontent.com/ory/hydra/master/README.md>. PAR/mTLS UNVERIFIED.
- **Authorization** [F]: Keto = relation tuples + Ory Permission Language (TypeScript subset); expand API shows who has access "and why". <https://raw.githubusercontent.com/ory/docs/master/docs/keto/index.mdx>, <https://raw.githubusercontent.com/ory/docs/master/docs/keto/guides/expand-api-display-who-has-access.mdx>. **snaptoken: "This field is not implemented yet and has no effect"** in the check proto. <https://raw.githubusercontent.com/ory/keto/master/proto/ory/keto/relation_tuples/v1alpha2/check_service.proto>. ABAC tuple request #319 closed; no conditions feature found: UNVERIFIED as absent.
- **Integration** [I]: Keto subjects are strings the app supplies; nothing in the docs read ties Kratos identities to Keto automatically. "One vendor, several servers", not one engine.
- **DB** [F]: PostgreSQL 12+, MySQL 8+, CockroachDB; SQLite not for production. <https://raw.githubusercontent.com/ory/docs/master/docs/hydra/self-hosted/dependencies-environment.md>
- **HA** [F]: stateless over SQL; mail courier must be a singleton in multi-instance. <https://raw.githubusercontent.com/ory/docs/master/src/components/Shared/kratos/10_scalability.mdx>
- **Performance** [F]: no per-vCPU guide found. Case study: Hydra (OEL) with CockroachDB for OpenAI, "over 1.2 Billion weekly active users". <https://www.ory.com/case-studies/openai>
- **Security** [F]: CVE-2026-33503/33504/33505: SQL injection through forged pagination tokens in Kratos, Hydra, Keto (high, 2026-03-20); CVE-2024-45042. Keto production guide now tells operators to set `secrets.pagination`. GH-API; <https://raw.githubusercontent.com/ory/docs/master/docs/keto/guides/production.md>
- **Pricing** [F]: Network from $770/yr; Growth $9,350/yr with 3 orgs; SCIM and one-click SAML only on Enterprise. <https://www.ory.com/pricing>

## 6. Zitadel

- **Repo** [F]: v4.23.2 (2026-12-22); created 2020-03-16; Go; 268 contributors; 4,764 commits (623 in the last 12 months); ~15.9k stars. GH-API.
- **Architecture** [F]: event sourcing + CQRS; docs state it is eventually consistent; all-in-one binary. <https://zitadel.com/docs/concepts/architecture/software>. gRPC + REST. Login V2 is a separate TypeScript app.
- **Protocols** [F]: auth code/PKCE, client credentials, device, implicit, JWT profile, refresh, token exchange; ROPC deliberately not supported. <https://zitadel.com/docs/apis/openidoauth/grant-types>. SAML IdP and SP; SCIM 2.0 server for users <https://zitadel.com/docs/apis/scim2>, Groups resource still an open request (#13234); LDAP as identity source <https://zitadel.com/docs/guides/integrate/identity-providers/ldap>. **DPoP (#5402, since 2023) and PAR (#10239, 2025) still open.**
- **Authorization** [F]: RBAC + delegated project grants. Vendor's own position: "the most effective way to implement fine-grained authorization in ZITADEL is by using custom application logic for smaller projects, or ... an available third-party tool such as warrant.dev, cerbos.dev". <https://zitadel.com/blog/fine-grained-authorization> (older post; no later statement found). No relationship model, no policy language, no decision simulation found.
- **Tenancy** [F]: Instance > Organization > Project; README claims "Native & Unlimited" B2B orgs and calls Keycloak realms "Scaling limits". <https://raw.githubusercontent.com/zitadel/zitadel/main/README.md>. No numeric limit found.
- **DB history** [F]: Cloud moved from CockroachDB to PostgreSQL for residency, latency, cost and simplicity (3 nodes x 8 CPU/32 GB per region at 40-50% use) <https://zitadel.com/blog/move-to-postgresql>; **v3.0.0 (2025-05-02): "Cockroach DB support is removed"** and licence to AGPL3 <https://github.com/zitadel/zitadel/releases/tag/v3.0.0>; mirror tool for migration. Now PostgreSQL 14-18 only. <https://zitadel.com/docs/self-hosting/manage/database>
- **Licence** [F]: AGPL-3.0-only core; APIs/protos/SDKs Apache-2.0 or MIT; contributions accepted under Apache-2.0 without CLA. <https://raw.githubusercontent.com/zitadel/zitadel/main/LICENSING.md>, <https://zitadel.com/blog/apache-to-agpl>
- **Sizing** [F]: ~512 MB RAM, <1 core for the app; DB about 1 core per 100 req/s with 4 GB per core; 4 cores available for password hashing; minimal HA = 3 nodes of 4 CPU / 16 GB. <https://zitadel.com/docs/self-hosting/manage/production>. Benchmarks page mostly describes methodology <https://zitadel.com/docs/apis/benchmarks>.
- **Security** [F]: repo advisories 14 (2024), 16 (2025), **67 in 2026 (8 critical, 36 high)**; clusters: Login V1/V2 account takeover, cross-organization ID collisions (create user/project with another org's ID), host-header injection. GH-API security-advisories.
- **Extensibility**: Actions V2 (webhook targets), GA in v4. **Admin UI**: yes.
- **Vendor-documented limitations**: token exchange does not accept refresh tokens; eventual consistency; many technical advisories with breaking changes <https://zitadel.com/docs/support/technical_advisory>.
- **Team/funding** [secondary, estimates]: ~20-30 people; $15.5M raised incl. $9M Series A 2024-11 (<https://prnewswire.com/news-releases/zitadel-raises-9-million-series-a-to-advance-cloud-native-identity-infrastructure-302311461.html>; headcount from Dealroom/other directories, conflicting).

## 7. FusionAuth

- **Architecture** [F]: Java (bundled Java 25); stateless nodes, state in DB; optional Elasticsearch/OpenSearch. <https://fusionauth.io/docs/get-started/download-and-install/system-requirements>, <https://fusionauth.io/docs/deploy/production/cluster.md>
- **Licence** [F]: proprietary customer licence (v2, 2026-05-04); Community edition free, self-hosted. <https://fusionauth.io/license>
- **Protocols** [F]: RFC 6749, 8628 device, 8693 token exchange (added 1.70.0). <https://fusionauth.io/docs/authentication/oauth.md>. **Enterprise-only: SCIM, token exchange, DPoP, CIMD, Tenant Manager, FGA hosting/support.** Entities + client credentials need Starter. <https://fusionauth.io/docs/concepts/plans-and-limits/plans-features.md>, <https://fusionauth.io/docs/authentication/oauth/dpop.md>
- **Authorization** [F]: app roles; Entity Management permissions; **FusionAuth FGA by Permify**. Acquisition 2025-11-20 "Unifying AuthN + AuthZ in a Single Deploy Anywhere Platform". <https://fusionauth.io/blog/fusionauth-permify-pr>. Reality in docs, a year on: "Install Permify", set schema, "Add authorization data mapping relationships between FusionAuth users and Permify entities", add checks. <https://fusionauth.io/docs/authorization/fine-grained-authorization.md>. Admin UI page added; schema display still an open issue (fusionauth-issues #3361, #3400). [I] One brand, two servers, app-written tuples.
  - Permify: Go, AGPL-3.0, v1.7.6 (2026-11-05), ReBAC + attributes + rules DSL, "remains completely open source" and standalone. <https://github.com/Permify/permify/releases/tag/acquisition-announcement>
- **Tenancy** [F]: tenants inside one instance; thousands of tenants raise memory needs. Concepts: <https://fusionauth.io/docs/concepts/types/tenants.md>
- **DB** [F]: PostgreSQL 15+; MySQL 8+ works, but "FusionAuth tests only with PostgreSQL". MySQL Group Replication unsupported.
- **Sizing** [F]: EC2 table with **PBKDF2 load factor 24,000**: t3.medium 10-20 logins/s, m5.large 30-50 logins/s; 512 MB-1 GB per node; DB 256 GB RAM for hundreds of millions of objects at 1000 logins/s (system-requirements page). [I] 24,000 iterations is far below Keycloak's 210,000 PBKDF2-SHA512; numbers are not comparable.
- **SDKs**: Java, .NET, Go, PHP, Python, Ruby, TypeScript, Android, Swift, React, Angular, Vue. **Extensibility**: JS lambdas, webhooks, Kafka, password-hash plugins.
- **Security** [F]: 1.69.2 "critical security issue that could result in account takeover"; 1.69.4 multiple flaws incl. account takeover; 1.72.2 HTTP/XSS fixes. Release notes give little detail. <https://fusionauth.io/docs/release-notes.md>
- **Vendor-documented limitations** [F]: SAML binding gaps, immutable ids, search returns whole users, 191-char fields. <https://fusionauth.io/docs/concepts/plans-and-limits/limitations.md>

## 8. Microsoft Entra ID

- **Architecture** [F]: partitioned directory; one primary replica per partition takes writes, reads from many secondaries, geo-distributed. <https://learn.microsoft.com/en-us/entra/architecture/architecture>
- **Protocols** [F] from metadata: device code, private_key_jwt, self_signed_tls_client_auth, certificate-bound access tokens; no PAR or DPoP fields. On-behalf-of flow for delegation <https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow>. SCIM as client to apps <https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups>. LDAP only through Domain Services <https://learn.microsoft.com/en-us/entra/identity/domain-services/overview>.
- **Authorization** [F]: app roles and groups in tokens for custom apps <https://learn.microsoft.com/en-us/entra/identity-platform/custom-rbac-for-developers>; Azure ABAC = conditions on Azure role assignments, with custom security attributes <https://learn.microsoft.com/en-us/azure/role-based-access-control/conditions-overview>. No ReBAC engine for custom apps found.
- **Simulation** [F]: Conditional Access **What If** tool and Evaluation API. <https://learn.microsoft.com/en-us/entra/identity/conditional-access/what-if-tool>
- **Limits** [F] (page updated 2026-12-07): 300,000 objects default with a verified domain; 100 custom roles; 240 Conditional Access policies; 15,000 dynamic groups; 200 groups max in JWT (then overage claim), 150 in SAML; app-role assignment does not honour nested groups; 1,500 app-role assignments per principal; role changes up to 15 min. <https://learn.microsoft.com/en-us/entra/identity/users/directory-service-limits-restrictions>. External ID: 200 req/s per external tenant, 20/s per IP. <https://learn.microsoft.com/en-us/entra/external-id/customers/reference-service-limits>
- **Security** [F]: CVE-2025-55241 (CVSS 10.0): undocumented actor tokens + legacy Graph API not validating tenant gave impersonation of any user incl. Global Admin in any tenant; fixed server-side. <https://dirkjanm.io/obtaining-global-admin-in-every-entra-id-tenant-with-actor-tokens/>, <https://nvd.nist.gov/vuln/detail/CVE-2025-55241>. [I] The canonical "tenant claim not checked" failure.
- Not gathered: SDK list, pricing, extensibility detail.

## 9. Brief ones

| Product | Facts (GH-API unless linked) | Authz beyond roles |
|---|---|---|
| **authentik** 2026.11.1 | Python (+Go, JS/TS parts); MIT core, separate enterprise licence, docs CC BY-SA (<https://raw.githubusercontent.com/goauthentik/authentik/main/LICENSE>); 686 contributors; Redis removed in 2025.10, PostgreSQL only, ~50% more DB connections (<https://docs.goauthentik.io/releases/2025.10>); 2026 advisories: 35 (6 critical) incl. RCE through policy test endpoint CVE-2026-25227 | Python expression policies gate login/app access (<https://docs.goauthentik.io/customize/policies/expression>); no app PDP or ReBAC found |
| **Authelia** 4.39.28 | Go, Apache-2.0, since 2016; OpenID certified though labelled beta; SAML provider and admin dashboard only on roadmap (<https://www.authelia.com/roadmap/>); very few advisories | Per-domain/URL/subject access rules for a proxy |
| **Logto** 1.47.0 | TypeScript, MPL-2.0, PostgreSQL; 143 contributors; 36 advisories in 2026 | RBAC only: "All permissions are managed through a role-based access control (RBAC) system" (<https://docs.logto.io/authorization>) |
| **SuperTokens** 12.6.0 | Java core, Apache-2.0 + `ee/` licence; 27 advisories in 2026 | roles |
| **Casdoor** 4.38.0 | Go, Apache-2.0; OAuth/OIDC/SAML/CAS/LDAP/SCIM/WebAuthn/MCP; top committer 1,980 of 4,565; GitHub advisory DB shows 5 critical on 2026-05-28 incl. auth bypass and SAML callback accepting unverified responses (<https://api.github.com/advisories?affects=github.com/casdoor/casdoor>) | **Yes, native**: permissions are Casbin models/policies over Casdoor users and roles, exposed by `/api/enforce` (<https://casdoor.org/docs/permission/overview>, <https://casdoor.org/docs/permission/exposed-casbin-apis>). No explain output documented there |
| **Rauthy** 0.38.5 | Rust, Apache-2.0; embedded Hiqlite (Raft SQLite) or Postgres; ~40 MB RAM; DPoP, device, token exchange, SCIM to downstream clients, read-only LDAP; no SAML in feature list; independent audit under NGI Zero Core (<https://raw.githubusercontent.com/sebadob/rauthy/main/README.md>) | attributes/groups/roles in tokens; none |
| **Kanidm** 1.12.4 | Rust, MPL-2.0; own DB; passkeys, OIDC, RADIUS, Unix/PAM, read-only LDAP; replication supports two-node HA; eventual consistency (<https://github.com/kanidm/kanidm>, <https://kanidm.github.io/kanidm/stable/repl/>) | internal access controls only |
| **Better Auth** 1.7.32 | TypeScript library, MIT, since 2024-05; 1,054 contributors, 31k stars; 39 advisories in 2026 | organization roles/permissions plugin; no ReBAC found |
| **ThunderID** 1.1.2 (WSO2/Asgardeo origin) | Go, Apache-2.0, LF Decentralized Trust; created 2025-05, v1.0.0 on 2026-08-15; 120 contributors, 7,608 commits (<https://github.com/thunder-id/thunderid>) | hierarchical resources with derived permissions + RBAC |
| **zeroauthy** 1.0.0 | Go, Apache-2.0; "clean-room" Auth0 API clone; repo 2026-10-14, v1.0.0 2026-12-24; one person 1,866 commits, "claude" 66; OpenID certified (Basic, Config, Form Post); SQLite/PG/MySQL (<https://github.com/occupysaas/zeroauthy>) | orgs, RBAC; no FGA in FEATURES |
| **Hexclave** (ex Stack Auth) | TypeScript; 6.9k stars | not examined |

## 10. Question (a): who really combines native authn and fine-grained authz?

| Product | Self-host | Engine | How integrated | Explain/simulate |
|---|---|---|---|---|
| **Authorizer** 2.5.4 (2026-12-28) | Y, Apache-2.0, single Go binary | embedded **OpenFGA** in-process, same SQL DB by default; since 2.3.0 (2026-06-16) | Shared process, DB, console, tokens. Still **app-written tuples**, including "User joins an organization -> write `user:<id>` member `organization:<orgId>`". OIDC, SAML IdP+SP, SCIM, multi-tenant, token exchange | `_fga_expand` for "why can X see Y?" (admin); no simulation found |
| **FusionAuth + Permify** | Y, mixed licences | separate server | see section 7 | Permify tooling (not examined) |
| **Ory Kratos+Hydra+Keto** | Y | separate servers | common vendor and SDK, no automatic identity link found | expand |
| **Keycloak Authz Services** | Y | in-process, policy-based | deepest identity integration (roles, groups, attributes native), no graph | Evaluate tab, per-policy result |
| **Casdoor + Casbin** | Y | in-process library | same DB, same users/roles | none found |
| **Auth0/Okta FGA** | N | separate product + Early Access sync | documented drift | expand, playground |
| **Gravitee AM** | Enterprise licence | external OpenFGA behind AuthZEN PDP | "not production-ready" (<https://documentation.gravitee.io/am/guides/authorization-engines/openfga>) | - |
| **WorkOS FGA** | N | hosted | subjects are org memberships and groups; "integrates natively" with SSO, Directory Sync, AuthKit; no schema DSL (<https://workos.com/docs/fga>) | ? |
| **Descope** | N | hosted | ReBAC schema; IdP groups can auto-create relations at SSO login (<https://docs.descope.com/authorization/rebac>) | ? |
| **beyondoss/auth** | Y, AGPL, Rust | own Zanzibar engine in the app's Postgres | authn + relations in one schema; `GET /v1/authz/traces` decision audit; 0 stars, one author, v0.1.8 (<https://github.com/beyondoss/auth>) | traces |
| **jinwovo/aegis** | code only, 1 star | own ReBAC, Java/Kafka | demo with explain path, literally named Aegis (<https://github.com/jinwovo/aegis>) | claims explain |
| Authress, Qeet ID | - | - | surfaced by search; Authress is authn+authz SaaS (<https://authress.io/>); Qeet ID repo did not resolve: UNVERIFIED | - |
| Zitadel, Logto, authentik, Authelia, SuperTokens, Rauthy, Kanidm | Y | none | roles only | - |

Authorizer sources: <https://raw.githubusercontent.com/authorizerdev/authorizer/main/README.md>, <https://docs.authorizer.dev/core/authorization>, <https://docs.authorizer.dev/core/fga-guide>, release list. Its first attempt (PR #607, "Keycloak-Core Policy Engine") was replaced nine days later in the RCs by embedded OpenFGA (PR #625). [I] A near-solo project (Lakhan Samani, 1,535 commits since 2021) decided *not* to own a bespoke engine.

## 11. Question (b): is there a gap?

**Evidence against a gap** [F unless marked]
- Authorizer already matches most of the headline pitch, is free, permissive, five years old and actively released.
- FusionAuth paid to buy the same idea, with paying customers and a sales team.
- Keycloak is moving toward it: AuthZEN PDP, SCIM supported, DB-only sessions, organizations.
- AuthZEN 1.0 is final (<https://openid.net/specs/authorization-api-1_0-final.html>), so "any IdP + any PDP" gets cheaper, weakening bundling as an argument [I].
- Entry cost has collapsed: zeroauthy produced a certified Auth0-compatible server in ~10 weeks, mostly from one account. "I built an IdP" is no longer a differentiator [I].

**What may remain** [I]
1. *Transactional unification*: identity, group, org membership and resource relations in one store, one commit, so revocation has no sync window. Auth0 documents the failure mode; Authorizer leaves it to the app.
2. *Decision explanation and what-if simulation as an API*, across roles, relations and policy together. Existing tools explain within one layer only.
3. *Small operational footprint with real multi-tenancy in the free version*: Ory OSS excludes it, FusionAuth gates SCIM/DPoP, Zitadel lacks FGA/DPoP/PAR and is AGPL.
4. Commercial demand for 1-3 is **UNVERIFIED**; I found no buyer data. Weak signal only: a Zitadel forum user adopting OpenFGA for hierarchical decisions.

**Realistic framing** [I]: credible as a portfolio/learning-grade system, or a niche tool; not credible as a drop-in replacement for Keycloak in protocol breadth (SAML, LDAP, Kerberos). Cheapest route to test the gap: embed OpenFGA or a small checker rather than writing a general engine, and cut SAML from the first version (SAML parsing/validation flaws recur across Keycloak, authentik, Zitadel, Logto, SuperTokens and Casdoor in 2026).

## 12. Question (c): team size and effort

| Project | Start | Contributors (incl. anon) | Commits (all / last 12 mo) | Concentration | Active humans, 12 mo (top-100 contributors: >=10 commits / >=50) | Backing |
|---|---|---|---|---|---|---|
| Keycloak | 2013-07 | 2,048 | 33,196 / 3,375 | wide | 49 / 21 | 11 active maintainers, 8 at IBM (<https://raw.githubusercontent.com/keycloak/keycloak/main/MAINTAINERS.md>); CNCF |
| Zitadel | 2020-03 | 268 | 4,764 / 623 | top author 1,108 | 18 / 6 | VC, ~20-30 people (estimate) |
| Ory Kratos | 2018-05 | 247 | 5,254 / 302 | aeneasr 3,039 | 10 / 2 (public mirror) | VC, $27.5M (CB Insights via search) |
| Ory Hydra | 2015-05 | 326 | 4,528 / 173 | aeneasr 1,870 + arekkas 227 | not computed | same |
| authentik | 2019-12 | 686 | 25,916 / 5,775 | BeryJu 9,194 | 17 / 10 | company (Authentik Security Inc.), $2M raised (CB Insights via search) |
| Rauthy | 2023-07 (public) | 92 | 3,541 / 556 | **sebadob 3,012 = 85%** | 8 / 2 | one person + NGI Zero grant 2025-01..08 (<https://nlnet.nl/project/Rauthy/>) |
| Kanidm | 2019-02 | 172 | 2,937 / 366 | Firstyear 1,196, yaleman 391 | 2 / 1 | two people; first release candidate 2019-11, first non-prerelease tag I found is v1.2.0, 2024-05-01, about five years after the repo was created |
| Casdoor | 2020-10 | 336 | 4,565 / 1,419 | hsluoyz 1,980 | - | Casbin org |
| Authorizer | 2021-06 | >=30 | 1,842 / 724 | lakhansamani 1,535 | - | one person |

[I] Rauthy shows that one skilled person can ship a respected, audited OIDC provider in roughly 3 years of steady work, still 0.x, *without* SAML, native multi-tenancy or an authorization engine. Bot commits inflate authentik and Kanidm totals. GitHub creation dates may post-date private work.

### Security load, 2026 repo advisories
| | total | critical | high |
|---|---|---|---|
| Zitadel | 67 | 8 | 36 |
| better-auth | 39 | 4 | 19 |
| Authorizer | 39 | 4 | 24 |
| Logto | 36 | 1 | 22 |
| authentik | 35 | 6 | 24 |
| SuperTokens | 27 | 1 | 15 |
| Keycloak | 18 | 1 | 12 |
| Rauthy | 16 | 0 | 4 |
| Kanidm | 10 | 1 | 3 |

Zitadel went 14 -> 16 -> 67 (2024/25/26). [I] The jump across unrelated projects suggests cheaper automated auditing; cause UNVERIFIED. Recurring classes to design tests around: object ID chosen by caller across tenants; MFA skipped by switching flow; code/token not bound to client or redirect_uri; IdP email trusted without verification; host/forwarded header trust; SAML signature wrapping/audience/replay; panic-on-input DoS in Rust (Rauthy, Kanidm).

## 13. Name check: "Aegis" (facts only, no legal view)

- **Aegis Identity Software, Inc.** (Englewood, Colorado; founded 2011): an actual **IAM vendor**, products Trident / TridentK12 Identity Manager for education. Reported acquired (assets and contracts by GTRI, now Zivaro, 2018 press item via search). <https://www.cbinsights.com/company/aegis-identity-software>, <https://www.trustradius.com/products/tridentk12-identity-manager/details>, <https://www.cioreview.com/aegis-identity-software-2013>. Current status of the mark/product UNVERIFIED (aegisidentity.com did not respond).
- **Aegis Authenticator** (Beem Development): Android 2FA app, 13,960 stars, <https://github.com/beemdevelopment/Aegis>, <https://getaegis.app/>. Same problem domain (login/OTP).
- **AEGIS AEAD**: now **RFC 10032** (Informational, September 2026) <https://www.rfc-editor.org/rfc/rfc10032.txt>. A Rust IAM using it would have "aegis" twice in its dependency tree.
- **Forrester AEGIS** framework ("Agentic AI Enterprise Guardrails For Information Security"), widely cited by security vendors <https://www.forrester.com/technology/aegis-framework>.
- **Auth projects with the same name**: theinventorylib/aegis, "Better Auth for Go", v2.3.1 (<https://github.com/theinventorylib/aegis>); `aegis-auth-navchetna` on PyPI, "unified identity management system" (<https://pypi.org/project/aegis-auth-navchetna/>); jinwovo/aegis "Zero Trust IAM, Zanzibar-style ReBAC"; Swatantra-66/aegis IAM portal. GitHub search `aegis iam` = 54 repos, `aegis identity` = 176, `aegis` in name = 27,135 (includes Aegisub).
- **Security products**: Neysa Aegis LLM Shield (<https://neysa.ai/aegis>), Justin0504/Aegis (policy enforcement for AI agents, 499 stars), automorphic-ai/aegis (LLM firewall).
- **Registries**: crates.io `aegis` TAKEN (AEAD, 5.5M downloads, updated 2026-12-22); `aegis-core`, `aegis-server`, `aegis-auth` taken; `aegis-iam` free. npm `aegis` TAKEN (dormant, 0.1.0); `aegis-auth` taken; `aegis-iam` free. PyPI `aegis` TAKEN ("Authentication library for aiohttp", 2020); `aegis-iam`, `aegis-auth` free.
- **GitHub**: user `Aegis`, orgs `aegis-auth` and `Aegis-Security`, user `aegisauth` taken; `aegis-iam`, `aegisiam` returned 404.
- **Domains**: aegis.com = a security/investigations company; aegis.io responds; aegis.dev, aegis.security, aegisiam.com, aegis-iam.com did not answer HTTPS (this is not an availability check).
- No trademark register was queried. UNVERIFIED.

## 14. Contradictions and caveats
- Zitadel README tells buyers Keycloak realms have scaling limits; Keycloak docs say limited only by DB space; third-party test puts the cost in restart/admin time, not login.
- A CIAM comparison site (guptadeepak.com) says ReBAC clusters around Auth0, WorkOS, Authress, Ory, Casdoor and omits Authorizer and FusionAuth/Permify; do not rely on it for the gap claim.
- Ory docs say "scales effortlessly" but give no sizing numbers.
- Login-per-second figures use different hashes (Keycloak Argon2 5 it/7 MiB; FusionAuth PBKDF2 24,000) and must not be compared directly.

## 15. Not verified
Okta/Auth0/Entra internals (language, DB); Okta numeric limits read only through search extracts; Hydra PAR/mTLS and Zitadel/FusionAuth mTLS and FusionAuth PAR; Keto ABAC absence; Keycloak organization count limits; WSO2 Identity Server docs (HTTP 403); Permify explain/simulate; WorkOS/Descope explain; employee counts; trademark registers; SDK lists for Ory, Zitadel, Okta, Entra. None of the products was installed or tested.

# Aegis project overview

- Status: RESEARCH complete, awaiting approval. No product code exists.
- "Aegis" is a working name. See [the name check](../research/phase-0-research.md#name-check).

## Executive summary

Aegis is a proposed self-hosted identity and access management (IAM) server: sign-in, OAuth/OpenID Connect provider, and authorization in one program with one database.

The research supports a **narrow** product, not the comprehensive platform described in the vision:

- "Login plus fine-grained authorization in one self-hosted product" already exists. Authorizer (Apache-2.0, one Go binary) embeds OpenFGA; FusionAuth bought Permify.
- What I did not find in an open-source product: users, groups, organizations and resource relationships in **one graph, changed in one transaction**, with **every decision explained** and **policy changes simulated** before they take effect.
- Whether anyone will pay for or adopt that is unverified. No buyer evidence was found.

Verdict: **CONSIDER, narrowed.** The project misses two of the three gates for "Build". Naming one real first application would close the usefulness gate. Details: [phase-0-research.md](../research/phase-0-research.md).

## Problem

Teams that build multi-tenant software need sign-in and answers to "may this user do this to that object?". Today they combine an identity provider with a separate authorization service. The two hold different copies of who belongs to what.

- Auth0 documents the result for its own pair of products: if a removal event never arrives, "the user keeps access they no longer have" ([source](https://docs.fga.dev/relationship-sync/limitations.md)).
- When access is wrong, no single component can explain why. The role lives in one system, the relationship in another, the policy in a third.
- Changing a policy is a gamble when nobody can list who gains or loses access.

Inside BloopLab, six projects contain hand-written identity or access code (Tallyset, Weftcheck, OpsPilot, GuardChange, PaperFlow, Vaultline Dashboard). That shows repeated work. It does not show that those projects would switch: each is deliberately a single self-contained program.

## Vision

An application of any kind asks Aegis who the user is and what they may do, without changing its database, ORM, language or structure. Every answer can be explained, and every rule change can be previewed.

## Product boundaries

| Belongs in Aegis | Belongs elsewhere |
|---|---|
| Users, groups, organizations, service accounts | Business records and their schema |
| Sign-in, sessions, tokens, OAuth/OIDC | Email and SMS delivery (SMTP or provider) |
| Roles, relationships, policies, decisions, explanations | Enforcing the decision: always the application |
| Its own audit trail | Log storage and SIEM (export only) |
| Signing keys, wrapped by an outside key | Key vaults and HSMs (interface only) |
| Accepting workload tokens from other issuers | Issuing SPIFFE identities (SPIRE does this) |
| | SAML parsing: separate bridge process if ever needed |
| | Risk scoring, bot detection, identity proofing |

Authentication and authorization are separate modules with one shared directory. Either can be used alone: an application may call the decision API with subjects from another identity provider.

## Goals

1. One transaction for a change to identity, membership and access. No sync window.
2. A reason with every decision, including refusals.
3. A preview of who gains and loses access before a policy goes live.
4. Real tenant isolation in the free edition.
5. Small to run: one binary, one PostgreSQL.
6. Refuse on error, timeout, missing data or stale data.

## Non-goals

- Feature parity with Keycloak, Okta or Entra.
- A new policy language or a general graph database.
- Every historical protocol. Implicit flow and password grant are rejected permanently.
- Support for several databases at once.
- Scripts running inside the server.
- A hosted service.

## Target users

| Who | Needs | Not served by 1.0 |
|---|---|---|
| Developer of a multi-tenant web product | OIDC sign-in, organizations, per-object access | Native mobile SDKs |
| Tenant administrator | Manage members, see why someone has access | Self-service SAML setup |
| Security reviewer or auditor | Who can access X, who changed what, tamper-evident log | Compliance reports |
| Operator | Install, back up, restore, upgrade, rotate keys | Active/active regions |

## Use cases

1. **Sign in.** A web app sends users to Aegis with standard OIDC and gets a session.
2. **Decide.** The app asks "may Ana approve invoice 42 now?", passing the invoice's state and amount. Role, relationship, tenant, sign-in strength and denials are all considered.
3. **Explain.** Support asks why Ana was refused and sees the rule, the missing relationship and the policy version.
4. **Preview.** An administrator edits a policy and sees that 3 people gain and 1 loses access among the saved scenarios.
5. **Remove.** A member is removed. Their sessions, refresh tokens and derived access end with that commit.
6. **Service calls.** A background job authenticates with its own key, not as a fake user.

## Scope

**Initial release (1.0).** Users, organizations and groups; passwords, passkeys, TOTP and recovery; OIDC provider with code + PKCE, refresh and client credentials; upstream OIDC sign-in; sessions and revocation; tenants; roles, relationships and policies in one decision; explanation; policy versions, tests and preview; REST API; CLI; administration pages; audit log; backup and restore. Exact list: [requirements](../requirements.md).

**Later, on evidence.** Delegation and just-in-time access; approvals and separation of duties beyond the basic form; obligations beyond the basic contract; remote evaluators; SCIM; device flow; DPoP and PAR; workload federation.

**Only with a paying or committed user.** SAML bridge, LDAP, mutual TLS, FAPI, access reviews, visual policy editing.

## Success measures

1. One real application runs on it (an owner product or an outside adopter).
2. The OpenID conformance suite passes on every build.
3. An outside reviewer finds no way across tenants.
4. A restore drill meets the recovery targets.

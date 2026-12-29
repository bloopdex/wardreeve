# What Wardreeve is, and is not

## The problem

Teams that build software for many customers need sign-in, and answers to "may this person do this to that object?". Today they join an identity
provider with a separate authorization service. The two hold different copies of who belongs to what.

- Auth0 documents the result for its own pair of products: if a removal event never arrives, "the user keeps access they no longer have"
  ([source](https://docs.fga.dev/relationship-sync/limitations.md)).
- When access is wrong, no component can explain why: the role lives in one system, the relationship in another, the policy in a third.
- Changing a policy is a gamble when nobody can list who gains or loses access.

## The answer

People, groups, roles, relationships and policies in one database, changed in one transaction, decided by one engine that says why. Applications ask
over standard protocols and keep their database, language and structure.

## Belongs in Wardreeve, belongs elsewhere

| In Wardreeve | Elsewhere |
|---|---|
| People, groups, organizations, service accounts | Business records |
| Sign-in, sessions, tokens, OAuth and OpenID Connect | Sending mail and SMS |
| Roles, relationships, policies, decisions, explanations | **Enforcing the decision: always the application** |
| Requests, approvals, reviews of access | Business workflows |
| Its audit log | Log storage, SIEM |
| Its signing keys | Key stores and HSMs |
| Accepting tokens of workloads | Issuing identities to workloads (SPIRE) |
| | Bot detection, identity proofing |

Sign-in and authorization can each be used without the other.

## Who it is for

| Who | Gets |
|---|---|
| Developers of applications with many customers | OpenID Connect, organizations, access per object, a policy that is tested like code |
| Administrators of a tenant | Members, roles, requests, and why somebody has access |
| Security reviewers | Who can reach what, who changed what, a log that shows tampering |
| Operators | One program, one database, commands for backup, restore, keys and trouble |

## Not goals

- Every feature of Keycloak, Okta or Entra.
- A policy language or a graph database of its own.
- Code of tenants inside the server.
- Several databases or policy engines at the same time.
- A hosted service.

## How success is measured

| Measure | Now |
|---|---|
| A real application runs on it | **Not yet.** The examples do; no product does |
| The OpenID conformance suite passes in the pipeline | Yes ([results](../security/conformance.md)) |
| Somebody from outside finds no way across tenants | **Not yet examined** |
| A restore is rehearsed | For every change |

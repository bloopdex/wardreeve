# Architecture decision records

All records are **Proposed — awaiting approval.** None is in force. Approving, changing or rejecting them is the owner's decision.

| # | Decision | Depends on | Evidence |
|---|---|---|---|
| [001](001-narrow-product-scope.md) | Narrow product | - | Survey; demand unverified |
| [002](002-language-go.md) | Go, single language | Owner's rule | Survey, own tests |
| [003](003-http-standard-library.md) | Standard HTTP server | 002 | Survey |
| [004](004-postgresql-single-store.md) | One PostgreSQL 18+ | - | Survey, own tests |
| [005](005-cedar-policy-engine.md) | Cedar; no own language | 002 | Survey, own tests |
| [006](006-relationships-in-sql.md) | Relationships in SQL | 004 | Survey, own tests |
| [007](007-deny-overrides-and-indeterminate.md) | Denial wins, errors refuse | - | Own tests, model |
| [008](008-rest-and-authzen.md) | REST and AuthZEN | - | Survey |
| [009](009-central-decisions-first.md) | Central decisions, no cache, revision token | 004 | Model, survey |
| [010](010-outbox-without-broker.md) | Outbox, no broker | 004 | Own tests, survey |
| [011](011-tenants-and-organizations.md) | Tenants and organizations | 004 | Survey, own tests |
| [012](012-oidc-protocol-library.md) | OIDC library, final pick open | 002 | Own tests, incomplete |
| [013](013-keys-and-cryptography.md) | Keys and algorithms | 002, 011 | Standards, own tests |
| [014](014-server-rendered-pages.md) | Server-rendered pages | 002 | Survey, judgement |
| [015](015-deferred-protocols.md) | SAML, LDAP, SCIM deferred | 001 | Survey |

Caching (part of 009) and policy language (part of 005) have no separate record.

If 002 is rejected, 003, 005, 012, 013 and 014 must be redone. If 004 is rejected, 006, 009, 010 and 011 must be redone.

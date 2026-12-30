# ADR-032: One tenant cannot take the room of the others

- Status: **Accepted.**
- Date: 2026-12-30

**Context.** Tenants share servers and a database. Nothing kept one of them from using all connections, asking without end, or filling the tables. The logo of a tenant came from an address that its administrator typed, and that address saw everybody who opened the sign-in page.

**Requirements.** The neighbours keep working without anybody configuring anything. The operator can set numbers per tenant; the tenant cannot change them. A limit that is reached is an error with a name, never a wrong answer.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| One database or pool per tenant | Strongest separation | A pool of its own for each of a thousand tenants; migrations a thousand times |
| Exact counting of requests in the database | One number for all servers | A write for each question, in the path that must be fastest |
| A share of the pool, a counter in each server, a count before adding rows | No extra query for a question | The rate counts per server, so two servers allow twice as much |

**Evaluation criteria.** What the neighbour of a noisy tenant notices.

**Evidence.** `TestOneTenantLeavesRoom`, `TestNoisyTenant`, `TestTenantLimits`, `TestTenantsAreManagedInOnePlace`, `TestLogo`, `TestLogoUpload`.

**Decision.**

- A tenant holds at most seven of eight of a server's database connections, always. Transactions last milliseconds, so what is left is enough for the others, and an installation with one tenant loses nothing that can be measured.
- An operator sets `requests_per_minute`, `users`, `applications` and `relationships` for a tenant in the console, by `PUT /api/v1/tenants/{id}/limits`, or with `wardreeve tenant limits`. Without a number there is no limit. Requests beyond it get 429 before the database is asked; objects beyond it 409 `limit_reached`.
- The numbers are counted when something is added. What is there already stays.
- Logos are uploaded and kept in the database: PNG or JPEG up to 256 KiB, no SVG, which can contain code. The pages load images from nowhere else.

**Consequences.** Logos given by address are gone after the update and have to be uploaded.

**Compatibility.** `branding.logo_url` is no longer accepted; `branding.logo` is read-only.

**Security.** No server and no browser fetches an address that a tenant's administrator typed for a picture. A rate that is counted per server can be exceeded by the number of servers; it protects the neighbours and is not a quota to bill by.

**Reconsider when** an operator needs a rate that is exact over all servers.

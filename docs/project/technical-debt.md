# Technical debt

What is known to be less than it should be in the code and its tools, and when it is worth doing something about it. What the product does not do is in
[limitations](../limitations.md); `git grep "shortcut:"` lists the places in the code.

| # | What | Costs | Do something when | Then |
|---|---|---|---|---|
| D1 | ~~`wardreeve-saml` remembers used assertions in memory~~ | | | Done in beta.3: in PostgreSQL, if a file names it |
| D2 | A waiting agent asks the database twice a second, by key | Nothing measurable with tens of agents | Hundreds of agents per server | One listener per server with `LISTEN` |
| D3 | A check takes about a dozen messages to PostgreSQL | Each millisecond between server and database costs a dozen | The database is further away than the next room | Send independent queries together. Starting a transaction and naming its tenant is one message since beta.2 |
| D4 | Exact schema version | After a migration, old servers go on but do not start again | An update must happen without that window | A range of versions, with a test for each pair ([ADR-026](../adr/026-exact-schema-version.md)) |
| D5 | Settings with the prefix `AEGIS_`, role `aegis_runtime` | A page of code and a migration | 1.0.0 | Remove; it is announced |
| D6 | The built console is in the repository | Large differences in one file | Reviewers complain | Build it in the pipeline only; then `go install` no longer works by itself |
| D7 | `internal/api` and `internal/oauth` are large packages | Compile time; finding things | Two people work on them at the same time | Split by group of routes, which are separate files already |
| D8 | The whole test suite takes about ten minutes on Linux, with a real database per test | Waiting | It hurts | Run packages on several machines |
| D9 | `crewjam/saml` has few maintainers | A flaw may stay open | It is abandoned | The bridge is separate so that it can be replaced ([ADR-019](../adr/019-saml-in-a-separate-program.md)) |
| D10 | One attribute type counts for `resource` in the editor's check of policies | A mistake in a policy over two types is found by its scenarios, not at once | Somebody trips over it | Check by the scope of the policy |
| D12 | Requests of a tenant are counted by each server for itself | The limit is multiplied by the number of servers | Somebody bills by it, or runs many servers | Count in the database every few seconds and share the rest ([ADR-032](../adr/032-room-for-every-tenant.md)) |
| D11 | Everything was written by the same hands, much of it with an AI | Shared blind spots | Now | Others read it: [security readiness](security-readiness.md) |

## Should be refactored

Nothing that would justify the risk now. The [review after beta.5](../engineering-quality/REFACTORING-PLAN.md) divided six functions and says what it left, and why. The structure in [architecture](../architecture.md) held through the console, the command line and the rename without a move
between packages.

## Should not

- No services, no message broker, no cache for decisions, no second database: reasons in the [decisions](../adr/INDEX.md).
- No interfaces for things that exist once.
- No library of components in the console, no router, no state library.

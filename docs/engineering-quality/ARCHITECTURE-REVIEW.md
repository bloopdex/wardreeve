# Architecture review

Question: do the parts still have clear responsibilities, do dependencies point one way, and is anything built that nobody needs? What the structure is: [architecture](../architecture.md).

## What holds

| Looked at | Result |
|---|---|
| Direction of dependencies | `cmd` → `server` → `api`, `web` → `oauth`, `governance` → `authn`, `authz` → `session`, `directory`, `tenant` → `db`. The compiler forbids circles; nothing at the bottom knows HTTP |
| The organization of a request | Belongs to the transaction (`db.Tx`), not to each call. PostgreSQL refuses the rest ([ADR-011](../adr/011-tenants-and-organizations.md)), and `TestEveryQueryNamesTheTenant` reads every query |
| One place for each right | `Guarded` for the last owner and roles that exclude each other, `MayGive` for what one may hand on, `scope` and `appRight` for the API. No path around them was found |
| One decision | `CheckTx` answers for the API, lists, explanations, previews and AuthZEN. The agent has a second evaluation on purpose; random worlds compare both (`TestReplicaFollows`) |
| Interfaces | Only where there are two real things behind them. None for tests |
| Global state | The logger, and tables that never change |

## What costs

| # | Finding | Decision |
|---|---|---|
| AR-1 | **The same rule in several places.** That a manager of a group is in it stands in `facts.go`, `engine.go`, `roles.go` and the queries that walk up groups. What a wildcard in a permission covers stands in `Permits` and `Covers`. The checks before a decision stand in `check.go` and `replica.go` | Kept. One is SQL and the other Go, or one is the server and the other the agent. Random worlds (`TestDatabaseAgreesWithReference`, `TestReplicaFollows`, `FuzzReplica`) fail when they part. Joining them would put a layer into the hottest path |
| AR-2 | Which ways to sign in are offered is decided by the page and by the API | Kept, and named here. They show different things: a page has all ways at once, the API answers per step. A next change of the rule should join them first |
| AR-3 | Long functions that did several things: the findings of *Analysis*, asking for approval, the password step, a check, the check of a client, `wardreeve state` | **Divided**, each where a part has a name of its own ([log](IMPLEMENTATION-LOG.md)) |
| AR-4 | Long functions that list one thing after another: the routes of `me` and `administration`, the cases of `contract.New`, `server.Load` | Kept. They read from top to bottom; a cut would only move the lines |
| AR-5 | `internal/api` and `internal/oauth` are large | Kept: [D7](../project/technical-debt.md). They are divided into files by subject, and a second package would need to export what is private now |
| AR-6 | `console/src/ui.tsx` has 516 lines with forms, dialogs and lists | Kept. Three defects sat in its forms; they are corrected with a test each. A division would change every import and correct nothing |
| AR-7 | Some errors in a sign-in are answers, and what was written for them stays (`authn.With`, `oauth.do`) | Kept. It is commented at both places and tested; an own type for answers would touch every step of the sign-in |

## Questions of a maintainer in six months

- *Where do I add a right?* In the catalogue in `internal/authz`; the API refuses a route that names none.
- *Where does a session end?* `internal/session`, and nowhere else.
- *What may I not do?* Compare errors with `==` (`TestErrorsAreNotCompared`), ask the database without the organization (`TestEveryQueryNamesTheTenant`), sleep in a test that waits for a lock (`testkit.Waiting`). Each says so when it fails.

## What stays a risk

Everything was written by the same hands ([D11](../project/technical-debt.md)). This review was, too.

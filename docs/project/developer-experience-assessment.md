# Developer experience

How far it is from nothing to an application that asks who may do what. Assessed at 1.0.0-beta.1 and again at 1.0.0-beta.2, by doing it.

## The way in

| Step | beta.1 | beta.2 |
|---|---|---|
| Get a server | Install PostgreSQL, set four variables, `setup`, `serve` | `docker compose up` in `deploy/development`; without Docker the same four variables |
| See its mail | Configure a server, or read files | A page on the same machine |
| Register an application | Eight fields in two forms of the console | `wardreeve init docs`: application, client, model, policy, scenarios, `.env` |
| Write the first policy | An empty editor and a reference | A small working model with tests |
| Write the first code | Adapt an example of 150 lines | A program of 25 lines per language, with your own values in the console |
| Find out why it was refused | `check --explain` with an ID | The same with a name; *Explorer* and *What if?* with a graph |
| Test against it in a pipeline | `policy test` | The same, with `policy validate` and `simulate`; everything works with a token instead of a login |

## Judged by part

| Part | Good | Missing |
|---|---|---|
| **Libraries** | The same calls in four languages, 70 shared cases against forged and broken answers, errors that never become permits | Not in npm, PyPI or Maven Central: that needs accounts of the owner. No adapters for Next.js, NestJS, Django, Spring Boot |
| **Command line** | Exit codes and JSON for scripts, completion, help for each command | No output format other than table and JSON |
| **API** | One description, made from the routes; the same rules everywhere | Nobody outside has used it |
| **Console** | Examples carry real addresses and IDs; a token can be inspected | English only |
| **Docker** | Three setups from nothing in each run of the pipeline | Nobody else has run them |
| **Documents** | Commands, links and quoted code are tested | Not tried with a newcomer; that would find what tests cannot |

## Decisions

- **No generated clients.** The calls that matter are few, and what surrounds them (tokens, retries, refusals) is what a generator does not write.
- **No development mode inside the libraries** that permits everything: it would reach production one day. The development setup is a real server.
- **`init` writes files into the project, and no code.** Code differs in each project; settings and policy do not.
- **Frameworks without an adapter are named as such**, instead of an untested snippet.

## Next

In [the plan](feature-roadmap.md), phase 3: packages in public registries, and the first adapters that somebody asks for.

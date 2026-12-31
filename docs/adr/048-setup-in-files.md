# ADR-048: The setup of an organization in files, without a store of its own

- Status: **Accepted.**
- Date: 2026-12-31

**Context.** Models and policies could live in version control; roles, clients, providers and settings could not. Keycloak, Auth0, Okta, Entra, Zitadel, Ory and others have a provider for Terraform or a configuration in files, because an
organization wants to review a change before it happens, repeat a setup, and notice what somebody changed by hand.

**Requirements.** Show what would change. Do it in an order that works, and go on after a failure. Nothing disappears because somebody forgot it. No secret in a file. Works with a token that has only the rights it needs.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| `wardreeve state pull`, `plan` and `apply` over the public API | One program that is there already; the same checks as for everybody; nothing on the server | A format of our own |
| A provider for Terraform | What many use already; one tool for everything | A second program with its own releases, a registry, and a state file that holds secrets. It can be built on the same API when somebody asks |
| Files that the server reads at the start | Simple for one tenant | Rights and audit log are passed over; many tenants; several servers |
| Only documented calls of `wardreeve api` | No code | No comparison, so nobody knows what differs |

**Evaluation criteria.** What happens after a mistake; whether a reviewer understands the file; what has to be kept up.

**Evidence.** `TestStateInFiles`, `TestStateFileIsChecked`.

**Decision.** One JSON file names things as people do: applications by short name, clients, roles and groups by name. Each entry is a JSON Merge Patch, as in the API: what it leaves out stays, `null` takes away.
There is no state file: names find things again, and the server knows what is there. What the file does not name is reported, and removed only with `--delete`, within the parts that the file has. Secrets are names of environment variables.
Names that the server would not know are refused before anything happens.

**Consequences.** `plan` ends with 3 if something differs, so a pipeline notices changes made by hand. Renaming a thing in the file makes a new one. `apply` is not one transaction: it stops at the first refusal, says so, and can be run again.
People, their factors and their roles are not part of it; for those there are import, SCIM and providers.

**Compatibility.** An addition to the command line. It works with a server of this version or newer.

**Security.** It has no rights of its own. A pipeline's token should be bound to the networks it runs in ([ADR-046](046-networks-for-administration.md)). Whoever can change the file can change what its token can: review it like code.

**Reconsider when** somebody needs Terraform for this, or an organization is too large to be compared by listing it.

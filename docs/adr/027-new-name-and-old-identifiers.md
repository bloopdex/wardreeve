# ADR-027: A new name, and what keeps the old one

- Status: **Accepted.** Completes the condition "a cleared name" of [ADR-025](025-beta-until-examined.md) as far as a search can.
- Date: 2026-12-29

**Context.** The product becomes public and needs a name that is not taken. The [search](../project/renaming-decision.md) led to Wardreeve. The old name is in the module path, programs, settings, metrics, a database role and a DNS record. One version was released, to evaluate.

**Requirements.** No misleading trace of the old name for new users; data of beta.1 stays usable; an upgrade without a pause must stay possible.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Rename everything, no compatibility | Least code | An installation of beta.1 does not start, and says only that settings are missing |
| Rename, and accept old settings; new role beside the old one | Upgrade by the usual steps; a few lines | Two roles until the operator removes one |
| Keep the old name inside: role, metrics, DNS | No migration | New operators meet a name that means nothing to them, for ever |
| Rename the role itself | One role | It is shared by all databases of a server and used by running old servers: they would stop |

**Evaluation criteria.** Nothing stored is lost; old servers go on during the change; the less that stays for ever, the better.

**Evidence.** `TestUpgrade` with the published program of beta.1.

**Decision.** Rename everything. `main` maps `AEGIS_…` to `WARDREEVE_…` and says so on standard error, until 1.0.0. Migration 002 gives the new role the rights of the old one and takes nothing away. The first migration names the new role, although a published migration otherwise never changes: for a new installation the result is the same, and an old one never runs it again.

**Compatibility.** The API, stored data, issuers and token formats are the same. The libraries break: package and class names. The changelog says so, and nobody could install them from a registry.

**Security.** The warning names settings, never values. The new role has exactly the rights of the old one: the migration copies them from the catalogue instead of listing them again.

**Risks.** The name was searched, not cleared by a lawyer.

**Reconsider when** somebody claims the name; at 1.0.0, when the old settings go.

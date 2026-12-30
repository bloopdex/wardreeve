# Risk register

As of 2026-12-30. Probability and impact are judgements: L low, M medium, H high. Attacks are in the [threat model](../security/threat-model.md); this is about the
project. IDs are those of Phase 0; new ones follow.

## Open

| ID | Risk | P | I | What is done | What is left |
|---|---|---|---|---|---|
| R1 | One person cannot keep an identity server of this size safe | H | H | Few dependencies, one database, one engine; a pipeline that checks everything; written procedures | **Critical.** Zitadel published 67 advisories in 2026, with a company behind it. Somebody else has to know the code, or the scope must shrink |
| R3 | Nobody uses it, the owner included | H | M | Four libraries, examples, guides | A first application |
| R4 | A flaw in sign-in, tokens or tenants compromises every application | M | H | Conformance suite, twin evaluator, races, two tenants, fuzzing, switched-off guards | The unknown ones |
| R6 | No outside examination | H | H | Called a beta everywhere it is offered | **Critical.** Money or a volunteer |
| R7 | Reports of defects arrive faster than one person can answer | M | H | Private reporting; one supported version; a [procedure](../security/incident-response.md), rehearsed with a real defect | A second person |
| R8 | `cedar-go` falls behind | L | M | Used in one package; compared with a second evaluator | |
| R12 | PostgreSQL is a single point of failure | M | H | Documented; agents bridge decisions; moving to a standby is [tested weekly](../reliability.md), also by itself with Patroni: half a minute | The operator sets it up |
| R17 | The master key is lost, or stored with the backup | M | H | Said by `init.sh`, by `wardreeve backup` and in the checklist; several keys can be given. Since beta.3 a lost key also means a lost backup | People |
| R18 | An update breaks sign-in for everybody | M | H | One transaction; exact version; `TestUpgrade` from each published version | |
| R22 | Other providers differ from the standard | M | M | Conformance; Keycloak | Entra, Okta, Google |
| R24 | A dependency is compromised or abandoned | M | H | Fourteen, pinned; scans; SBOM; checksums | `crewjam/saml` has few maintainers |
| R25 | The EU Cyber Resilience Act applies if it is sold | M | M | Known ([notes, §10](../research/notes/R3-standards-security.md)) | The owner, with legal advice |
| R26 | The name leads to confusion or a claim | L | M | A name that a search found nowhere ([decision](renaming-decision.md)) | A lawyer's look, before the registries |
| R29 | People use the public beta for accounts that matter | M | H | Said at the top of the README, in the security policy and in each release | People |
| R30 | The suggested policy or an example is wrong, and many copy it | M | H | Happened once, found by its own test scenario. Examples are run by tests | Eyes of others |
| R31 | An account at PyPI, Maven Central or GitHub is taken over, and a false library is published | L | H | Only the pipeline publishes, from a released version, after a rebuild that must be the same; no stored password for PyPI | Two factors on the accounts of the owner |
| R28 | Everything was written and reviewed by the same hands | H | H | Tests against foreign implementations wherever possible; an application built only on what is published, which found a defect in security at once | Same as R6 |

## Closed

| ID | Risk | How |
|---|---|---|
| R2 | Scope grows without a decision | The owner decided for the complete platform (ADR-017); what is left out is listed with reasons |
| R5 | Incomplete facts let a denial fail to fire | Limits make the answer indeterminate; two evaluators compared |
| R9 | No library fits the protocols | Own endpoints, conformance suite (ADR-016) |
| R10 | A code is redeemed twice | Tested in parallel in every run |
| R11 | Races in memory corrupt a decision | Race detector in every run; decisions are pure functions |
| R13 | Central checks are too slow | Measured ([performance](../performance.md)); the agent |
| R14 | Early choices cannot be undone | Tenant in all keys, revision, issuer, host names are built |
| R15 | Large groups and deep nesting | Limits; measured |
| R16 | Password hashing exhausts memory | A limit on simultaneous hashes, taken from what the container may use; measured |
| R19 | PostgreSQL discourages small users | Compose file |
| R20 | Applications treat an error as permission | The libraries refuse; tested in 70 cases each |
| R21 | Applications send wrong attributes | Typed model; explanation |
| R23 | Standards move | Yearly check in [maintenance](../maintenance.md) |
| R27 | Learning Go slows the start | Built |

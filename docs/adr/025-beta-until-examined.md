# ADR-025: No stable release before somebody else has examined it

- Status: **Accepted.**
- Date: 2026-12-29

**Context.** The version should follow maturity. The code, the tests and the reviews were made by the same hands. An outside penetration test costs money, and none was arranged.

**Requirements.** Semantic versioning; the mandate: "Provide an honest beta classification and document the remaining security assurance gap"; "never manufacture majors".

**Alternatives.**

| Option | For | Against |
|---|---|---|
| 4.0.0, as the mandate's target | Matches the list of capabilities | Three majors without a single breaking change for a user; suggests an assurance that does not exist |
| 1.0.0 | Interfaces are ready to be kept stable | Same problem with assurance |
| 1.0.0-beta.N | Says both: complete and not yet examined | Some will not try a beta |

**Evaluation criteria.** What a stranger would conclude from the number.

**Evidence.** [Security policy](../../SECURITY.md), [testing](../testing.md).

**Decision.** `1.0.0-beta.N` until an outside examination has happened and its serious findings are fixed. The compatibility promises of 1.0 hold from the first beta for the API, stored data and configuration; exceptions are named in the changelog. A major version comes only with a change that breaks a user.

**Consequences.** The goals behind 1.x to 4.x in the mandate are capabilities, and are tracked in the [roadmap](../project/roadmap.md) without tying them to numbers.

**Risks.** A beta can stay one for ever if nobody pays for the examination.

**Reconsider when** the examination is done.

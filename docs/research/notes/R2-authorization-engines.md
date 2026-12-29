# R2 - Authorization engines and policy languages

Access date for every URL: **2026-12-29**. Labels: **FACT** = stated by the linked source (default when a URL follows). **INTERP** = my reading. **UNVERIFIED** = not confirmed from a primary source.
Versions, stars and dates come from `https://api.github.com/repos/<owner>/<repo>` and `/releases`; advisories from `https://github.com/<owner>/<repo>/security/advisories`.

Contents: 0 key conclusions; 1 project health; 2 comparison matrix; 3 Cedar; 4 OPA/Rego; 5 Casbin; 6 OpenFGA; 7 SpiceDB; 8 Keto; 9 Zanzibar; 10 briefer engines; 11 XACML/NGAC/academic; 12 AuthZEN; 13 prior art against novelty; 14 three strategies; 15 suggested shape; 16 contradictions; 17 unverified.

---

## 0. Key conclusions (INTERP, evidence below)

1. "Unified RBAC+ABAC+ReBAC" is **not novel**. Topaz did it for years, Permit.io sells it, Casbin has grown obligations and SoD, and Strig, pg_cedar, warden and Sentinel all appeared in 2026.
2. "Policy language plus tuple store" works technically. The best-known company built on it (Aserto) closed for commercial reasons.
3. Error semantics are the most important design choice. Cedar, Rego and Cerbos (default) all let an erroring deny rule silently disappear. XACML does the opposite.
4. Four independent projects show bugs clustering where negation, conditions, caching, reverse lookup and partial evaluation meet. A unified engine has to sit exactly there.
5. Strongest option for one person: embed Cedar, own the tuple store and a small combiner, do not invent a language.
6. What may still be distinctive: the integrated IAM product, i.e. one explanation spanning identity, session, delegation, relationship path and policy, with simulation, in self-hosted form. That is a product claim, not a research claim.

## 1. Project health

| Project | Stars | Latest release | Licence | Governance / state |
|---|---|---|---|---|
| [cedar-policy/cedar](https://github.com/cedar-policy/cedar) | 1996 | v4.16.0, 2026-12-16 (language 4.7) | Apache-2.0 | CNCF **sandbox** since 2025-10-08 |
| [cedar-go](https://github.com/cedar-policy/cedar-go) | 266 | v1.9.5, 2026-12-22 | Apache-2.0 | same project, independent Go implementation |
| [cedar-java](https://github.com/cedar-policy/cedar-java) | 86 | v4.11.0, 2026-10-29 | Apache-2.0 | JNI over Rust; lags Rust |
| [open-policy-agent/opa](https://github.com/open-policy-agent/opa) | 12661 | v1.23.3, 2026-12-16 | Apache-2.0 | CNCF **graduated** 2021-01-29 |
| [microsoft/regorus](https://github.com/microsoft/regorus) | 389 | 0.15.0, 2026-11-09; 0.10.2 backport 2026-12-02 | MIT text heads LICENSE; GitHub API reports NOASSERTION | Microsoft |
| [openfga/openfga](https://github.com/openfga/openfga) | 6342 | v1.23.1, 2026-12-10 | Apache-2.0 | CNCF **incubating** 2025-10-28 |
| [authzed/spicedb](https://github.com/authzed/spicedb) | 7307 | v1.58.0, 2026-12-14 | Apache-2.0 | AuthZed; not a CNCF project |
| [ory/keto](https://github.com/ory/keto) | 5430 | v26.2.0, 2026-03-20 | Apache-2.0 | Ory; last master commit seen 2026-07-29 |
| [apache/casbin](https://github.com/apache/casbin) | UNVERIFIED (API limit) | tag v3.12.0; last commit 2026-12-15 (git) | Apache-2.0 | ASF **incubating** (DISCLAIMER in repo); moved from casbin/casbin |
| [Permify](https://github.com/Permify/permify) | 5981 | v1.7.6, 2026-11-05 | **AGPL-3.0** | owned by FusionAuth |
| [topaz](https://github.com/aserto-dev/topaz) | 1378 | v0.33.32, 2026-12-19 | Apache-2.0 | company closed; ex-maintainers |
| [cerbos](https://github.com/cerbos/cerbos) | 4701 | v0.58.0, 2026-11-23 | Apache-2.0 | vendor |
| [opal](https://github.com/permitio/opal) | 5531 | 0.10.0, 2026-12-22 | Apache-2.0 | Permit.io |
| [oso](https://github.com/osohq/oso) | 3478 | 0.27.3, 2024-01 | Apache-2.0 | **archived, read-only** |
| [warrant](https://github.com/warrant-dev/warrant) | 1337 | v1.15.1, 2024-06-10 | Apache-2.0 | stale; WorkOS |

CNCF levels: https://raw.githubusercontent.com/cncf/landscape/master/landscape.yml . Same file: Kyverno graduated 2026-03-16, Keycloak incubating.
Rust adoption: `cedar-policy` 15.35M downloads (6.1M recent) https://crates.io/api/v1/crates/cedar-policy ; `regorus` 14.4M https://crates.io/api/v1/crates/regorus .

## 2. Comparison matrix

| | Cedar | OPA/Rego | Casbin | OpenFGA | SpiceDB | Keto |
|---|---|---|---|---|---|---|
| Kind | embedded policy library | policy engine/server/library | embedded library | relationship server/library | relationship database | relationship server |
| RBAC / ABAC / ReBAC | native / native / encodable via entity hierarchy | all by hand | native / expression / shallow | via graph / CEL conditions / native | via graph / CEL caveats / native | via graph / none found / native |
| Schema and static checks | strict validator, level validation, SMT analysis | JSON schema annotations, type checker, Regal lint | model syntax | typed model, write-time checks | typed schema, `zed validate` | OPL types |
| Machine-checked semantics | **yes, Lean** | no | no | no | no | no |
| Bounded evaluation | yes (loop-free); recursion limit | worst case exponential; no recursion | depends on matcher/functions | node limit 25, breadth 10, deadlines | depth 50, dispatch errors | depth 5, width 100 |
| Deny semantics | forbid always wins | author writes it | chosen effect | `but not` only | `-` only | `!` only |
| Policy error | **skipped**, reported in diagnostics | builtin error becomes **undefined** | whole call returns false + error | request error; legacy order-dependent | error or CONDITIONAL | depth limit; else UNVERIFIED |
| Three-valued result | no (TPE residuals experimental) | residual via partial eval | no (`review` effect) | no | **yes** (CONDITIONAL) | no |
| Explanation | determining policy IDs + errors | trace, decision log | matched rule | Expand tree | check trace tree | Expand tree |
| Obligations | none (annotations inert) | arbitrary output document | `obl` field (Go) | none | none | none |
| Reverse queries | TPE, experimental | Compile API to SQL/UCAST | partial (role APIs) | ListObjects/ListUsers | LookupResources/LookupSubjects | list relations only |
| Storage | none | memory + bundles | adapters | Postgres, MySQL, SQLite, memory | CockroachDB, Spanner, Postgres, MySQL, memory | Postgres, MySQL, CockroachDB |
| Consistency token | n/a | bundle revision | watcher | **none**, 2 modes | **ZedToken**, 4 modes | field exists, **no effect** |
| Embed | Rust, Wasm, Java JNI, Go port | Go, Wasm; Rust through regorus | many ports, uneven | Go library | Go (server first) | Go |
| Published advisories | 3 recent core + 5 Go | 7 on 2026-12-16 alone | none in OSV | **34** | **21** | 1 recent |

Each cell is sourced in the engine sections. Counting advisories measures disclosure honesty as well as quality; Cerbos, Permify and regorus show 0 published, which is not proof of safety (INTERP).

---

## 3. Cedar

**Decision algorithm.** Any satisfied `forbid` gives Deny; else any satisfied `permit` gives Allow; else Deny. Documented properties: default deny, forbid overrides permit, **skip on error**. https://docs.cedarpolicy.com/auth/authorization.html

**What happens on error.** "if a policy's evaluation returns `error`, the policy does not factor into the authorization response; it is skipped" (same page). Rationale: one bad policy should not deny everything; the application may inspect diagnostics and decide differently. https://cedarland.blog/design/why-ignore-errors/content.html
- INTERP: an erroring `forbid` is dropped and Allow can follow. Trail of Bits lists this as "Runtime errors result in skipped forbid policies". https://github.com/trailofbits/publications/blob/master/reports/Policy_Language_Security_Comparison_and_TM.pdf
- Real case: GHSA-86ph-h37m-65gc (2026-12-21, medium): an `unknown` value in entity JSON makes forbid policies error and get skipped. Affects >=3.0 to <=4.15.0, fixed 4.16.0. https://github.com/cedar-policy/cedar/security/advisories/GHSA-86ph-h37m-65gc

**Explainability.** Diagnostics give determining policies (permits on Allow, forbids on Deny, empty on default deny) plus errors by policy ID. https://docs.cedarpolicy.com/auth/authorization.html . INTERP: no "why not", no entity-path explanation; Aegis has to build both.

**Obligations.** None. Annotations have no effect on evaluation. https://docs.cedarpolicy.com/policies/syntax-policy.html . INTERP: annotations on determining policies can carry obligation identifiers.

**Validation.** Schema-based; validated policies can still fail on integer overflow, missing entities and recursion limit, and in Wasm deep recursion may crash instead of returning an error. https://docs.cedarpolicy.com/policies/validation.html

**Formal work.** Lean model and proofs: forbid trumps permit, explicit permit needed, order/duplicate independence, sound slicing, sound type checking, sound level slicing, sound and complete symbolic compilation. Remaining errors after validation: entityDoesNotExist, extensionError, arithBoundsError. https://github.com/cedar-policy/cedar-spec/tree/main/cedar-lean
- Verification-guided development (model plus differential testing of the Rust code): https://arxiv.org/abs/2407.01688 . The Rust code itself is tested against the model, not proven (INTERP).

**Policy analysis.** `cedar-policy-symcc`: never-errors, always-allows, always-denies, implies, equivalent, disjoint, each with a counterexample. Needs a cvc5 1.3.1 executable. https://github.com/cedar-policy/cedar/tree/main/cedar-policy-symcc
- INTERP, high value: Aegis can require **"no forbid can error"** at publish time, which neutralises skip-on-error for validated input.

**Relationships.** Cedar stores nothing. The caller supplies the entity slice; docs recommend attributes or templates, and state that relationship data is managed outside the authorization system. https://docs.cedarpolicy.com/bestpractices/bp-relationship-representation.html
- Level validation limits entity dereference depth to n and makes the needed slice predictable. https://docs.cedarpolicy.com/policies/level-validation.html
- The policy author/application must normalise input and build transitive relations (Trail of Bits report above). `in` needs ancestors of the first operand.

**Partial evaluation / list queries.** TPE supports unknown principal/resource/context, residual policies and permission queries. https://github.com/cedar-policy/rfcs/blob/main/text/0095-type-aware-partial-evaluation.md . **Still experimental** (`tpe` feature in 4.16 Cargo.toml). `is_authorized_batched` with an `EntityLoader` trait and `max_iters` loads entities lazily, under the same flag. https://docs.rs/cedar-policy/latest/src/cedar_policy/api/tpe.rs.html
- 4.16.0 fixed a wrong TPE decision (#2743) and deprecated `partial-eval`, `permissive-validate`, `partial-validate` and `entity-manifest`. https://github.com/cedar-policy/cedar/blob/main/cedar-policy/CHANGELOG.md . INTERP: this area of the API still moves; do not base core Check on it.

**Language options.**
- cedar-go is pure Go but its README says it lacks CLI, formatter, **partial evaluation and templates**; schema validator is experimental. https://github.com/cedar-policy/cedar-go
- Java is JNI over Rust and trails it. Wasm bindings live in the Rust repo.

**Performance.** OOPSLA 2024 paper: Cedar 28.7-35.2x faster than OpenFGA and 42.8-80.8x faster than Rego (median). Conditions: Cedar 3.0.1, Rego 0.61.0, OpenFGA in-memory datastore, 5-50 entities, core evaluation only, **excluding entity loading, parsing and HTTP**. Cedar medians 4-11 us. https://arxiv.org/pdf/2403.04651
- INTERP: for Aegis the slice load from Postgres dominates; these numbers say little about end-to-end latency.

**Other advisories.** https://github.com/cedar-policy/cedar/security/advisories : GHSA-m84h-6f26-p3p7 (high, 2026-10-22, parser memory exhaustion, fixed 4.13), GHSA-c33x-vcv4-vg3g (low, 2026-06-25, template link panic and decision divergence, fixed 4.11.1).
cedar-go, five on 2026-10-29, fixed 1.9.0: GHSA-2fq9-529h-2mwp, GHSA-m98q-5qwx-pr35, GHSA-vrg5-pj65-m4wr (bypass through malformed JSON entities), GHSA-335r-cjqj-vh38, GHSA-6mqh-7rm7-mqrp. https://github.com/cedar-policy/cedar-go/security/advisories
authorization-for-expressjs: GHSA-g4w6-vmgf-xqvx / CVE-2026-49473 (high).
Self-assessment: https://github.com/cedar-policy/cedar/blob/main/self-assessment.md

**Amazon Verified Permissions.** Limits: 100 transitive parents per principal/action/resource (not adjustable), 1 MB request, 10,000-byte policy, 100,000-byte schema, IsAuthorized 200/s, BatchIsAuthorized 30/s, 200,000 bytes of policies per principal+resource. https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/quotas.html
- AuthZEN support is a **sample adapter** (API Gateway + Lambda translating to IsAuthorized), published 2025-04-15, not native API support. https://aws.amazon.com/blogs/security/how-to-support-openid-authzen-requests-with-amazon-verified-permissions/ (native support added later: UNVERIFIED).

## 4. OPA / Rego

- **Conflicts.** No built-in allow/deny; the author writes resolution. https://www.openpolicyagent.org/docs/faq#conflict-resolution . Two complete rules with different values cause an eval conflict error; recursion is rejected.
- **Errors.** Built-in function errors evaluate to **undefined** and do not halt; strict mode is optional. https://www.openpolicyagent.org/docs/policy-language#errors . Trail of Bits rates this maturity "Weak": undefined in deny rules, and negation that swallows undefined (report above). INTERP: same failure class as Cedar's skip, without a static way to exclude it.
- **Performance.** Linear fragment and rule indexing: https://www.openpolicyagent.org/docs/policy-performance . Worst case is exponential per the Cedar paper's table.
- **Partial evaluation.** Used for optimisation and for data filters to SQL/UCAST. https://www.openpolicyagent.org/docs/filtering
- **Bundles.** ETag polling, persistence, signing, delta bundles. https://www.openpolicyagent.org/docs/management-bundles
- **Decision logs.** decision_id, bundle revision, input, result, rule labels, masking, and non-deterministic builtin cache for replay. https://www.openpolicyagent.org/docs/management-decision-logs . INTERP: the best model to copy for audit and replay.
- **Testing.** `opa test`, coverage, Regal linter. Wasm target has a reduced feature set.

**Governance.** On 2025-08-20 the creators announced a move to Apple, with "no changes to the project governance or licensing". https://openpolicyagent.org/blog/note-from-teemu-tim-and-torin-to-the-open-policy-agent-community-2dbbfe494371
- MAINTAINERS.md now lists **every maintainer of the core `opa` repo as an Apple employee**; other companies maintain sub-projects. https://github.com/open-policy-agent/opa/blob/main/MAINTAINERS.md . INTERP: CNCF ownership lowers legal risk, not concentration risk.
- EOPA was donated but its README seeks a maintainer and it is built on OPA 1.8.0. https://github.com/open-policy-agent/eopa

**Advisories.** https://github.com/open-policy-agent/opa/security/advisories
- Fixed 1.23.3 (2026-12-16): GHSA-9fg8-2894-vcxm, GHSA-23v7-jj5x-3vqm (optimised bundles with several entrypoints evaluate negation wrongly and allow), GHSA-vr2q-gvqr-8546 (Policy API takeover of system.authz), GHSA-7f3v-xhx9-r8wj, GHSA-j899-53v3-qr3r, GHSA-5g9p-48c5-fv9h, GHSA-3vxw-p2w9-mgrj.
- Fixed 1.23.2: GHSA-3286-9922-cjp3 (**critical**, shared empty set mutated, state leaks between policies). Earlier: GHSA-g2pf-6v5v-qcc8 (unsigned bundles accepted, 1.21.3), GHSA-pf4h-74fx-87r6 (1.20.1), CVE-2025-46569 (1.4.0), CVE-2022-36085, CVE-2022-23628.

**regorus.** Rust interpreter plus VM with C/C++/C#/Go/Java/JS/Python/Ruby bindings, execution-time and memory budgets, conforms to the OPA 1.2.0 suite except some builtins. https://github.com/microsoft/regorus
- Claims its VM is 1.35-2.15x **faster than Cedar** on the adapted Cedar paper workload, with closures precomputed before the timed section (same repo). See section 16.

## 5. Casbin

- Model file (request, policy, role, effect, matcher) plus rows of strings. Built-in effects include allow-override, deny-override, allow-and-deny, priority. https://casbin.apache.org/docs/syntax-for-models
- **New and relevant.** An `obl` obligations field returned by `EnforceWithEvidence()`, a `review` effect, and a `constraint_definition` section with `sod`, `sodMax`, `roleMax`, `rolePre` enforced when role assignments change. Go-first. Source: docs in https://github.com/apache/casbin-website and code in https://github.com/apache/casbin
- ReBAC support is user-resource-role rows, not a deep graph (docs above). No published semantics proof or static policy type check found.
- **Errors.** A matcher evaluation error aborts the whole decision with `false, err` (fail closed, but one bad row can block everyone). https://github.com/apache/casbin/blob/master/enforcer.go (`enforceWithEffect`)
- Performance (vendor): RBAC with 110k rules 0.0024 ms/op. https://casbin.apache.org/docs/benchmark
- Advisories: OSV returns none for `github.com/casbin/casbin/v2` or `/v3` (https://api.osv.dev/v1/query). GitHub advisory page: UNVERIFIED (rate limit).
- INTERP: simplest to adopt, weakest assurance: untyped strings and matcher logic, features uneven across ports.

## 6. OpenFGA

- **Model.** Typed relations, union/intersection/`but not`, conditions in CEL. https://openfga.dev/docs/modeling/conditions . Immutable versioned models with an authorization_model_id. https://openfga.dev/docs/getting-started/immutable-models
- **Limits.** Condition cost 100; tuple condition context 32 KB; request 512 KB; 100 tuples per write; 100 types per model; 50 checks per batch; List 3 s / 1000 results; resolution depth 25; breadth 10. https://openfga.dev/docs/getting-started/setup-openfga/configuration
- **Consistency.** Only MINIMIZE_LATENCY (default) and HIGHER_CONSISTENCY. No token; the docs say a Zookie-like feature is being considered. https://openfga.dev/docs/interacting/consistency
- **Errors and migration.** The new weighted-graph Check exists partly because legacy Check had "Non-deterministic error handling: errors in one branch of a union could halt evaluation of other valid branches"; some models are now rejected at write time. https://openfga.dev/blog/weighted-graph-upcoming-changes . Changelog lists many wrong-result fixes in the new algorithm. https://github.com/openfga/openfga/blob/main/CHANGELOG.md
- **AuthZEN.** Experimental flag, includes search endpoints; native API still recommended. https://openfga.dev/docs/interacting/authzen
- **Explain and test.** Expand API, `.fga.yaml` tests, contextual tuples for what-if.
- **Both kinds together.** Docs say policy engines and relationship engines can be used together. https://openfga.dev/docs/learn/policy-engine.

**Advisories: 34 published, roughly 20 on authorization correctness.** https://github.com/openfga/openfga/security/advisories
- 2026: CVE-2026-137181 / GHSA-637h-v79h-mvqf (high: timeout or cancellation with and/or/but-not gives a wrong result **that is then cached**, fixed 1.23.0), GHSA-m562-64rh-w5h6 (conditional wildcards with exclusion), GHSA-ff83-98vv-96mp (ListUsers exclusions), GHSA-jrgh-3793-rjvj (infinite condition parameters), GHSA-vqr9-86pc-9932, GHSA-h7w8-xr72-cv4r, GHSA-5278-rrxc-mgf7, CVE-2026-61709, -55170, -55689, -48096, -41131, -40293, -34972, -33729, -24851.
- 2025: CVE-2025-64751, -55213, -48371, -46331, -25196. 2024: CVE-2024-56323, -42473, -31452, -23820. 2022-23: CVE-2022-39340/39341/39342, -39352, -23542, CVE-2023-35933, -40579, -43645, -45810.

## 7. SpiceDB

- **Model.** Relations and permissions with `+`, `&`, `-`, arrows, `.all`; expiring relationships; CEL caveats. https://authzed.com/docs/spicedb/concepts/schema
- **Three-valued result.** HAS, NO, or CONDITIONAL_PERMISSION with the missing context fields named. https://authzed.com/docs/spicedb/concepts/caveats . INTERP: the best production precedent for an "insufficient information" answer.
- **Consistency.** minimize_latency (default), at_least_as_fresh, at_exact_snapshot, fully_consistent, using ZedTokens; caveat for CockroachDB clock offset. https://authzed.com/docs/spicedb/concepts/consistency
- **Limits.** Dispatch depth 50; cycles are unsupported and produce an error. https://authzed.com/docs/spicedb/modeling/recursion-and-max-depth
- **Tooling.** Check tracing (noticeable overhead), `zed` explain and validate, assertions, expected relations, playground. https://authzed.com/docs/spicedb/modeling/validation-testing-debugging
- **Materialize** (commercial) excludes caveats, wildcards, `.all` and expiration on the path. https://authzed.com/docs/authzed/concepts/authzed-materialize
- **Performance (vendor).** 1M requests/s, 1% writes, 100B relationships, 5.76 ms **P95** CheckPermission, SpiceDB 1.21.0 on CockroachDB Dedicated v22.2.11. https://authzed.com/blog/google-scale-authorization

**Advisories: 21.** https://github.com/authzed/spicedb/security/advisories
- GHSA-4342-4fvm-jj66 (2026-12-14): `a - (b + c)` and `a & (b + c)` share a **cache key**, giving a wrong grant; fixed 1.57.2.
- GHSA-6qhq-x5q6-h5cm: LookupSubjects returns a banned subject with two wildcards and a caveat, so **Check and Lookup disagree**; fixed 1.57.2.
- CVE-2026-55866: unconditional result where conditional was expected. Others: GHSA-w278-32qg-48q5, GHSA-jf7w-wx43-32gc, GHSA-5784-6qcr-48fq, GHSA-vhvq-fv9f-wh4q, CVE-2026-46668, -40091, CVE-2025-65111, -64529, -49011, CVE-2024-48909, -46989, -38361, -32001, -27101, CVE-2023-46255, -35930, -29193, CVE-2022-21646.

## 8. Ory Keto

- Zanzibar-style with the TypeScript-like Ory Permission Language. https://www.ory.com/docs/keto/reference/ory-permission-language
- `snaptoken`: "This field is not implemented yet and has no effect". https://github.com/ory/keto/blob/master/proto/ory/keto/relation_tuples/v1alpha2/check_service.proto
- Defaults: read depth 5, width 100, batch check 10. https://github.com/ory/keto/blob/master/embedx/config.schema.json
- CVE-2026-33505 / GHSA-c38g-mx2c-9wf2: SQL injection through forged pagination tokens, fixed 26.2.0. https://github.com/ory/keto/security/advisories . INTERP: sign or encrypt pagination tokens.

## 9. Zanzibar

>2 trillion tuples, >10M client queries/s, 95% of checks within 10 ms, >99.999% availability over three years. Zookies prevent the "new enemy" problem; Expand returns the userset tree; the Leopard index handles deeply nested groups. https://www.usenix.org/system/files/atc19-pang.pdf
INTERP: the paper has no attribute policy or global deny. At one-Postgres scale, evaluating inside a single MVCC snapshot avoids most of the new-enemy problem without tokens; tokens matter once there are caches or read replicas.

## 10. Briefer engines

- **Topaz/Aserto - closest long-lived prior art.** OPA policies plus a Zanzibar-style directory in an embedded database. https://github.com/aserto-dev/topaz . Aserto announced closure 2025-04-27, SaaS off 2025-05-31: "we have not been able to make the economics of this model add up to a profitable business"; "our core hypothesis did not materialize". https://www.aserto.com/blog/the-final-chapter-for-aserto . GHSA-82cq-px67-wrmp (**critical**): JWKS chosen from an unverified issuer, so any identity can be forged; fixed 0.33.16.
- **Permify.** AGPL-3.0 since 2025-05-12; bought by FusionAuth 2025-11-20. Snap tokens, attributes and rules. https://fusionauth.io/blog/fusionauth-acquires-permify . INTERP: an IAM vendor now owns a ReBAC engine, a direct competitive signal.
- **Cerbos.** YAML plus CEL, stateless, no relationship store. An error in a DENY rule "fails *open* by default: the deny is skipped"; `engine.strictEvaluation: true` makes errors deny. https://docs.cerbos.dev/cerbos/latest/policies/conditions , https://docs.cerbos.dev/cerbos/latest/configuration/engine . Also outputs (obligation-like), a query planner, tests, audit logs, and scoped policies where a child scope can require parental consent for allows (attenuation precedent). https://docs.cerbos.dev/cerbos/latest/policies/scoped_policies
- **Oso.** Open-source Polar library archived, read-only, superseded by Oso Cloud. https://github.com/osohq/oso . Reasons not found.
- **OPAL/Permit.io.** Syncs policy and data to OPA/Cedar agents. Eight advisories on 2026-12-22, all fixed 0.10.0, including critical GHSA-32fc-p9w3-8h2p (anyone could mint access tokens with no master token set) and cross-tenant GHSA-2fxr-jqh3-ggx9. https://github.com/permitio/opal/security/advisories . INTERP: the policy distribution channel is its own attack surface; a single-process PDP avoids it.
- **Warrant.** Bought by WorkOS; open-source version stale since June 2024. https://github.com/warrant-dev/warrant
- Secondary overview: https://dev.to/kanywst/zanzibar-implementations-compared-late-2026-spicedb-openfga-permify-keto-topaz-warrant-43nf

## 11. XACML, NGAC and academic work

**XACML 3.0.** https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html
- Permit, Deny, NotApplicable, Indeterminate; the extended form records what the result *could* have been: {D}, {P}, {DP} (7.10).
- Deny-overrides (C.2): Indeterminate{D} with Permit gives Indeterminate{DP}, i.e. **not Permit**. Opposite of Cedar.
- Deny-biased PEP: anything but Permit is denied, and so is a Permit whose obligations it cannot discharge (7.2.2). Obligations are mandatory, advice may be ignored (7.18).
- The spec warns that the returned set of obligations is not deterministic because children may be processed in any order. INTERP: sort and evaluate all determining policies.
- Six standard combining algorithms or more; ALFA is the readable syntax for the same model.

**NIST NGAC.** SP 800-178: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-178.pdf . Reference implementation (README says 4.0.1): https://github.com/usnistgov/policy-machine-core
- Assignments, associations, prohibitions (denies) and obligations that change access state on events. Prohibitions created by obligations support separation of duty (4.2.3).
- "a systematic and policy-preserving approach to the creation of administrative roles and delegation of administrative capabilities", starting from one administrator, with denies on admin rights too (executive summary).
- Efficient per-user and per-object review; formula-based systems such as XACML "cannot do either type of review efficiently".
- It does **not** consider environmental attributes, and XACML handles value computations better (executive summary).
- INTERP: strongest conceptual prior art for access graph, delegation and review. Published 2016.

**Academic.**
- Three-valued Kleene logic for unknown attributes in ABAC/ReBAC mining: https://arxiv.org/pdf/2008.08444
- Canonical completeness of multi-valued policy languages (PTaCL, PBel): https://arxiv.org/pdf/1702.04173 . INTERP: deny/permit/unknown combining is a solved theory; implement a known table, do not invent one.
- ABAC and ReBAC expressive comparison, CODASPY 2017: https://www.profsandhu.com/cs5323_s17/tahmina-codaspy-2017.pdf
- Cedar paper says Cedar "can encode ReBAC" but does not store or compute relations. https://arxiv.org/pdf/2403.04651
- arXiv 2610.29701 (execution admission for agents) seen but not read.

## 12. AuthZEN

**Status.** Authorization API 1.0 is a **Final Specification, approved 2026-01-12**. https://openid.net/authorization-api-1-0-final-specification-approved/

**Model.** https://openid.net/specs/authorization-api-1_0.html
- Subject, Action, Resource, Context in; boolean `decision` out, plus free-form `context` for reasons, advice or step-up hints (semantics out of scope).
- Batch evaluations with execute_all, deny_on_first_deny, permit_on_first_permit. Subject, Resource and Action Search with opaque pagination. Metadata discovery. Receivers must ignore unknown fields.
- Missing: three-valued result, consistency token, policy or relationship management, explanation format.

**Drafts, not standards.** https://github.com/openid/authzen/tree/main/profiles
- Obligations Core Draft 1 (2026-10-06): the PEP opts in through context; obligations are mandatory to understand; if the PEP has not opted in and one is required, the PDP answers plain **deny**. Types: step-up, notification, session termination, custom.
- Also Access Request and Approval, MCP/COAZ and OAuth profiles; a certification scenario draft (no published certified list found).

**Implementers in interop.** https://authzen-interop.net : Topaz, AVP, Axiomatics, Cerbos, OpenFGA, Ping, PlainID, SGNL, WSO2, Apache KIE, EmpowerID, IndyKite, Permit, OPA and others. Keycloak has an experimental AuthZEN PDP since 26.7.0. https://www.keycloak.org/2026/05/authzen-as-experimental-feature

**Right decision API for Aegis? INTERP: yes as the external contract, no as the only one.** Keep a native API for conditional results, explanation, consistency and simulation. Follow the obligations draft's fail-closed rule; keep its wire format behind a version flag. Unknown maps to `decision:false` with a reason code.

## 13. Prior art against novelty

Small projects; star counts are tiny and quality was not audited.

- **Strig**, Rust, MIT, 4 stars, first commit 2026-11-21, v1.2.0. One engine for RBAC+ABAC+ReBAC with `explain`, `why_not`, `who_can`, governance invariants, SoD, approvals, break-glass, recertification, **change impact preview**, hash-chained audit, AuthZEN. https://github.com/The-Hades-Organization/Strig . **Almost the Aegis engine feature list.**
- **pg_cedar**, Apache-2.0, 0 stars, 20 commits 2026-12-17 to 19. Cedar 4.16 in Postgres with bounded tuples (8 hops, 128 facts) feeding the Cedar slice; delegation chains where the child must be a subset of the parent; cascading revocation; policy shadowing; dual control. https://github.com/shedrachokonofua/pg-cedar . **Exactly "Cedar plus own relationship store".**
- **warden**, Go, Apache-2.0, 2 stars, 315 commits: RBAC+ABAC+ReBAC behind one Check, AuthZEN, tenants. https://github.com/xraph/warden
- **Sentinel v2**, 1 star: Cedar platform with explain endpoint, draft-policy dry run, versioning, rollback, delegation chains. https://github.com/narioinc/sentinel-v2
- **ZanziPay**, 16 stars: ReBAC AND Cedar-compatible policy AND compliance. https://github.com/Jdepp007004/Zanzipay
- **authz-side-by-side**: differential harness over Cedar, Rego, Casbin and ReBAC. https://github.com/0-draft/authz-side-by-side

**Policy simulation.** AWS Access Analyzer CheckNoNewAccess (automated reasoning) https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html ; Google Policy Simulator replays past access https://docs.cloud.google.com/iam/docs/understanding-simulator ; Cedar SymCC; OPA log replay; Strig.
**Explain effective access / graph.** Zanzibar Expand, SpiceDB trace, Google Policy Analyzer, NGAC review, Strig.
**Nobody delegates more than they hold.**
- Kubernetes RBAC: may create or update a role only if you already hold all its permissions, or have `escalate`. https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention-and-bootstrapping
- Grafana: scope `permissions:type:delegate` means "you can delegate your permissions only, or a subset of it". https://github.com/grafana/grafana/blob/main/docs/sources/administration/roles-and-permissions/access-control/custom-role-actions-scopes/index.md
- NGAC; pg_cedar; Cerbos parental consent; IETF individual drafts draft-niyikiza-oauth-attenuating-agent-tokens and draft-asor-wimse-agent-delegation-chain (each hop must be a subset). https://datatracker.ietf.org/
- INTERP: Kubernetes and Grafana check at **write** time only. Re-checking the grantor at **decision** time (so access falls when the grantor loses it) is rarer, but pg_cedar already evaluates every delegator.

**Separation of duties.** Casbin constraints, NGAC prohibitions, Strig; OPA's docs show only the static form. https://www.openpolicyagent.org/docs/comparisons/access-control-systems

**Verdict (INTERP).** No individual engine feature is novel. I found no mature self-hosted product with all of them inside a full identity provider, but absence of evidence is weak here, and commercial suites (Axiomatics, PlainID, Ping) were not studied in depth.

## 14. Evidence for the three strategies

**A. Integrate one engine**
- For: FusionAuth took Permify; Auth0/Okta built OpenFGA; funded teams fix soundness bugs for you.
- Against: a relationship engine needs a second service and dual writes. Grafana's OpenFGA replacement was still "development and staging" in a case study updated Sept 2026. https://openfga.dev/docs/adopters/grafana . Reported lessons: response discrepancies, tuple explosion ("The best tuple is the one you don't have to write"), search with permissions, periodic reconciliation, shadow calls. https://jguer.pages.dev/blog/migrating-legacy-access-control-to-openfga
- Against: neither kind covers obligations, delegation and explanation on its own.

**B. Combine: Cedar plus own tuple store**
- For: Topaz ran the same pattern with OPA; pg_cedar shows it in days of work; OpenFGA docs endorse using both; Cedar's level validation makes the slice definable; one Postgres transaction gives a consistent view.
- Against: "your application code is responsible for fetching all the necessary attributes" https://auth0.com/blog/rebac-abac-openfga-cedar/ . Slice correctness becomes Aegis's own security-critical code: a **missing** relation can hide a forbid just as an error can. List queries need experimental TPE or candidate re-checking.

**C. Build an engine or language**
- For: full control of semantics and explanation; Strig shows a feature-complete first version is quick.
- Against: Polar's library was archived; OpenFGA (34) and SpiceDB (21) advisories show funded teams still ship wrong decisions years in; Cedar needed a proof effort and differential testing. One person cannot match that. Tooling, documentation and user learning are extra.
- No first-person "we built a language and regretted it" article was found (searched).

## 15. Suggested shape (INTERP)

1. Official **Cedar Rust crate**, strict validation, level validation, SymCC "forbid never errors" gate at publish time.
2. Relationship tuples in Postgres; compute a **bounded** slice (depth and size limits) in the **same snapshot** as policies. Exceeding a limit is Indeterminate, never "relation absent".
3. Thin combiner: any erroring or incomplete `forbid` gives Indeterminate, which the API returns as deny with a reason. An erroring permit is ignored but recorded. This is XACML's rule, not Cedar's default.
4. Obligations: identifiers in policy annotations or an own table keyed by policy ID, collected from **all** determining policies, sorted; PEP that cannot comply must deny.
5. Delegation evaluated outside Cedar: effective = delegate's grant AND each delegator's current permission.
6. Explanation: policy IDs and version, relationship path used, missing facts, delegation chain, snapshot id.
7. List queries: generate candidates, then re-run Check on each. No separate semantics.
8. Do not cache negative, conditional or timed-out sub-results in the first version.
9. Differential testing of the optimised path against a naive evaluator from day one.
10. AuthZEN 1.0 external, richer native API internal.

Language effect: a Go codebase must choose between cedar-go (no templates, no TPE, experimental validator) and FFI/Wasm/sidecar over Rust. This is an architecture-level input, not a detail.

Main falsifiers to test in a spike: slice size for deep groups; p99 of slice query plus evaluation; whether SymCC can discharge the never-errors check on realistic policies in acceptable time.

## 16. Contradictions found

- **Speed.** The Cedar paper has Rego 42.8-80.8x slower; regorus reports itself 1.35-2.15x faster than Cedar on adapted workloads. Different Rego engine, and closure computed before timing. INTERP: where the closure is computed decides the result; both are author-run.
- **Error handling.** Cedar and Cerbos defaults skip failing denies; XACML propagates them; Cerbos added a strict option.
- **"Unified engines work" vs Aserto.** Technically yes, commercially no in that case.
- **"Verified" vs advisories.** Cedar has machine-checked semantics, yet GHSA-86ph shows a JSON input path breaking a forbid. The boundary around the proof is where bugs remain.
- **OPA "no governance change"** vs an all-Apple core maintainer list.
- **OpenFGA consistency page**: its sample code appears to have the branches inverted (my reading).

## 17. Not verified

- Casbin star count and GitHub advisory page.
- Whether AVP later gained native AuthZEN; certified AuthZEN PDP list.
- Why Oso archived the open-source library; Keto's early history before the Zanzibar rewrite.
- Google simulator look-back window; Azure Conditional Access What-If.
- Permit.io internals; commercial suites' depth.
- Code quality and correctness of Strig, pg_cedar, warden, Sentinel (READMEs and metadata only). No engine was run and no benchmark reproduced.
- Much documentation was read from cloned docs repositories (Dec 2026). All cited URLs were then checked to return HTTP 200, but not every rendered page was re-read against its claim.

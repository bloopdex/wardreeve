# Authorization capability matrix

What the market calls by many names, and whether Wardreeve can do it. Each row was checked against the code on 2027-01-01.

**1** supported · **2** partly · **3** possible by putting parts together · **4** missing · **5** not fitting, on purpose

## Models

| Model | | How, and where it ends |
|---|---|---|
| Roles (RBAC) | 1 | Roles of permissions, for the organization, an application, a group or an object |
| Hierarchical roles | 1 | A role can contain others, to any depth, without circles |
| Scoped roles | 1 | Given for a place, and for what is inside it if the model says so |
| Temporary roles | 1 | With an end. Scheduled start: **4**, see below |
| Roles on request | 1 | How many agree, for how long, or at once in an emergency |
| Conditional roles | 3 | A `forbid` with the condition and `context.sys.roles`. The role itself has no conditions, so that *who has it* keeps one answer |
| Dynamic roles, roles by attributes | 3 | A `permit` that asks for the attribute does the same. It is not listed under *who has this role*, but it is in *who can do this* |
| Separation of duties | 1 | Roles that nobody may hold together, also through groups, also at the same moment. Two steps of one process by two people: **3**, by an attribute such as `resource.requested_by` |
| Attributes (ABAC) | 1 | Of the person, the object and the question, with types: text, number, `decimal`, `datetime`, `ip`, person, set |
| Policies (PBAC) | 1 | Cedar: `permit` and `forbid`, and forbid wins |
| Relationships (ReBAC) | 1 | Typed, with implication and inheritance |
| Lists on objects (ACL) | 1 | The same relationships, also `denied` for one person |
| Nested groups | 1 | To any depth within 10,000 memberships |
| Hierarchy of organizations or departments | 1 | Groups in groups, or types of the application with `parent`. One tenant inside another: **5**, tenants never see each other |
| Hierarchy of objects | 1 | `parent` and `inherit`, 100 ancestors |
| Tenants | 1 | In the database itself, by row security |
| Ownership | 1 | A relation like any other |
| Delegation | 1 | For a while, for some actions, as a token or to a person, five deep, never more than one has |
| Acting for somebody (agents, services) | 1 | `on_behalf_of` and token exchange: both must be allowed |
| Time, hour, day | 1 | `context.sys.time`, `hour`, `weekday`, in the time zone of the organization |
| Networks | 2 | An address of the question as `ip`, which **the application sends**. Wardreeve knows only its own caller |
| Place on earth | 3 | As a value that the application sends. Wardreeve has no table of addresses and does not want to guess |
| Device | 2 | How somebody signed in (`amr`, level), not the state of the device. What a management system says: **3**, as an attribute |
| Risk | 2 | Of the sign-in, 0 to 100, from what Wardreeve saw itself |
| Amount, currency, limits | 1 | `decimal` compares amounts. Sums over time ("10,000 a day"): **3**, the application counts and sends the sum |
| State of a workflow | 3 | An attribute for the state, and a rule for each step. Wardreeve runs no workflows: **5** |
| Consent | 1 | For clients of others, and recorded. Of a third person for a record (a patient): **3**, a relationship with an end |
| Quotas and rates | 2 | The obligation `rate_limit` goes to the application |
| By agreement of several | 1 | Approvals. In stages (first the head, then finance): **4** |

## How fine

| Level | Decides | Enforces |
|---|---|---|
| Application, page, endpoint | Wardreeve | The application or its [middleware](../integrations/README.md) |
| Object | Wardreeve | The application, after `check`, or with `list-objects` in its query |
| Field | A policy, with `mask_fields` and `limit_fields` | The application, with `visible`. Nested fields, search, sorting, totals and exports: the application alone |
| Row of a table | `list-objects` gives names, or containers and exceptions; `allows` reads it | The application's query. No translation of policies into SQL: **4** |
| Operation with its values | A policy and `require_approval` with names | Wardreeve checks the approval. Using it up once: the application calls |
| Export, print, copy | An action of its own, or an obligation with a name of the application | The application |

**Deciding, telling and doing are three things.** Wardreeve decides, tells, and refuses applications that do not say they know an obligation. It cannot see whether they do it.

## The engine

| Capability | | |
|---|---|---|
| Composition, precedence | 1 | All policies count; forbid, then limits, then failures, then permit |
| Templates | 4 | Roles and relationships do what they are mostly used for. Cedar has them; wanted by nobody so far |
| Modules, shared between applications | 4 | Each application has its own text |
| Validation and types | 1 | Against the model, strictly. A misspelled attribute is a mistake, not a *false* |
| Static analysis | 2 | Policies for everybody, unreachable relations, unproven policies, attributes that are not there. Equivalence or proof for all inputs: **4** |
| Limits | 1 | Size, depth, length of paths, memberships, ancestors, candidates |
| Tracing, explanation | 1 | Path, policies, what would help, context |
| Simulation, comparison | 1 | One question, scenarios, questions that were really asked, a removed relationship |
| Made-up tests | 2 | It says which scenarios are missing. It does not write them |
| Review, approval, history, going back | 1 | The frozen text is what is approved; publish an older version to go back |
| Migration of models | 2 | It says what no longer fits. It does not change relationships by itself |
| Retiring | 1 | *Insights* names what is unused |
| Decisions in bulk | 1 | 200 in one question, all from one moment |
| Decisions near the application | 1 | [Agents](../deployment/agent.md) with signed copies |
| Standard interface | 1 | AuthZEN Authorization API 1.0 |

## Governance

| | | |
|---|---|---|
| Reviews at intervals | 1 | With reminders; for objects, roles and groups |
| Findings about unused access | 1 | |
| Who decides: head of the object | 1 | `approve` in the model |
| Delegating one's approvals while away | 3 | By giving the relation for a while |
| Stages | 4 | See [deferred](DEFERRED-SECURITY-FINDINGS.md) |
| Roles that start later | 4 | The same |
| Suggesting roles from use (mining) | 4 | The same |
| Evidence for auditors | 1 | A chained log, exports, reviews as records. **No certificate** |

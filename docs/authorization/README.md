# Authorization model

How Wardreeve decides, exactly. The decision is made in [`internal/authz`](../../internal/authz/engine.go); each
rule below names the test that fails if it stops being true. Why it is like this:
[ADR-005](../adr/005-cedar-policy-engine.md), [006](../adr/006-relationships-in-sql.md),
[007](../adr/007-deny-overrides-and-indeterminate.md), [018](../adr/018-obligations-aegis-can-settle.md).

## One graph, one evaluation

There is one engine, not one per model. Everything reduces to **facts** (who relates to what, and
attributes) and **policies** (Cedar rules over those facts).

| Model | What you write |
|---|---|
| RBAC | Roles with permissions such as `docs.document:read`, assigned to people or groups, on the tenant, an application or one object, with an optional end |
| ReBAC | Relations in the model of the application, stored as relationships: `docs.document:1#viewer@group:7#member` |
| ABAC | Typed attributes of people, objects and the request, used in policies |
| ACL | A relationship from one person to one object. `denied` or `denied.ACTION` as the relation refuses |
| PBAC | The policies themselves, in versions |
| Contextual | `context` from the application, and `context.sys` from Wardreeve |

## A complete example

A version of an application's rules consists of these three pieces. The test `TestDocuments` compiles
and runs exactly this text.

The model. Types are named `application.type` outside the model and without the prefix inside it.

```json model
{
  "types": {
    "folder": {
      "relations": {
        "parent": {"subjects": ["folder"]},
        "viewer": {"subjects": ["user", "group#member"], "inherit": ["viewer"]}
      },
      "actions": {"read": ["viewer"]}
    },
    "document": {
      "attributes": {"locked": "bool?"},
      "relations": {
        "parent": {"subjects": ["folder"]},
        "owner":  {"subjects": ["user"], "implies": ["viewer"]},
        "viewer": {"subjects": ["user", "group#member"], "inherit": ["viewer"]}
      },
      "actions": {"read": ["viewer"], "write": ["owner"], "export": []}
    }
  },
  "principal": {"department": "string?"}
}
```

The policies. Relations already grant the actions listed above, so policies only add what relations
cannot say.

```cedar
@id("locked")
@message("The document is locked.")
forbid(principal, action == Action::"write", resource is document)
when { resource has locked && resource.locked };

@id("finance-export")
@obligation("require_aal 2; mask_fields iban")
permit(principal, action == Action::"export", resource is document)
when { principal has department && principal.department == "finance" };
```

The scenarios. They must pass before a version can be submitted for review or published.

```json scenarios
{
  "users": {"ana": {"attributes": {"department": "finance"}}, "ben": {}},
  "groups": {"staff": "Staff"},
  "tuples": [
    "group:staff#member@user:ben",
    "docs.folder:hr#viewer@group:staff#member",
    "docs.document:1#parent@docs.folder:hr",
    "docs.document:1#owner@user:ana"
  ],
  "tests": [
    {"name": "through group and folder", "principal": "ben", "action": "read", "resource": {"type": "docs.document", "id": "1"}, "expect": "allow"},
    {"name": "a viewer cannot write", "principal": "ben", "action": "write", "resource": {"type": "docs.document", "id": "1"}, "expect": "deny", "reason": "no_match"},
    {"name": "not while it is locked", "principal": "ana", "action": "write", "resource": {"type": "docs.document", "id": "1", "attributes": {"locked": true}}, "expect": "deny", "reason": "forbidden"},
    {"name": "export needs a second factor", "principal": "ana", "action": "export", "resource": {"type": "docs.document", "id": "1"}, "expect": "deny", "reason": "step_up_required"},
    {"name": "export with one", "principal": "ana", "aal": 2, "action": "export", "resource": {"type": "docs.document", "id": "1"}, "expect": "allow", "obligations": ["mask_fields iban"]}
  ]
}
```

`wardreeve policy test docs DIR` runs `model.json`, `policies.cedar` and `scenarios.json` from a directory in
the same way, for your pipeline.

## The model

| Part | Meaning |
|---|---|
| `attributes` of a type | `string`, `long`, `decimal` (up to four places), `bool`, `datetime` (`2027-01-31T08:00:00Z` or `2027-01-31`), `ip`, `user` or `set<string>`; `?` makes it optional. The application sends the values with the request. A missing, unknown or wrongly typed one makes the answer *indeterminate* |
| `relations` | `subjects` lists what may stand on the other side: `user`, `user:*` (everybody), `group#member`, another type, or another type's relation |
| `implies` | Whoever has this relation has those too, on the same object |
| `inherit` | Whoever has one of these relations on a `parent` has this one here |
| `actions` | Each action with the relations that grant it. An empty list: only roles and policies grant it |
| `approve` | One of the actions. Whoever may do it to an object also decides about requests for that object, besides those with *requests: approve* ([approvals](policies.md#approvals)) |
| `principal` | Attributes of people that policies may read. They come from the directory, never from the caller. `principal.username` and `principal.groups`, the names of the groups, are always there: `principal.groups.contains("finance")`. `Group::"…"` and `User::"…"` take the ID, not the name; *Check* says so |
| `context` | Values that the application may send |

Relations only add up. Intersection and exclusion belong in policies, because relationship engines have had
repeated errors where those meet caching and reverse lookup
([notes, §6–7](../research/notes/R2-authorization-engines.md)). `denied` and `role` are reserved as names of
relations, and `user`, `group`, `tenant` and `application` as names of types.

## The policies

[Cedar](https://docs.cedarpolicy.com/), with these additions:

- **`context.sys`**, which nobody can send: `granted` (a relation or role gives this action), `denied`,
  `relations`, `roles`, `aal`, `amr`, `auth_age`, `risk`, `approvals`, `emergency`, `delegated`,
  `client`, `time`, `now` (the same in seconds since 1970), `hour`, `weekday` (1 is Monday; in the time zone of the tenant).
- **Two policies that are always there:** `sys.grant` permits when `context.sys.granted`; `sys.denied`
  forbids when `context.sys.denied`.
- **A policy sees the groups and attributes of `principal` only.** Of anybody else, such as `resource.owner`, it can ask whether they are `principal`, and nothing more; *Check* refuses the rest. If a rule depends on the department of the owner, the
  application sends that as an attribute of the resource.
- **Annotations:** `@id`, `@message` (shown on refusal), `@description`, `@obligation`. Others are errors.

At most 1000 policies and 512 KiB per application. `TestCompileFindsMistakes` covers what is found
before anything is published: misspelled attributes (also behind `has`, where Cedar would answer "false"), wrong types, unguarded optional attributes, unknown
actions and obligations.

## Decision procedure

1. One transaction with one database snapshot loads the tenant, the active version, the person with groups and
   roles, the object with its ancestors, and the relationships between them.
2. The tenant is suspended: **deny** `disabled`. `min_revision` is newer than the data:
   **indeterminate** `stale`. The application has published nothing: **deny** `no_active_policy`. The
   person is unknown or not active: **deny** `unknown_principal` or `disabled`.
3. Attributes, context, type or action do not fit the model: **indeterminate** `invalid_input`.
4. Every policy is evaluated: true, false, or error. The first line that applies decides:

| If | Then |
|---|---|
| a forbid is true | **deny** `forbidden` |
| a limit was exceeded while loading | **indeterminate** `limit_exceeded` |
| a forbid failed | **indeterminate** `policy_error` |
| a permit is true | go on with 5 |
| a permit failed | **indeterminate** `policy_error` |
| otherwise | **deny** `no_match` |

5. The obligations of **all** permits that applied are combined, the strictest of each kind. Wardreeve checks those
   that it can; if one is not met the answer is **deny**, with `required` naming it. If the caller does
   not carry out one of the others: **deny** `unsupported_obligation`.
6. **Allow**, with the remaining obligations.

Only `allow` has `allowed: true`. *Indeterminate* also refuses, with its own reason, so that people can
tell "no" from "could not tell".

| Property | Test |
|---|---|
| Neither the order of policies nor that of obligations matters | `TestEngineAgreesWithReference`, `TestCombineObligationsIsOrderFree` |
| No error, limit, timeout or missing fact becomes a permit | `TestLimitsAndFailuresRefuse`, `TestFailingForbidRefuses` |
| A second, naive evaluator gives the same answers on random worlds | `TestEngineAgreesWithReference`, `TestDatabaseAgreesWithReference` |

### Why deny wins

| Way to combine | Consequence |
|---|---|
| **Deny overrides** (chosen) | The order does not matter, and a prohibition is a promise |
| Permit overrides | One careless grant defeats every prohibition |
| Priority, or first match | Meaning depends on position; inserting a rule changes others |
| Most specific wins | "Specific" is undefined when a role, a relationship and an attribute all match |

**This is stricter than Cedar.** Cedar skips a policy that fails, so a broken forbid can end in Allow; that
was reproduced in [EXP-01](../../experiments/README.md#exp-01-policy-engines). In Wardreeve a failing forbid refuses.

**No priorities.** An exception is written into the forbid with `unless`. Emergency access cannot beat a
forbid that does not name it: `unless { context.sys.emergency }`.

## Obligations

| Kind | Who checks it | Meaning |
|---|---|---|
| `require_aal N` | Wardreeve | The session needs level N; otherwise `step_up_required` |
| `reauthenticate SECONDS` | Wardreeve | The last sign-in must be that recent. Without a session it never is |
| `require_approval N` | Wardreeve | N other people approved this action on this object, in Wardreeve |
| `require_approval N, amount, context.channel` | Wardreeve | The same, and for exactly these values: who asks has to name them in `details`, the approvers see them, and with another amount the approval does not count (`TestApprovedForTheseValues`). Lists leave such objects out |
| `audit` | Wardreeve | The permit is recorded in the audit log in the same transaction, or there is no permit. Only a check does that: a list says what may be done, and records nothing |
| `mask_fields A,B`, `limit_fields A,B` | Application | Hide these fields, or show only these |
| `no_export`, `rate N/SECONDS`, `expires_in SECONDS` | Application | As named |
| `x_...` | Application | Your own |

Two policies that ask for approvals ask together for the larger number and all the values. How an application asks for an approval and uses it up: [approvals](policies.md#approvals).

Wardreeve cannot see whether an application carries out its part. The caller names the kinds it supports, and
an unnamed one turns the permit into a refusal.

## Roles and administration

A role lists permissions `application.type:action`, with `*` as wildcard, and may include other roles. Wardreeve's
own administration goes through the same engine, on the built-in types `tenant`, `application`, `group` and
`user`. Built-in roles: `owner`, `admin`, `user_admin`, `auditor`, `app_admin`, `app_user`, `approver`,
`group_admin`.

- Nobody can give what they do not hold (`TestNoEscalation`, `TestApplicationAdminCannotEscalate`).
- The last owner stays, also when two owners remove each other at once (`TestLastOwnerStays`).
- Separation of duties limits how many of a set of roles one person holds, through groups too, and
  holds under parallel changes (`TestSeparationOfDutiesUnderConcurrency`).
- The role `owner` includes `*:*`, so it also reaches the data of applications. Use `admin` for people who
  only manage Wardreeve.

## Delegation

A delegation lets B, or the holder of a capability token, use part of A's authority.

```
allowed(B for A) = the delegation covers it, and A may do it now
```

It is checked at the time of the decision, along the whole chain (at most 5), so B loses access when A does
(`TestDelegation`). Management of Wardreeve cannot be delegated. The audit log and `context.sys.delegated` tell that
a delegation was used.

## Lists

`list-objects` collects candidates from relationships, roles and the objects that policies name, and then runs the ordinary check on each,
so a list never shows more than a check allows (`TestDatabaseAgreesWithReference`, `TestListsKeepToPolicies`). The answer works as a filter for
the application's own query. An object is in it if

1. it is one of `ids`, or
2. `all` is true, or it lies inside one of `under`, and **neither it nor anything it lies in is one of `except`**.

What depends on attributes that only the application has is listed apart as `conditional_ids`, `under_conditional` and `all_conditional`:
check these again with the attributes, also where `all` or `under` would include them. Every library does this for one object with
[`allows`](../../sdk/README.md#what-they-do), which answers yes, no, or that only a check can tell. In SQL, with the folder as a column:

```sql
WHERE id = ANY(:ids) OR (:all OR folder_id = ANY(:under_folders)) AND id <> ALL(:except_documents) AND (folder_id = ANY(:except_folders)) IS NOT TRUE
```

(`IS NOT TRUE`, because a document without a folder would be left out otherwise.) An application that keeps folders inside folders itself has to compare with all of them, not only with the nearest. If it does not tell Wardreeve about folders by relationships, `except` counts for `ids`, too: Wardreeve could not know where these
objects lie. A policy that asks for two places at once (`resource in … && resource in …`) makes its objects conditional. So does an obligation whose kind you do not name in `supports`, where a check would be refused. With `on_behalf_of` or a capability, the list is what those who delegated may do as far as they delegated it. Above 5000 candidates `complete` is `false`, and the
list, also `except`, is only a part: do not show it. Read a page from your own database then, and ask `check` about its objects in one request.

`list-subjects` answers who may do something to one object, and names policies that may let in others.

## Versions

draft → in review → active → retired. A version is frozen when it is submitted. If the application asks for it,
someone other than the author must approve (`TestPolicyLifecycle`). Publishing and rolling back take effect for
the next decision. `impact` answers recorded questions with the new version and lists what would change; it is a
sample and says how many questions it covered (`TestPreviewReportsChangedAnswers`).

## Consistency

| Way of asking | Guarantee | Stale data |
|---|---|---|
| The server | Decided on the primary database in one snapshot. A committed change is seen by the next check (`TestRevokedAccessIsGoneAtOnce`) | None |
| With `min_revision` | At least as new as that revision, or refused as `stale` | None |
| The [agent](../deployment/README.md#the-agent) | At most `WARDREEVE_AGENT_MAX_AGE` old, normally under a second; refuses beyond it (`TestReplicaFollows`, `TestAgent`) | **Access that was taken away can last until the maximum age while the server cannot be reached** |
| Roles inside an access token | A snapshot from when the token was made | **Up to the life of the token.** Off by default |
| An access token checked by its signature | Nothing after it was issued | **A session that ended or a person who was suspended is not noticed until it expires**, 5 minutes by default. Introspection and `check` notice at once |

Every answer about authorization carries a revision, and every change returns it as `X-Authz-Revision`. Pass it as
`min_revision` when the next check may go to an agent. A restore from backup changes the epoch in it, so old
revisions never match.

## When something fails

| Situation | Answer | The application should |
|---|---|---|
| Rule, input or data error | Refusal, `indeterminate` | Refuse; report it |
| Database or server unreachable | 503 or no answer | **Refuse.** No answer is a no |
| The agent is too old | Refusal, `stale` or `center_unreachable` | Refuse |

The client libraries behave like this by themselves. Failing open is a choice that only the application can make,
for a single harmless read, in its own code; Wardreeve offers no switch for it.

## Limits

10000 memberships per person, 100 ancestors per object, 5 levels of delegation, 200 questions per check, 20
parents in a request (things of the same application, or groups if the model has them as `parent`), 1000 relationships per change, 5000 candidates per list. Beyond a limit the answer is a
refusal, or says that it is incomplete; it is never silently shortened.

Policies of one application: 512 KiB, 1000 policies, 1000 joined or nested conditions in one (less if many are like
that), 32 parts in a path. A version beyond that cannot be saved.

# Authorization: review of the architecture

Is the way Wardreeve decides still right, after everything that was added? Read from the question to the answer, in `internal/authz`, with the decisions of [ADR-005](../adr/005-cedar-policy-engine.md) to [ADR-007](../adr/007-deny-overrides-and-indeterminate.md) beside it. The exact rules are in the [authorization model](../authorization/README.md).

## The shape

```
question ─► facts, in one snapshot ─► Cedar: every policy true, false or failed ─► one rule to combine ─► obligations ─► answer
            person, groups, roles      (with context.sys, which nobody can send)     forbid > limit > failure      those we can check
            object, parents                                                          > permit > nothing            are checked here
            relationships, approvals
```

## What holds

| Property | Why it can be relied on |
|---|---|
| One engine for roles, relationships and attributes | A denial of any kind beats a grant of any kind. There is no second place that could say yes |
| Facts and decision from one snapshot, nothing cached | What was taken away is gone in the next question, whatever else goes on |
| A failure refuses | An error in a forbid refuses too, which Cedar alone would not do |
| The type of each value is known before a policy sees it | A missing, unknown or mistyped one makes the answer *indeterminate* |
| The administration of Wardreeve goes through the same engine | Rules about administrators need no second mechanism, and are tested with it |
| Answers of agents are signed, aged and a subset | What an agent does not hold, it asks the server |

## Guarantees, precisely

| | |
|---|---|
| **Deciding** | Given the question, the answer is right for one moment between the question's arrival and the answer. The client libraries turn no answer into a no |
| **Obligations that we check** (level, age of the sign-in, approvals, recording) | Checked in the same snapshot. The record of a permit that must be recorded commits with it, or there is no permit |
| **Obligations that the application carries out** (fields, export, rate) | Wardreeve can only refuse an application that does not say it knows them. Whether it does them nobody can see from here |
| **Between answer and action** | Nothing. Whoever acts ten minutes later acts on an old answer. For what may happen once, use the [approval up](../authorization/policies.md#approvals) in the moment of doing it |
| **With an agent that is cut off** | Access that was taken away can last until the maximum age, then everything is refused. Never longer, and never more than there was |

None of this was weakened for speed or availability, and there is no setting that would.

## What was found while reading

- The model could not say amounts, times or addresses. People wrote them as text or whole numbers, where `"900" > "1000"`. Now there are types.
- An approval was for *an action on an object*. Whoever asked could change the amount afterwards. This is the most serious gap of the cycle, and was how the feature was designed and documented, not a slip: [AZG-02](AUTHORIZATION-GAP-REGISTER.md).
- Approvals were for administrators only. In practice the head of the team decides. Without that, either nobody asks, or too many people get the right to approve everything.
- An agent looked for the word `approvals` in the text of policies to know what it cannot answer. Written with an escape, the word would not have been found. It looks at the parsed policies now.
- **Policies were trusted to be reasonable.** They are input of an organization, and the parser and type checker that read them have no limits of their own: a text of half a megabyte ended the process, and with it the decisions of every other organization. Their depth is weighed before they are parsed now ([AZG-08](AUTHORIZATION-GAP-REGISTER.md)).
- What approvers read was not built for a requester who wants to mislead them: values, actions and names of objects are in quotes now where they could pass for something else.

## What was considered and left

| Idea | Why not |
|---|---|
| A cache of decisions | The gain is small (half of all checks take [less than 5 ms](../performance.md), most of it one round trip to the database) and the published defects of others are mostly there |
| Priorities among policies | They make a prohibition depend on a number. An exception belongs into the `forbid`, where it can be read |
| Exclusion in relations | `denied` and policies say it. Others' worst mistakes are in exclusion over several paths |
| A proof for all inputs with Cedar's analysis tools | They are written in Rust with a solver, and would be a second language in the product. A naive twin on random worlds finds much of the same, and runs in every build |

## Limits that are part of the design

One writable region; 10,000 memberships for each person, 100 ancestors, 5000 candidates in a list. Beyond a limit the answer is a refusal or says that it is incomplete.

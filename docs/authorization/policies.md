# Working on policies

How to go from "editors may export, but not at night" to a rule in production, and how to find out that it is right. What
the parts mean exactly is in the [authorization model](README.md).

## Which tool for which rule

| The rule sounds like | Use | Example |
|---|---|---|
| "Support may read all tickets" | A role | `wardreeve role assign support ada --on application:tickets` |
| "Ada owns this document", "members of the team see its folder" | A relationship | `docs.document:7#owner@user:ID`, `docs.folder:1#viewer@group:ID#member` |
| "Only from the finance department", "not when it is locked" | An attribute in a policy | `when { principal.department == "finance" }` |
| "Never on weekends", "only with two factors" | `context.sys` in a policy | `unless { context.sys.aal >= 2 }` |
| "Ben must not, whatever else he has" | The relation `denied` | `docs.document:7#denied@user:ID` |
| "The manager confirms" | An obligation | `@obligation("require_approval 1")` |

Start with relationships and one or two roles. Add a policy when a rule depends on something that changes with the question.
A `permit` lets people in **besides** relationships and roles; to restrict, write a `forbid`. This is the most common mistake: "permit when
confidential and two factors" gives confidential documents to everybody with two factors. A `permit` that looks at nothing about the person is marked
*for everybody* in the console and named by `wardreeve policy test`. If it is meant to change something only for people who have access anyway, such as an
obligation, begin its condition with `context.sys.granted`.

## The files

| | |
|---|---|
| `model.json` | Types, their relations, the actions each relation allows, attributes |
| `policies.cedar` | Rules in [Cedar](https://docs.cedarpolicy.com/), each with an `@id`. `@message` is shown to the person who is refused |
| `scenarios.json` | Example people, relationships and questions, with the answers you expect |

`wardreeve init` makes a small set that works; the console's policy studio edits the same three.

## Test

Write the scenario first, then the rule. Include somebody who must be refused:

```sh
wardreeve policy test docs ./policy
```

It runs the engine of the server on your machine, without a server, and ends with 3 when a scenario fails. Run it in your
pipeline ([example](../cli/README.md#automation)). The server runs the scenarios again and takes no version that fails.

`at` gives a scenario its time. Policies that ask for the hour or the day see it in the zone it is written in: `2027-01-04T23:30:00+02:00` is 23 o'clock. Use the zone of your tenant.

When all scenarios pass, *hints* say what they leave open: policies that no scenario shows deciding, and relations that lead to nothing. A hint stops nobody. A policy that no
scenario reaches may do what you think, or the opposite; write the scenario.

## Try before you publish

Three questions, three tools:

| Question | How |
|---|---|
| How would version 4 answer *this*? | `wardreeve policy simulate docs 4 ada write docs.document:7`, or *Try a question* in the studio. It shows the active version beside it |
| What would change for questions that were really asked? | The studio, *Show the effect on real questions*, or `wardreeve api GET applications/docs/versions/4/impact`. A sample; it says how many questions it covered |
| Do the relationships that are stored still fit? | The same place, and *Insights* after publishing. What does not fit is kept, because the version before needs it if you go back. **It still counts where the model knows the relation**: a group that was a viewer stays one, although the new model wants people only |
| Who loses access if I remove this relationship or role? | Console, *Access explorer*, *Simulate a change*. It compares everybody and changes nothing |

`impact` replays questions with their attributes only if the tenant records inputs (`decisions.log_inputs`); they can hold personal data, so it is off by default.

## Approvals

"A second person has to agree" is an obligation on the `permit`:

```cedar
@id("release")
@obligation("require_approval 2, amount")
permit(principal, action == Action::"release", resource is payment)
when { context.sys.granted };
```

Two other people have to approve, and what they approve is this person releasing this payment of **this amount**. Without naming `amount`, an approval for 50 also covers 50 000: name every value that the approvers base their
answer on.

What an application does, with the person's access token and its own client (scope `authz.check`):

| Step | Call | Notes |
|---|---|---|
| 1. Ask | `check` with the amount | `approval_required`: go on with 2 |
| 2. Request it | `POST /api/v1/applications/bank/requests` with `token`, `action`, `resource`, `details: {"attributes": {"amount": "500.00"}}`, `reason` (5 letters or more), `minutes` | The person has to be there: nobody asks in the name of somebody else. The approvers get a mail |
| 3. Wait | `GET …/requests/{id}`, or the webhook event `access.granted` | `state` becomes `approved`, `rejected` or `expired` |
| 4. Ask again | `check` with the amount | Another amount is refused, whatever was approved. So is everything once the time is over, or when somebody who approved was suspended |
| 5. Use it up | `POST …/requests/{id}/use` with the same question as in 4: `token`, `action`, `resource`, `context` | Works once, and only for what was approved. **409: do not do it.** Of two calls at the same moment one gets 409 |
| 6. Do it | | In the same database transaction as the note that it is done, if you can |

Without step 5 the approval counts again and again until its time is over. That is right for "may look at this file today" and wrong for "may pay this once". Every library sends these calls with `do` (`Do`, `call`), which does not
repeat them by itself. If the answer to step 5 is lost, `GET` says `used`, and your own note says whether it was done.

**Who approves.** Everybody with *requests: approve* for the application or the whole organization. And, if the model says so, whoever is in charge of the object itself:

```json
"payment": {
  "attributes": {"amount": "decimal"},
  "relations": {"parent": {"subjects": ["team"]}, "clerk": {"subjects": ["user"]}, "head": {"subjects": ["user"], "inherit": ["head"]}},
  "actions": {"release": ["clerk"], "sign": ["head"]},
  "approve": "sign"
}
```

Now whoever may `sign` a payment decides about requests for it, here the heads of the team it belongs to, without a role in Wardreeve. They find what waits for them on their own account page. Policies about `sign` count too, with the values of the
request: `forbid … when { resource.amount.greaterThan(decimal("1000.0")) }` leaves large amounts to others.

- Nobody decides about their own request, whatever they may do.
- **Who can give somebody that action chooses the approvers.** An owner who may share `sign` with a friend needs only the friend. Take an action that the people who ask cannot hand out.
- It also covers roles that somebody requests for this object. It never covers emergency access.
- Lists leave out what needs an approval for certain values: a list cannot know them.

## Hide fields

`@obligation("mask_fields salary, iban")` and `limit_fields` say what may be seen of an object. Wardreeve never has the record, so your application has to do it. The libraries have one function for it, `visible(decision, record)`, that removes or empties the fields, and
fails if the decision was a refusal. Name both kinds in `supports`, or you get a refusal. It looks at the fields of the record itself, not at what is nested in them, and it does not help where the field was already used: in a search, a sort order, a total or an export made elsewhere.

## Publish, and go back

draft → in review → active → retired

```sh
wardreeve policy push docs ./policy --submit --note "Editors may export"     # frozen; somebody else approves in the console
wardreeve policy push docs ./policy --activate                               # in one step, if no approval is asked for
```

Whether a second person must approve is a setting of the application. The new version answers the next question; there is no delay to wait for, except in
[agents](../deployment/agent.md) that are cut off. To go back, publish the older version again under *Policies*.

## Why was somebody refused, or let in?

```sh
wardreeve check --explain USER-ID write docs.document:7
```

or console, *Explorer*, *Why?*. The answer names the path (`user → group → folder → document`), the policies that spoke, what would allow it, and the
version. Common reasons:

| `reason` | Meaning |
|---|---|
| `granted` | A relationship, role or `permit` allows it, and nothing forbids it |
| `forbidden` | A `forbid` or a `denied` relationship. It beats everything; the explanation names it |
| `no_match` | Nothing allows it |
| `no_active_policy` | The application has no published version yet |
| `step_up_required`, `reauthentication_required`, `approval_required` | It would be allowed if the person did what `required` says |
| `unsupported_obligation` | The policy asks your application for something that it did not say it can do (`supports`) |
| `invalid_input` | The type, action or an attribute is not in the model, or has another type. Look here first when *everything* is refused |
| `policy_error` | A policy failed on this input, usually because it reads an attribute that is missing. Test with `has` |
| `disabled` | The person is not active |

## What can go wrong

- **A `permit` is wider than you think.** Ask *Who can?* in the explorer before you publish.
- **A list shows more than people may open.** `list` cannot know the attributes of each object. Entries marked `conditional` depend on them: ask with `check` before
  you show the content.
- **The attribute is not sent.** Wardreeve decides about what your application says of an object; it does not read your database.
- **The approval covers more than people saw.** Name the values in the obligation ([approvals](#approvals)).
- **A relationship outlives its object.** Remove it when you delete something: `forget` in the libraries.
- **[Limits](README.md#limits).** Beyond them the answer is a refusal with `limit_exceeded`, never a shortened list that looks complete.

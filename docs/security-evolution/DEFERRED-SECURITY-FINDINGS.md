# Deferred findings

Found, understood, and not solved in this cycle. With the reason, and with what would change it.

## Risks that stay

| What | Who is affected | Why it stays | What would change it |
|---|---|---|---|
| **Organizations share processors.** One can write policies that take about 11 ms for each decision, and ask for lists of 5000. Each request ends after 45 seconds, and its share of connections bounds how many run | Who hosts organizations that distrust each other | A quota of processor time needs measuring inside the engine | Somebody who hosts strangers |
| The 2000 sets of keys in memory are shared. Somebody with so many addresses pushes out the others, and with them the reserve of a day for a provider that is down | Who hosts organizations that distrust each other | The keys are read again in a moment; only a provider that is down at that time is missed | The same |
| A change of a group by SCIM with a thousand steps reads its members a thousand times, for up to 45 seconds | The organization itself: its share, its groups | No directory sends this | Somebody who meets it |
| Anybody can begin sign-ins, and each is a row for 15 minutes | Who is reachable for everybody | The limit for each [organization](../administration/operations.md#limits-of-a-tenant) covers it, if the operator sets one. A limit for each network would shut out companies behind one address | Somebody who is flooded |
| An administrator can send invitations to any address, with text of their own | Who lends their mail server to organizations that they do not know | Each is recorded. A limit for mails needs to know what is normal | The same |
| A stranger can fill the 1000 places for [published clients](../integrations/mcp.md) that nobody uses yet, and new ones wait for a day | Who allows them | Known ones go on working; only from hosts that were allowed | A complaint |
| No limit on how many passkeys, apps and API tokens one person has | Storage; their own account | Each needs a recent sign-in and sends a mail | Somebody who does it |
| `allows` says no for an object in two folders that only the application knows, if one grants and the other lifts a prohibition | Who keeps folders to themselves | It hides, and never shows. Relationships for the folders, or `check`, are exact | Somebody who meets it |
| The holder of the action that `approve` names chooses approvers by handing it out | Who chooses such an action | It is what the model says; named in the guide | A check that warns when the action can be shared |
| An application with the right to write relationships can make approvers for its objects | The same | It owns these objects | The same |
| A reason in a request can be a lie, and an English mail goes to people who read another language | Approvers | People decide. The mail is not translated, because it is put together from parts | A reader who misses it: small |
| An approval that an application does not use up counts again | Applications that leave the step out | Wardreeve does not see what is done | – |
| Tokens of platforms can be shown again while they are valid | Who uses workload identity | The platforms issue them so | They add an ID for one use |
| Certificates are not checked for revocation | Who uses them for clients | An authority of one's own rarely offers it; taking it from the client works at once | A request |
| An agent answers for access tokens of a client that was switched off until they run out | Who uses an agent and gives clients long tokens | Telling it about each of perhaps a hundred thousand sessions is no small message; the time is 5 minutes | A list of clients in the signed copy, with the next change of its format |
| After *Sign out everybody* an agent answers for access tokens that an application got with offline access from a session that was over before | The same, in the minutes after an attack | The same: it would have to be told about each. The time is 5 minutes | The same |
| Removing a passkey or disconnecting an account elsewhere ends no session | Who believes one of them is stolen | Most people do it to tidy up. *End all other sessions* is beside it | A question in the same dialog |
| A browser that was known stays known after the account was recovered: no mail about a new device, and a lower risk | Who was attacked from a browser that stayed signed in long enough | Forgetting all would make every browser unknown, and an account without any counts as new. The thief still needs the new password | A look at how the risk is counted |
| A second factor that an organization begins to ask for is asked at the next sign-in. Who is signed in stays so for up to the length of a session | Who switches it on because of an attack | Nobody is thrown out in the middle of work. *Sign out everybody* does it at once, and the table of settings says so | – |
| Whoever manages the clients of an application can mark one as the organization's own, which leaves out the page that asks people. So they can read names, addresses and groups of people who follow a link | Organizations that do not trust those who run their applications | They run the application, and it is in the audit log now | A right of its own for it |
| Names that applications give to objects, and drafts of policies, are not in the audit log | Who looks for the cause of a wrong approval | Names of documents would stay there for years, and there are as many as documents. A draft names its authors | A short log for names |
| An administrator whose account has an end can give roles that last | Who employs people for a time as administrators | They could not reset a password otherwise, because that is compared in the same way | A comparison that knows what it is for |

## Wishes that wait

| What | Instead | Why later |
|---|---|---|
| Roles that start in the future | A script, or a request on the day | Small. Nobody asked yet |
| Approvals in stages | `require_approval 2`, and one approver group | Changes what a request is |
| Roles by a rule over attributes | A `permit` with the attribute, or groups from the directory | Two answers to *who has this role* |
| Policies translated into SQL | `list-objects` | Only for a part of the policies, and it must never differ from `check` |
| Proof for all inputs, equivalence of two versions | Scenarios, effect on real questions | Cedar's tools are in Rust; Wardreeve is in one language. They can be used beside it on the same text |
| Obligations and requests for approval after the drafts of AuthZEN | Our own, with the same parts | They are drafts |
| Suggesting roles from use | *Insights* | Needs months of real use to be tried |
| A second address for notices | Administrators | The standard says *should* |
| Devices of a management system | An attribute | No such system at hand |

## Checked and left as it is

- **cedar-go 1.9.6** was there on the day. Its difference was read: texts may go over several lines, and `+5` is no `decimal` any more. It limits nothing that our own check limits. It comes with the next regular update, because every change of the engine should be tried alone.
- **No cache of decisions.** See the [review](AUTHORIZATION-ARCHITECTURE-REVIEW.md#what-was-considered-and-left).

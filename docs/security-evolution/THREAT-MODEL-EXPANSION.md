# Threat model expansion

What this cycle added to the [threat model](../security/threat-model.md), T108 to T132, with what an examiner asks for besides. The threat model itself is the lasting document; this is the record of 2027-01-01.

Severity is what it *would be* or *was* without the mitigation, after the [examples](../security/incident-response.md) that the project uses. "Was possible" means: in every published version to 1.0.0-beta.5.

| ID | Assets | What the attacker needs | Path | Impact | Severity | State |
|---|---|---|---|---|---|---|
| T108 | Accounts that come through a provider | Control of a provider that an organization trusted a moment before | Begin a sign-in, be switched off, finish it within 15 minutes | A session after the trust ended | Low | Was possible. **Fixed** |
| T109 | Operations that need a second person | A requester with one approval | Get 50 approved, send 50,000 | The approval means nothing | High for who relies on it | Was how the feature was built and described. **Fixed** for policies that name values; without names it is still so |
| T110 | The same | The same | Use one approval twice, or twice at once | An operation repeated | Medium | **Fixed** for applications that use it up. Others: open, [documented](../authorization/policies.md#approvals) |
| T111 | The same | Two people who agree, or the right to hand out the action that approves | Approve for each other | Four eyes are two | Medium | Partly. **Agreement between people cannot be stopped**; who can approve is visible and recorded |
| T112 | The same | A client of the application | Ask in the name of somebody who never did | Approvers believe a request that nobody made | Medium | Prevented: needs that person's token |
| T113 | Rules about networks and times | Any user behind a changed notation | Send `::ffff:10.0.0.1` | A rule does not match | Medium | Prevented by one reading for each type |
| T114 | Objects of a future application | A role made long ago | Wait until a name exists | Access that nobody decided on | Low | Detected, not prevented |
| T115 | Everything | A database that fails at the worst moment | Cut before any query of a step | More access than was told, guesses that are not counted | High | Tested at every query; nothing found |
| T116 | Fields of records | An application that forgets | Ignore the obligation | Salaries on the screen | Medium | Function in six libraries. **Applications that do not use it: theirs** |
| T117 | Availability of all organizations | The right to write policies in one | Conditions nested hundreds of thousands of times | The process ends; repeated, for as long as somebody likes | Medium | Was possible. **Fixed** |
| T118 | The same | The right to set up connections in one | The filter for a directory, or a directory that sends gigabytes | The same | Medium | Was possible. **Fixed** |
| T119 | Decisions by an agent | The right to write policies | Write a name with escapes, so that the agent decides with a zero | A wrong decision for one's own application | Low | Was possible. **Fixed** |
| T120 | Availability of all organizations | Any account, or a tenant where anybody registers | A passkey with a key of a million bits | 20 seconds of a processor for each sign-in | Medium | Was possible. **Fixed** |
| T121 | The judgement of approvers | Any member | A value, an action or an object that reads like something else | An approval for what nobody saw | Medium | Values: never published. Action and object in mails: was possible, **fixed** |
| T122 | The attention of approvers | Any member | Ask, withdraw, ask again | Up to 50 mails each time | Low | Was possible. **Fixed** |
| T123 | Availability of all organizations | The right to set up clients or connections in one, and a server | Thousands of addresses with a megabyte of keys each | Memory ends, and the process with it | Medium | Was possible. **Fixed** |
| T124 | The same | The same, or a published client where these are allowed | Keys on a server that takes ten seconds | Seven eighths of the connections wait | Medium | Was possible. **Fixed** |
| T125 | The same | The right to import people, or many addresses | Passwords that take a second to compare, and many sign-ins | Nobody signs in, anywhere | Medium | Was possible. **Fixed**, with more than one processor |
| T126 | The audit log | Nothing | Clients that do not exist, without end | The disk fills with what nobody can delete | Low | Was possible. **Fixed** for each network |
| T127 | Names and contents of objects in lists | Access to all or to a container, and a policy that excludes one by name | Opens the list of the application | Sees in a list what opening refuses | Medium | Was possible. **Fixed** |
| T128 | The access that somebody was lent | An account | Delegates a hundred meaningless things to a colleague | The real delegation is not found, and refused | Low | Was possible. **Fixed** |
| T129 | Approvals | An account, and an application that takes the number of the request from the browser | Has a small payment approved, and names its number for a large one | The large one is refused by `check`. But one approval could be used up in place of another | Low | Was possible in what was not published. **Fixed** |
| T130 | Accounts after a leak | The old password, before its owner replaced it at the sign-in that asked for it | Get offline access or an API token, and wait | Access for up to months, although the password was replaced because of it | Medium | Was possible. **Fixed**: everything of a person ends in one way |
| T131 | The same | A session that the owner then finds in the list and ends | Get offline access in it | The owner believes it is over | Medium | Was possible. **Fixed**. A session that was over before is not in the list any more; *End all other sessions* ends its offline access |
| T132 | Objects behind an agent | A stolen refresh token | Use it, and go on with the access token after the theft was noticed | The agent answers until the token runs out | Low: 5 minutes, unless the client was set to more | Was possible. **Fixed**: agents learn of it. For a client that is switched off it stays, and is [written down](../deployment/agent.md#what-it-can-and-cannot-guarantee) |
| T133 | Accounts while their owner ends everything | A session or a token of theirs | Ask for an API token again and again, until one request crosses the end | One stays, and the owner believes it is over | Medium: a narrow moment, but it can be tried without end | Was possible. **Fixed**: one waits for the other |
| T134 | The same | A session | Make a token for a delegation | It works after a new password, for as long as it was made | Low: it is in the list of delegations, and gives no more than one kind of object | Was possible. **Fixed**, and the person gets a mail |
| T135 | Names and contents of objects in lists | To act for somebody | Opens a list in their name | Sees what a policy denies to the one who acts, if that depends on an attribute; or a record without the mask that the policy asks for, if the application does not know it | Medium | Was possible. **Fixed** |
| T136 | An account with a second factor | The mailbox of somebody who was invited at most 72 hours ago and came through a provider | Opens the invitation and chooses a passkey | The account, although it has a second factor | Medium | Was possible. **Fixed** |
| T137 | The same | A name, where codes by mail are allowed | Has codes sent and types wrong ones for the app | The person cannot sign in with app or recovery codes for a day, again and again | Medium, where it is allowed | Was possible. **Fixed** |
| T138 | Addresses | An account at a provider where anybody can register | Names somebody else's address there | The person cannot register, or come through their own provider | Medium with such a provider | Was possible. **Fixed** |
| T139 | Accounts after a session was ended | That session, a moment before | Goes to the provider, waits, comes back | A way in that stays, and a mail to the person | Low | Was possible. **Fixed** |
| T140 | Passwords in a directory | A name | Writes it in many ways | More guesses than five in a row | Medium, if the directory folds letters. Not tried with a real one | Was possible. **Fixed** |
| T141 | What decides in an application | The right to write policies, and a second person who reads before approving | Throws the version away and submits another under the same number | The approval of what nobody read | Medium | Was possible. **Fixed** |
| T142 | Roles of others | A role for a while | Names a near end for what they take away | Ends a role that they could not have given | Low: it takes away and gives nothing | Was possible. **Fixed** |
| T143 | Access by groups, relationships and attributes | The right to manage groups or people | Joins a group that a policy names, or resets somebody's sign-in | Their access in applications | Medium | **Stays**, and is written beside the permissions |

The mitigation and the test of each are in the [threat model](../security/threat-model.md).

## What is assumed, and would change the picture

- **Organizations on one server do not attack each other's availability with processor time.** They share the processors. What one can take is bounded by its [share of connections](../reliability.md) and by 45 seconds for each request, not by a quota. Organizations that distrust each other need servers of their own.
- **Whoever writes policies decides who gets in.** T117 and T119 are about reaching beyond the own application, not about writing a bad rule.
- Approvers read. Nothing here helps against one who approves everything.

## Not looked at

Side channels of the processor, the supply chain of Go and npm beyond [what the build checks](../security/README.md), physical access, and the operating system. They were not looked at in the cycles before either.

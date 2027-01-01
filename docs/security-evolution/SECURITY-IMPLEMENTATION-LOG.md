# Implementation log

All on the branch `security-authorization-evolution`, from `6f2e75a`, the released 1.0.0-beta.5.

Findings that the [policy](../security/incident-response.md) keeps back until a version corrects them are not in this folder. What is here, is corrected on the branch and **not yet in any published version**.

## Commits

| Commits | What |
|---|---|
| `6fc32eb`, `f1f9250`, `d4296d9`, `df30fb9` | Amounts, times and addresses; approvals for exact values, asked for by applications and used up once; `visible` in every library; what a version leaves unproven |
| `7099141` | Providers that are switched off, longer recovery codes, short passwords |
| `146b45b`, `df7de3d`, `917e1a2` | Clients nobody uses, permissions for nothing, `approve` in a model; random lives of requests; a database that fails before every query |
| `89e0fa5`, `6316e8e` | An approval needs approvers whose accounts work, and shows values that cannot pass for others |
| `326b640`, `3b5a0a2`, `1745a4b` | Input without end; one organization against the others on a server; the audit log under fire |
| `ef2a9f1`, `4722e82` | Lists: what policies name, who delegated, `allows` in every library, and our own examples |
| `5aad639`, `e0c32ec` | What a new password and the end of a session end; agents hear of it; tokens through random lives |
| `97fc902` | What outlasts a session is made while it is held; lists and the one who acts for others; obligations nobody named |
| `2eefa7d` | Invitations, counts of guesses, addresses that a provider does not vouch for |
| `8a52ee2` | Numbers of versions; temporary roles; what the catalog of permissions promises |
| The last ones | The six libraries: steps in paths, proxies, redirects. What pages, mails and questions leave out. Containers of other applications; the page for consent; two rules for one address; a database that only reads |

## Passes

Each looks from another side. "Material" means of high or medium weight, in a published version or in new code. All by the authors. **Where it says *reader*, a program read the code without being told our reasons, and its findings were checked by hand. None of it is an examination by others.**

| # | From which side | Material | Lesser |
|---|---|---|---|
| 1 | Who designs authorization: what can rules not say? | Approvals for any amount; values without a type | Lists of everything that nobody asked for |
| 2 | An attacker who sends input without end | Policies, directories, passkeys | – |
| 3 | An approver who reads only what is shown | Values that pass for others; mails with foreign text | Withdrawn requests |
| 4 | A neighbour on the same server | Memory, connections, places for passwords | The audit log |
| 5 | Reader 1: everything new | Nested calls around the limit | Two |
| 6 | Reader 2: lists and decisions | Lists that ignore what a policy names | Delegations of strangers |
| 7 | Reader 3: programs that act for people | – | Three |
| 8 | The maintainer, a day later | – | Comments and limits |
| 9 | Random policies: every list against every single question | Two kinds of exceptions | – |
| 10 | Random lives of sign-ins and tokens against a model | Access that outlives a password; the end of a session from the list | – |
| 11 | Agents away from the server | – | Grants that were taken back |
| 12 | Somebody who follows the guide for approvals word by word | – | The guide; it is a test now |
| 13 | Guards switched off one after the other: who notices? | – | Guards without a test |
| 14 | Reader 4: what is given in the moment it ends | Given while it ends; lists and the one who acts | Capabilities |
| 15 | Reader 5: authentication | Invitations past a second factor, counts of guesses, addresses nobody vouches for, spellings | Two |
| 16 | Reader 6: administration and approvals | The number of a version given twice; what the catalog promises | Five |
| 17 | Reader 7: clients and the protocol | Containers of other applications | Consent, descriptions that were refused, libraries |
| 18 | Reader 8: operation, updates, two servers at once | In new code only: numbers after an update, an order of locks | A database that only reads; old and new servers together |
| 19 | Every event that ends access against everything that lasts, in one test | – | – |
| 20 | Reader 9: the six client libraries, run against false servers | `..` as an ID; proxies between an application and its agent | Six |
| 21 | Reader 10: what people see and click | Where anybody can register: names in the console, mails that confirm an address | Four |
| 22 | All of the last batch again, line by line, by the authors | – | – |
| 23 | Reader 11: does the same question get the same answer everywhere? | The object `*`; policies about somebody else | Four, and two doubts that were right |
| 24 | Reader 12: programs at the edges, such as SCIM, webhooks, backups, mails | – | Six |
| 25 | Guards in sign-in, clients, providers and sessions switched off one after the other | – | Two without a test |
| 26 | Reader 13, against our newest corrections: what is wrong with them? | In new code only: the request of an administrator who is deleted meanwhile; changes that waited for each other | Five |
| 27 | A test that failed once in many runs, followed to its cause | The time does not tell two changes apart: on this machine, in half of all rounds with six requests at once two transactions began in the same microsecond | Two places that compared it |

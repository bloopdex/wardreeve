# Authorization gap register

Found by the authors in this cycle. *Since* says in which published versions it is.

| ID | Gap | Since | Weight | What became of it | Test |
|---|---|---|---|---|---|
| AZG-01 | Amounts, times and addresses had no type; as text `"900" > "1000"` | beta.1 | Medium: wrong rules | `decimal`, `datetime`, `ip`, and `context.sys.time` | `TestTypedAttributes` |
| AZG-02 | **An approval was for an action on an object, whatever the amount** | beta.1, as documented | High for who used it for payments | `require_approval 2, amount`, and the approvers see the values | `TestApprovedForTheseValues` |
| AZG-03 | An approval counted until its time was over, for any number of operations | beta.1, as documented | Medium | `use`, once | `TestRequestsFollowTheRules` |
| AZG-04 | Applications could not ask for an approval; people had to do it in Wardreeve | beta.1 | Medium: nobody used it | Requests by applications, with the person's token | `TestApplicationAsksForApproval` |
| AZG-05 | Only administrators decided. So many people got the right to approve everything | beta.1 | Medium | `approve` in the model | `TestApprovedByThoseInCharge` |
| AZG-06 | Hiding fields was written anew in each application | beta.1 | Medium | `visible` in six libraries | `TestContract` |
| AZG-07 | Nobody was told what a version leaves untested, or which relationships it no longer understands | beta.1 | Low | Hints, `misfits`, *Insights* | `TestHints` |
| AZG-08 | **A policy could end the process for everybody** | beta.1 | Medium | Depth is weighed before parsing | `TestNestedConditions` |
| AZG-09 | An agent overlooked names with escapes and decided without the facts | beta.1 | Low | It reads the parsed policy | `TestReplicaLeavesToTheCenter` |
| AZG-10 | An approval could be used up although those who gave it were suspended since. `check` refused already | Not published | Medium | `use` asks again | `TestRequestsFollowTheRules` |
| AZG-11 | Auditors saw the requests of others among those *waiting for your decision* | Not published | Low | `mine` | `TestRequestsBehindOthers` |
| AZG-12 | **A value could pass for another one** in what approvers read, and large amounts looked like `1.25e+07` | Not published | Medium | Quotes, written out | `TestValuesAreLegible` |
| AZG-13 | The action and the object of a request could be any text, also paragraphs, and went to approvers by mail. Withdrawn requests did not count | beta.1 | Low | An action has to look like one, quotes, a limit for withdrawn ones | `TestApprovedForTheseValues`, `TestRequestsInARow` |
| AZG-14 | In the list of requests two different questions could have been taken for one, if an object was called like another and the number of a request | Not published | Low: it showed a request to somebody it was not for | A sign between them that no name can have | Read, not tested alone |
| AZG-15 | Calls in a row and names of names got around the first limit of AZG-08 and took 7 seconds. Found by a reader who did not write it | Not published | Low | They count | `TestNestedConditions` |
| AZG-16 | Roles with permissions for what is not there open it when it comes | beta.1 | Low | Reported | `TestFindings` |
| AZG-17 | **A list used as a filter did not know of objects that a policy names.** With *all* it showed them although the policy refuses them, and without it left out what a policy permits by name | beta.1 | Medium: names and contents in a list, for applications with such a policy. Opening was refused | They are candidates like others | `TestListsKeepToPolicies`: 336,000 random questions once, 25,200 in each run |
| AZG-18 | **Our own examples in six languages ignored `except`** and showed everything where the answer was *all but one*. Whoever copied them has the same mistake | beta.1 | Medium, in applications | `allows` in every library, the examples use it, and the guide says it in a formula | `TestContract`, 19 cases |
| AZG-19 | A list for a delegation or a capability did not know what is denied to the person who delegated, and left out an object that was delegated by name | beta.1 | Medium | Everybody in the chains is looked at | `TestListsKeepToPolicies` |
| AZG-20 | `allows` said a sure *yes* for an object that lies, as only the application knows, in a folder that a policy refuses; and for a policy that asks for two folders at once | Not published | Medium | `except` names refused containers always; such policies make conditional | The same |
| AZG-21 | A hundred delegations of a stranger hid the one that counts | beta.1 | Low: refuses | Only those that lead to the named person, for this action | `TestEveryDelegationCounts` |
| AZG-22 | If a policy wants a strong sign-in and two approvals, a request asked for one. So it was approved and still refused | beta.1 | Low: refuses | All conditions are looked at, also if values are missing | `TestApprovedForTheseValues` |
| AZG-23 | `use` did not say for what | Not published | Low | The application repeats its question | `TestApplicationAsksForApproval` |
| AZG-24 | The check for two folders at once took twice as long with each `\|\|`: a hundred of them, for ever | Never committed | It would have been AZG-08 again | One walk | `TestNestedConditions` found it |
| AZG-25 | **A list for somebody who acts for another person did not know what it cannot decide about the one who acts.** If a policy forbids it to them depending on an attribute, the objects were in the list as sure | beta.1 | Medium | They are conditional | `TestListForSomebodyElse`, `TestListsKeepToPolicies` |
| AZG-26 | **Lists ignored obligations that the application does not know**, where `check` refuses. So did the searches of AuthZEN, which has no words for them | beta.1 | Medium: a list may show what should have been masked | Conditional without `supports`. AuthZEN leaves them out and says that the answer is not complete | `TestListsKeepToPolicies`, `TestAuthZEN` |
| AZG-27 | `Group::"finance"` in a policy matches nobody, because groups have IDs there. Nothing said so, and a *forbid* like that protects nothing | beta.1 | Low: whoever writes it sees no effect, if they look | *Check* says it, and the guide how to write it | `TestHints` |
| AZG-28 | **The number of a version that was thrown away was given to the next one**, so an approval could count for a text that the approver had not read | beta.1 | Medium where a second person has to approve | Numbers are given once (migration 20) | `TestPolicyLifecycle` |
| AZG-29 | Who holds a role for a while could end or shorten what was given for good | beta.1 | Low | The stored end counts | `TestNoEscalation` |
| AZG-30 | Roles on objects could be taken away with the right to write relationships | beta.1 | Low | Refused | `TestPolicyLifecycle` |
| AZG-31 | The audit log did not say that a role can now be requested without approval, nor which scopes a client got | beta.1 | Low | Both events say it | Read |
| AZG-32 | The catalog said that nobody can pass on *access* that they do not hold. That is true of roles, not of what policies and relationships give to groups | beta.1 | Medium: who believes it gives the right to manage groups away too easily | It says what is true, and marks the permission | `TestPermissionCatalog`, for the list |
| AZG-33 | `parents` of a question could be things of another application, or any group. The answer, above all of `list-subjects`, told who has access to them | beta.1 | Medium: only applications can ask, and each sees what is not its own | Refused | `TestRequestsRefused` |
| AZG-34 | With two rules for one address the libraries kept the obligations of the last one, and `visible` followed one of each kind | beta.1 (.NET: only the second half, and unpublished) | Low | They add up in all six, and in FastAPI between router and endpoint | The contract, `TestObligationsAddUp`, `test_two_guards`, `LaravelTest` |
| AZG-35 | **Questions to the agent on the same machine went through `HTTP_PROXY`**, and the proxy's answer counted: Python, PHP, .NET | beta.1 (Python), beta.5 | Medium where such a variable is set | No proxy for this machine | `test_this_machine_needs_no_proxy`, `testThisMachineNeedsNoProxy` |
| AZG-36 | The Go library followed redirects with an HTTP client of one's own, and so did the agent | beta.1 | Low | It does not | `TestNothingGoesElsewhere` |
| AZG-37 | A person could appear in the console under the name of another | beta.1 | Low, Medium where anybody can register | Only programs are called by their name | `pure.test.ts` |
| AZG-38 | The question before an approval repeated only the reason | beta.1 | Low | It says what for, with the values | Read |
| AZG-39 | **An object with the ID `*` opened all objects of its type in lists.** The list used the same character for *an object nothing is known about* | beta.1 | Medium where somebody can choose IDs or takes `*` for a wildcard | No object has this ID, and lists use one that nobody can have | `TestNoObjectIsCalledStar` |
| AZG-40 | **A prohibition about the groups or attributes of somebody else** (`resource.owner in Group::"…"`) **never applied, and nothing said so** | beta.1 | Medium with such a policy and no scenario for it | *Check*, submitting and publishing refuse it | `TestPoliciesSeeOnlyPrincipal` |
| AZG-41 | The ID of a person in an attribute, sent in capitals, was somebody else: an owner was not recognized | beta.1 | Low | Written alike | `TestOwnersInCapitals` |
| AZG-42 | A tenant that was deleted, imported again and given another version 2 was decided by the old version 2 until the server restarted | beta.1 | Low: operators only | What is in memory belongs to one life of the tenant | `TestPoliciesOfAnotherEpoch` |
| AZG-43 | `assignments/remove` with half of an assignment answered that it was removed, and so did the log; it was not | beta.1 | Low | 404 | `TestApplicationRules` |
| AZG-44 | What went with a deleted object, roles among them, was not in the audit log | beta.1 | Low | It is | `TestDecisions` |
| AZG-45 | Scenarios counted hours in UTC only, and agents learned a new audience with the next other change | beta.1 | Low | The zone of the time in the scenario; at once | `TestScenariosHaveTheirZone` |

AZG-19 to AZG-23 were found by a reader without our assumptions, who read what we had written an hour before. AZG-25 and AZG-26 were found by another one, in what had been corrected after the first.

Open: [deferred](DEFERRED-SECURITY-FINDINGS.md).

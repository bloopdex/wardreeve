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
| AZG-17 | **A list used as a filter did not know of objects that a policy names.** With *all* it showed them although the policy refuses them, and without it left out what a policy permits by name | beta.1 | Medium: names and contents in a list, for applications with such a policy. Opening was refused | They are candidates like others | `TestListsKeepToPolicies`: 210,000 random questions once, 12,600 in each run |
| AZG-18 | **Our own examples in six languages ignored `except`** and showed everything where the answer was *all but one*. Whoever copied them has the same mistake | beta.1 | Medium, in applications | `allows` in every library, the examples use it, and the guide says it in a formula | `TestContract`, 17 cases |

Open: [deferred](DEFERRED-SECURITY-FINDINGS.md).

# The access explorer

Why can somebody do this? Why not? Who else can? What happens if I take it away? *Access explorer* asks the engine that also answers your applications, with the relationships and policies of this
moment, and shows its reasons. Nothing in it is guessed or worked out a second time in the browser. Questions asked here are not logged as decisions.

| Question | You choose | You get |
|---|---|---|
| **Check access** | Person, object, action | *Allowed*, *Denied* or *No decision*, and the reason: the path from the person through groups to the thing, the role and where it was given, the policy that allowed or forbade with its message. If it is denied: for whom it would be allowed |
| **Who has access** | Object, action | Everybody who may, and why. Policies that can let in others, depending on the case, are named |
| **What they can access** | Person, type of object, action | All the objects they may do it with |
| **All access of a person** | Person | Everything given directly, through groups, what ends by itself, and what stands out: unused, twice, or too much |
| **Simulate a change** | A question, and a change | The answer now and after it, side by side, and who else would gain or lose access |
| **Graph** | Person, group or thing | The relationships around it as a picture, and as a list |

People and things are found by name. Things of an application have the names that it [tells Wardreeve](../integrations/README.md#4-tell-wardreeve-about-relationships); one without a name is shown by its kind and key, as "Document 7".

## Reading a reason

Each path says how it came about: **direct**, **through a group** or another object, **inherited from above**, such as from a folder, **from the whole organization**, or **temporary**. *Grants it* marks
each path that allows it by itself: if there are several, removing one of them changes nothing. In a denied answer the same path is marked *Would grant it alone*: without what forbids it, it would be enough.

*Attributes and context* gives what the application would send: attributes of the thing, a second factor, the time, another client. Without them, an answer that depends on them is *No decision*, and says what is missing.

## Simulate a change

It is marked **Simulation**, and nothing is changed: the server answers as if, and forgets it.

| Suppose | Such as |
|---|---|
| *Remove access* | A role or relationship that they have, from a list |
| *Add access* | A role or relationship, chosen like a real one |
| *More kinds of changes* | A role that permits something else, other attributes of a person or of the request, or a version of the policies that is not published |

Below the two answers stands **who would lose access** and **who would gain it**, for the same thing and action. With more than 5000 candidates it says that the list is incomplete.

## Links to it

*Insights*, *Assignments*, the page of a person and a decision of an application lead here with the question filled in. *Show the response* under an answer has the same as data, with IDs, for those who
develop: also `explain: true` with [`check`](../api/README.md#asking-for-a-decision), and `POST /api/v1/simulate`.

You need the permission *See explanations* for the application, and *See who has access* for people. What you may not see stays hidden.

# The access explorer

Why can somebody do this? Why not? Who else can? What happens if I take it away? *Explorer* asks the engine that also answers your applications, with the relationships and policies of this
moment, and shows its reasons. Nothing in it is guessed or worked out a second time in the browser. Questions asked here are not logged as decisions.

| Question | You choose | You get |
|---|---|---|
| **Can somebody?** | Person, thing, what they want to do | Yes, No or *Could not tell*, and the reason: the path from the person through groups to the thing, the role and where it was given, the policy that allowed or forbade with its message. If it is no: what would allow it |
| **Who can?** | Thing, action | Everybody who may, and why. Policies that can let in others, depending on the case, are named |
| **With what?** | Person, kind of thing, action | All the things they may do it with |
| **What somebody has** | Person | Everything given directly, through groups, what ends by itself, and what stands out: unused, twice, or too much |
| **What if?** | A question, and a change | The answer now and then, side by side, and who else would gain or lose access |
| **Drawing** | Person, group or thing | The relationships around it as a picture, and as a list |

People and things are found by name. Things of an application have the names that it [tells Wardreeve](../integrations/README.md#4-tell-wardreeve-about-relationships); one without a name is shown by its kind and key, as "Document 7".

## Reading a reason

Each path says how it came about: **direct**, **through a group** or another object, **inherited from above**, such as from a folder, **from the whole organization**, or **temporary**. *This allows it* marks
the one that counted; *this alone would allow it* others that lead to the same, so taking away one of them changes nothing.

*More to say* gives what the application would send: attributes of the thing, a second factor, the time, another client. Without them, an answer that depends on them is *Could not tell*, and says what is missing.

## What if?

It is marked **Only supposed**, and nothing is changed: the server answers as if, and forgets it.

| Suppose | Such as |
|---|---|
| Take away | A role or relationship that they have, from a list |
| Give | A role or relationship, chosen like a real one |
| Other changes | A role that permits something else, other attributes of a person or of the request, or a version of the policies that is not published |

Below the two answers stands **who loses it** and **who gains it**, for the same thing and action. With more than 5000 candidates it says that the list is incomplete.

## Links to it

*Analysis*, *Assignments*, the page of a person and a refused decision of an application lead here with the question filled in. *Technical details* under an answer has the same as data, with IDs, for those who
develop: also `explain: true` with [`check`](../api/README.md#asking-for-a-decision), and `POST /api/v1/simulate`.

You need the permission *See explanations* for the application, and *See who has access* for people. What you may not see stays hidden.

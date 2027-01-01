# API, command line and libraries

## Compatibility

Nothing was taken away or renamed. `docs/openapi.json` was compared with that of `v1.0.0-beta.5`; what is different:

| Change | Who could notice |
|---|---|
| `GET /api/v1/deliveries` takes `after` and `limit`, and answers with `next` | Nobody, except who relied on getting no more than 200 |
| A refusal before the operation is known (size, unknown path under `/api/v1/`, too many requests) is `application/problem+json`, as all others | Who read the text, which was never described |
| 429 always has `Retry-After` | – |
| A failure of the database while a token is looked at is 500 or 503, not 401 | Programs that threw the token away, and need not any more |
| A merge patch with a field in other capitals changes it. Before, it was answered with 200 and ignored | Who sent it by mistake and never noticed |
| `complete` of a list can be `false` where it said `true` | Who trusts it: now they can |

Each is in the [changelog](../../CHANGELOG.md), and in the [upgrade guide](../deployment/upgrading.md) where somebody has to do something.

## What was looked at

| Subject | Result |
|---|---|
| Every route: right, input, answer, description | One table makes the routes and the description, so they cannot differ. The input is strict: an unknown field is refused |
| Repeating | Changes take `If-Match`; what may be repeated is named. Libraries repeat reading and deleting, and never a change that could happen twice (CL-8 corrected) |
| Limits and pages | CL-11, AZ-2, AZ-3 corrected |
| SCIM | CL-1, CL-2, CL-16 corrected. The wrong one had a test that looked at the answer and not at what was kept |
| The commands | CL-12, CL-13, CL-14 corrected. Codes at the end are the same in all commands |
| Six libraries | One set of cases for all, and now for each a server that says nothing, one that refuses a token once, and keys while the server is away |

## The libraries, one against the other

| | Go | TypeScript | Python | Java | C# | PHP |
|---|---|---|---|---|---|---|
| Callers do not queue behind one that waits | corrected | yes | corrected | corrected | yes | one process for each request |
| The time covers the whole answer | yes | yes | yes | corrected | yes | yes |
| Asks for a token again when the server has no time | corrected | corrected | corrected | corrected | corrected | corrected |
| Known keys do for an hour without the server | yes | corrected | yes | yes | yes | yes |
| Never follows a redirect with a token | yes | yes | yes | yes | yes | yes |

They are written by hand, each in the way of its language, and not made by a generator: [ADR-050](../adr/050-languages-of-the-libraries.md). The price is that a correction is made six times. The shared cases are what keeps them together.

## Left as it is

- CL-18: while the keys cannot be fetched, a token with a key that nobody knows yet is *invalid* for up to 30 seconds, where *ask again* would be right. Keys are published long before they sign, so it needs an outage at the very time of a new key. All six would have to change.
- Java: threads that wait for a token hold a lock. On Java 21 to 23 this ties a virtual thread to a real one for as long as the question takes.
- Errors have a text for people and a `code` for programs, but `code` is not listed for each operation. What exists is in the [API guide](../api/README.md).

# ADR-044: Two people cannot undo each other's change unnoticed

- Status: **Accepted.**
- Date: 2026-12-31

**Context.** A merge patch is read, merged and written. Two of them at the same moment could both read the old state, and the second then wrote it back over the first: a test lost changes that had been answered with 200. And somebody who saves a form that was opened an hour ago replaces what
another person did since, without either of them noticing.

**Requirements.** No change that was answered is lost. Whoever wants to can say "only if it is still what I saw". Scripts that do not care need no change.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| ETag and `If-Match`, computed from the answer | Standard (RFC 9110); no column; also covers what an object is made of from several tables | The object is read once more when somebody asks for the comparison |
| A version number in every table | Cheap to compare | Each of a dozen tables and every writer has to keep it; the client has to send a field that looks like data |
| `If-Match` required for every change | Nobody can forget it | Breaks every script and library that exists |
| Serializable transactions | No lock of our own | Only helps for changes at the same instant, and every caller has to repeat |

**Evaluation criteria.** What is lost when two changes meet; what an existing caller has to do; how many places a new endpoint has to remember it in.

**Evidence.** `TestChangesAtTheSameTime` (fails without the lock), `TestChangeWhatYouSaw`.

**Decision.** Changes of the same object wait for each other (a lock in the transaction), so a merge patch is applied to what is there. A `GET` of one object gives an `ETag`; `PUT`, `PATCH` and `DELETE` at the same address accept `If-Match` and answer 412 with the code `changed`.
This is done in one place for every endpoint, not in each. `If-Match` where nothing has an ETag is refused rather than ignored. What changes by itself, such as the time of the last sign-in, does not count. The console always sends it.

**Consequences.** The console asks a second person to load the page again. Changes that a job makes to a user are told apart by the time of the last change, and repeated.

**Compatibility.** Additions only.

**Security.** T77 in the [threat model](../security/threat-model.md). Comparing needs the right to read the object: otherwise the answer would tell what is in it.

**Reconsider when** an object becomes so large that reading it again is slow.

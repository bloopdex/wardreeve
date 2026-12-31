# ADR-051: The audit log is kept for ever, unless a tenant says for how long, and never for less than a year

- Status: **Accepted.**
- Date: 2026-12-31

**Context.** Until 1.0.0-beta.4 no event ever left the audit log while its tenant existed. That is safe, but not always allowed: who keeps records about people has to say for how long. The table also grows by about half a gigabyte for each million events. Whoever breaks into an administrator's account would like to remove the traces.

**Requirements.** Nothing changes for those who decide nothing. Traces of what happened lately cannot be removed by anybody who works through Wardreeve, not even by a mistake in its code. What is left can still be verified, and it can be seen that something is gone, and why.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| For ever, without a choice | Nothing can be removed | People fall back on SQL as the owner of the database, which breaks the chain for good |
| A time for all, such as a year | Simple | How long is a duty of whoever runs it; data that somebody relies on would disappear with an update |
| **A setting, off by default, with a lowest value** | Their decision, with a floor | One more way for data to end |
| Archive to files before deleting | Nothing is lost | A second store with keys, access rights and an end of its own; a webhook or `GET /api/v1/audit` already carries events elsewhere |

**Evaluation criteria.** What the worst administrator can remove; whether a cut by hand can be told from the rule.

**Evidence.** PCI DSS 4.0.1 asks for twelve months (requirement 10.5.1); GDPR, article 5 (1) (e), for no longer than necessary, without a number. `TestShorten`: the database refuses the server's role what is younger than a year, and everything of a tenant that has not chosen; a cut by hand and another chain are noticed.

**Decision.** `audit.keep_days`: 0, the default, means for ever; otherwise 365 to 36,500. Once a day whole seals are removed whose events are all older. The event `audit.shortened` names the last seal that went and its hash, in the same transaction, so that the chain goes on from there. Verifying says since when the log exists.
The floor is a policy of row-level security in PostgreSQL, which reads the tenant's setting itself.

**Consequences.** A checkpoint from before the cut proves nothing any more; the check says so and asks for a newer one. There is no way to hold single events back for a lawsuit: set the time to 0 while it lasts.

**Compatibility.** Migration 014 gives the server's role the right to delete from two tables, within these limits. An event type is new.

**Security.** Whoever can change the tenant's settings can end the evidence of things that happened more than a year ago. The change itself is an event, can be sent to a webhook, and stays for at least a year. Whoever must keep more should have a copy outside.

**Reconsider when** somebody has to prove that they cannot delete at all: that needs storage that is written once, outside.

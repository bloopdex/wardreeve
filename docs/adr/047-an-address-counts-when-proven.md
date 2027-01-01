# ADR-047: An address counts when somebody has read mail there

- Status: **Accepted.**
- Date: 2026-12-31

**Context.** A person who changed their address had the new one at once, not yet verified. The old one stopped working in that moment. So a typing mistake locked people out of recovery, a stolen session could move recovery elsewhere,
and "this address is taken" told whoever was signed in which addresses have an account.

**Requirements.** The account keeps an address that works. Nobody holds an address that is not theirs, or learns that somebody else has it. An application with pages of its own can show what is waiting.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| The new address waits in the link, and counts when it is opened | The old one works until then; nothing is stored about an address that nobody proved | Without a mail server people cannot change it themselves |
| Change at once, not verified | Works without mail | All of the above |
| A column for the waiting address | Easy to list | Two places for one fact. The link is one already, and it ends by itself |
| Ask at the old address too | Stops a stolen session | Whoever lost the old mailbox, the usual reason for a change, could never leave it. The old address is told instead |

**Evaluation criteria.** What a mistake costs; what a stolen session can do; what an answer tells about others.

**Evidence.** `TestChangeEmail`, `TestOwnAccount`, `TestRecoveryEndsOtherLinks`.

**Decision.** `PUT /api/v1/me/email` sends a link to the new address and answers with the account as it is, and `pending_email`. Opening the link changes the address and tells the old one. That an address is taken is said only to
whoever opens the link, who reads its mail. A later change replaces the waiting one. Administrators, SCIM and imports still set an address at once: they answer for it.

**Consequences.** `GET /api/v1/me` has `pending_email` while a link is waiting. The number of mails for one account and one address is limited as for codes.

**Compatibility.** The answer of `PUT /api/v1/me/email` has the old address until the link is opened. Applications that copied the address from it have to wait ([upgrade guide](../deployment/upgrading.md#from-100-beta4)).

**Security.** T86 in the [threat model](../security/threat-model.md).

**Addendum, 2027-01-01.** The same holds for an address that a provider names and does not vouch for: the new account has none until the link is opened (T138). Before, whoever registered at such a provider with an address of somebody else kept its owner out. Directories set it at once, like administrators.

**Reconsider when** organizations want the change of an address approved.

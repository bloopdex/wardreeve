# Events

Made from the program by `go test ./cmd/wardreeve -run TestDocuments`. Everything that the audit log records and a [webhook](webhooks.md) can tell. A server says the same at
`GET /api/v1/events`, with an example of each. **!** marks what is worth looking at: a refusal, or a change to who can do what.

## Sign-in and sessions

| Event | What | When |
|---|---|---|
| `login.succeeded` | A person signed in | A person finished signing in and got a session. |
| `login.failed` | A sign-in failed **!** | A wrong password, code or passkey, a blocked account, or too many attempts. |
| `login.renewed` | A person confirmed their identity | A person who was signed in proved it again, such as before a sensitive change. |
| `login.recovery_requested` | A recovery link was requested **!** | Somebody asked for a link to regain an account that exists. |
| `tenant.signed_out` | Everybody was signed out **!** | All sessions and tokens ended at once, except those of whoever did it. With api_tokens the API tokens too. |
| `session.ended` | A session ended | Signed out, ended by somebody, or over by its time. |

## Sign-in methods

| Event | What | When |
|---|---|---|
| `credential.password_set` | A password was set **!** | A person chose a password, or an administrator set a temporary one. |
| `credential.password_removed` | A password was removed **!** | A person does without a password from now on. |
| `credential.passkey_added` | A passkey was added **!** | A person made a passkey. |
| `credential.passkey_removed` | A passkey was removed **!** | A person or an administrator removed a passkey. |
| `credential.passkey_clone_warning` | A passkey may have been copied **!** | A passkey's counter went backwards. The sign-in was refused. |
| `credential.totp_added` | An authenticator app was added **!** | A person confirmed an authenticator app. |
| `credential.totp_removed` | An authenticator app was removed **!** | A person removed an authenticator app. |
| `credential.recovery_codes_made` | Recovery codes were created **!** | The earlier codes stopped working. |
| `credential.factors_reset` | Passkeys and second factors were reset **!** | An administrator removed all of a person's passkeys, apps and codes. |

## People

| Event | What | When |
|---|---|---|
| `user.created` | An account was created | By an administrator, by registration, by your directory, or at a first sign-in through a provider. |
| `user.imported` | Accounts were imported **!** | An administrator brought accounts from another system. Each one also has its own event. |
| `user.updated` | An account was changed | Its profile, attributes or status. The names of the changed fields are given, not their values. |
| `user.deleted` | An account was deleted **!** | Its access and personal data were erased. |
| `user.unused` | An unused account will be suspended | Its owner was told by email, if there is an address. Signing in once keeps the account. |
| `user.suspended_by_rule` | An account was suspended by itself **!** | Its end has passed, or nobody used it for as long as the settings allow. |
| `user.data_exported` | A person downloaded their data | From their own account page. |
| `user.email_verified` | An email address was verified | Somebody opened the link that was sent to it. |
| `user.invite_link` | An invitation was created | A link with which a new person chooses how to sign in. |
| `user.recover_link` | A recovery link was created **!** | An administrator made a link to regain an account. |

## Groups

| Event | What | When |
|---|---|---|
| `group.created` | A group was created | By an administrator or your directory. |
| `group.updated` | A group was changed | Its name, kind, description or attributes. |
| `group.deleted` | A group was deleted | Its members lost what they had through it. |

## Roles and access

| Event | What | When |
|---|---|---|
| `role.saved` | A role was created or changed **!** | Everybody who holds it has the new permissions at once. |
| `role.deleted` | A role was deleted | Only a role that nobody holds can be. |
| `role.assigned` | A role was assigned **!** | To a person or to the members of a group. |
| `role.unassigned` | A role was removed from someone **!** | From a person or from the members of a group. |
| `relationships.changed` | Relationships changed | Memberships, owners, shares, parents or blocks were written or removed. |
| `delegation.created` | Somebody lets another act for them **!** | A person gave a part of their access to somebody else or to a program. |
| `delegation.revoked` | A delegation ended | By whoever gave it, or by an administrator. |
| `sod_rule.created` | A separation-of-duties rule was created | It limits which roles one person may hold together. |
| `sod_rule.deleted` | A separation-of-duties rule was removed **!** | The roles may be held together again. |
| `decision.allowed` | A decision was allowed that a policy wants recorded | Only for policies with the obligation to record it. |

## Requests and reviews

| Event | What | When |
|---|---|---|
| `access.requested` | Access was requested | A request, or emergency access that was taken at once. |
| `access.decided` | A request was decided | Somebody approved or refused it. More approvals may be needed. |
| `access.granted` | Requested access began **!** | All approvals were there, or it was an emergency. |
| `access.used` | An approval was used | The application carried out what was approved, and the approval counts no more. |
| `access.ended` | Requested access ended early | It was withdrawn or ended before its time. |
| `access.reviewed` | Emergency access was reviewed | Somebody closed the look back at it. |
| `review.started` | An access review began | It lists existing access for somebody to confirm. |
| `review.decided` | An entry of an access review was decided | Somebody said whether this access stays. What does not is removed when the review closes. |
| `review.closed` | An access review ended | What was withdrawn in it is removed. |

## Applications and policies

| Event | What | When |
|---|---|---|
| `application.created` | An application was created |  |
| `application.updated` | An application was changed | Its name, audience or settings. |
| `application.deleted` | An application was deleted **!** | With its clients, policies and relationships. |
| `policy.submitted` | A policy version waits for approval | A draft was submitted for review. |
| `policy.approved` | A policy version was approved | Somebody else than its authors approved it. |
| `policy.discarded` | A policy version was discarded | A draft, or a version in review. |
| `policy.published` | A policy version was published **!** | It decides from now on. |
| `policy.activated` | A policy version was activated **!** | A version that was published before decides again. |
| `policy.rolled_back` | Policies were rolled back **!** | An earlier version decides again. |

## Clients and tokens

| Event | What | When |
|---|---|---|
| `client.created` | A client was created **!** | A program that can ask for tokens. |
| `client.updated` | A client was changed **!** | Its name, addresses, grants or scopes, or whether it is enabled. |
| `client.deleted` | A client was deleted | Its tokens stopped working. |
| `client.secret_rotated` | A client secret was created **!** | The earlier one works for the given minutes, or not at all. |
| `client.authentication_failed` | A client could not prove who it is **!** | A wrong secret, key or certificate. |
| `client.authorized` | A client got access for a person | A person signed in to it, and it got its first tokens. |
| `client.access_refused` | A person may not use an application **!** | It lets in only people who hold a role there. |
| `consent.given` | Somebody agreed to an application | A person allowed a client what it asked for. |
| `consent.withdrawn` | Somebody took back an agreement | The client's tokens for this person stopped working. |
| `grant.revoked` | Tokens were revoked **!** | Because of a sign-out, a change, or because a token was used twice and may be stolen. |
| `token.created` | An API token was created **!** | A person or an administrator made a long-lived token. |
| `token.used_elsewhere` | An API token was refused in a foreign network **!** | It is right, but was used outside of the networks it is limited to. Somebody may have stolen it. Recorded once an hour for each token. |
| `token.expiring` | An API token is about to expire **!** | Once, two weeks before, if it was made for longer than four weeks. |
| `token.revoked` | An API token was revoked |  |
| `token.exchanged` | A token was exchanged | A service got a token to act for a person at another one. |

## Identity providers

| Event | What | When |
|---|---|---|
| `connection.created` | An identity provider was added **!** |  |
| `connection.updated` | An identity provider was changed **!** | Its settings or secret. The secret itself is never told. |
| `connection.secret_expiring` | The secret of an identity provider is about to expire **!** | Each week in the month before the day that was entered for it. Afterwards nobody can sign in through the provider. |
| `connection.deleted` | An identity provider was removed **!** | Accounts stay, but nobody signs in through it any more. |
| `connection.signed_out` | Everybody who came through an identity provider was signed out **!** | Their sessions and the tokens from them ended at once, except those of whoever did it. |
| `identity.linked` | An external account was linked **!** | To an account here, by the person or at a first sign-in. |
| `identity.unlinked` | An external account was unlinked **!** |  |
| `identity.failed` | A provider's answer was refused **!** | The provider could not be reached, or its answer was not valid. |
| `identity.groups_refused` | Groups from a provider were rejected **!** | Taking them over would have broken a rule. |

## Organization and records

| Event | What | When |
|---|---|---|
| `tenant.created` | The organization was created |  |
| `tenant.updated` | Settings were changed **!** | With the settings before and after. |
| `tenant.active` | The organization was activated | By the operator of the platform. |
| `tenant.suspended` | The organization was suspended **!** | By the operator of the platform. Nobody can sign in. |
| `tenant.limits` | Limits were changed | How much the organization may use, by the operator of the platform. |
| `tenant.deletion_scheduled` | The organization will be deleted **!** | By the operator of the platform. It is suspended, and everything is erased at the given time. |
| `tenant.kept` | The deletion was cancelled **!** | The organization stays, and is suspended until somebody resumes it. |
| `tenant.deleted` | An organization was deleted **!** | Recorded in the system tenant, with the end of the audit chain that went with it. |
| `tenant.exported` | All data was exported **!** | A file with all data except secrets. |
| `tenant.imported` | The organization was imported **!** | From such a file. |
| `tenant.restored` | A backup was restored **!** | Changes since the backup are undone. |
| `tenant.restore_checked` | A restored backup was processed | Somebody confirmed that access is in order again. |
| `mail_text.changed` | The text of a mail was changed **!** |  |
| `mail_text.removed` | The usual text of a mail is back |  |
| `domain.added` | A host name was added |  |
| `domain.verified` | A host name was verified |  |
| `domain.removed` | A host name was removed **!** | Passkeys that were made there stopped working. |
| `key.rotated` | Signing keys were rotated | The next key signs; the earlier one still verifies. |
| `key.revoked` | A signing key was revoked **!** | Tokens that were signed with it stopped working. |
| `audit.exported` | The audit log was exported **!** |  |
| `audit.shortened` | Old events left the audit log **!** | The setting for how long it is kept removed them. The seal says where it was cut, so that the rest can still be verified. |
| `webhook.created` | A webhook was added **!** |  |
| `webhook.failing` | A webhook does not take its messages **!** | Nothing has reached it for about two days. The administrators were told by email, at most once a week. |
| `webhook.disabled` | A webhook was switched off **!** | Its receiver answered 410, which means that it is gone. |
| `webhook.updated` | A webhook was changed **!** | Its address, events or state. |
| `webhook.secret_rotated` | A webhook got a new secret **!** | Messages are signed with the new one from now on. |
| `webhook.deleted` | A webhook was removed **!** |  |

# Personal data

What Wardreeve keeps about people, why, for how long, and which command answers a request about it. For whoever runs it and has to say so to others.
This describes a program. **It is no legal advice, and using Wardreeve makes nobody compliant with the GDPR or any other law.**

## What is kept

| Data | Why | How long |
|---|---|---|
| Username, names, address, phone number, language, attributes, status | The account | Until it is deleted |
| Password as an Argon2id hash; public keys of passkeys and their names; authenticator secrets, encrypted; recovery codes as hashes | Signing in | Until removed, or with the account |
| Sessions: IP address, browser, time and way of the sign-in | To show people where they are signed in, and to end it | 30 days after the end |
| Remembered browsers: a hash, a name such as "Firefox on Windows", part of the network (/24, or /48 for IPv6) | To notice a sign-in from somewhere new | 400 days after the last use |
| Failed attempts: a hash of the name that was typed, or the account's ID; part of the network | Against guessing | 30 days |
| Identities at other providers, and the day of the last use | To find the account again | Until disconnected, or with the account |
| Roles, groups, requests, delegations, consents, use of permissions | Access, and its review | With the account |
| Audit log: who did what, by ID | To find out what happened | For ever, or `audit.keep_days`, at least 365 |
| Names, addresses, IPs and browsers that belong to audit events | The same; kept apart so that they can go | With the account, or `audit.personal_days` |
| Decision log: who asked for which object, and the answer. Attributes of the question only with `decisions.log_inputs` | To find out why | `decisions.retention_days`, 30 by default |
| Mails and text messages that wait, encrypted | To send them | Emptied once sent, or given up after about two days |
| Messages to webhooks: IDs, no names | To send them again | 30 days |

An attempt to sign in with a name that nobody has is in the audit log with its IP address and without an account, so deleting an account does not remove it; `audit.personal_days` does. The name that was typed is not recorded: people type passwords there.

The server's **log on the console** has the IP address and path of every request. How long that is kept is up to your platform. It has no names, passwords, tokens or query parameters.

## Who else gets something

| Receiver | What | When |
|---|---|---|
| Applications | What the scopes and `claims` of the client say; the person is asked unless the client is marked as trusted | At sign-in |
| Your mail server and text message gateway | Address or number, and the text | When something is sent |
| An identity provider | The address that was typed, as a hint | If the person goes there |
| Webhooks, agents | IDs, roles and attributes that decisions need | Where you set them up |
| A list of leaked passwords | Five characters of a hash | Only with `WARDREEVE_BREACHED_PASSWORDS_URL` |

Nothing goes to the authors of Wardreeve: no statistics, no search for updates, no fonts or scripts from elsewhere.

## In the browser

Cookies, all `HttpOnly`, and none for following people: `flow` (one hour, a sign-in that is under way), `sid` (the session), `dev` (400 days, a browser seen before), `lang`, `mylang`, `uilang` (the language). The console keeps its colours and the width of its menu in `localStorage`, nothing about people and no token.

## When somebody asks

| They want | Do |
|---|---|
| To know what is there; a copy | They do it themselves: account page, *Your data* (`GET /api/v1/me/export`). Without secrets. The names of others are not in it |
| To correct something | The account page, or *People* in the console |
| To be deleted | *People*, *Delete*, or by themselves with `lifecycle.self_delete`. [What happens then](../administration/operations.md#erasing-a-person) |
| To use it elsewhere | The copy is JSON; [SCIM](../integrations/README.md) and `wardreeve export` for whole organizations |
| Not to be processed for a while | Suspend the account: nothing works, nothing is lost |

**Backups** still have what was deleted until you delete them. After a restore, deleted people are back: delete them again. Which ones, the console cannot know; an outside copy of the audit log or a webhook for `user.deleted` does.

## Settings for less

```sh
wardreeve api PATCH /api/v1/tenant '{"settings": {"audit": {"personal_days": 90, "keep_days": 730}, "decisions": {"retention_days": 14}, "lifecycle": {"suspend_inactive_days": 365, "self_delete": true}}}'
```

The defaults keep the audit log for ever, because losing evidence cannot be undone and shortening can wait. **Which time is right, you decide**: it depends on your duties, and on what you told the people.

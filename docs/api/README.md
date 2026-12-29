# API

REST with JSON, one API per tenant, below the tenant's address: `https://id.example.com/t/acme/api/v1/...`. The
complete description is [openapi.json](../openapi.json), which each server also serves at `/api/v1/openapi.json`. It is made from the
table that serves the requests, so the two cannot differ (`TestOpenAPIDocument`). The console uses nothing else.

| Group | Paths | What it covers |
|---|---|---|
| Decisions | `/api/v1/check`, `list-objects`, `list-subjects` | [Below](#asking-for-a-decision) |
| Decisions by a standard | `/access/v1/evaluation`, `evaluations`, `search/...` | AuthZEN 1.0 ([conformance](../security/conformance.md)) |
| Applications | `applications`, `.../relations`, `.../versions`, `.../clients` | Relationships, models and policies, OAuth clients |
| People | `users`, `groups`, `roles`, `assignments` | |
| Governance | `requests`, `reviews`, `sod-rules`, `analysis`, `graph` | |
| Oneself | `me/...` | Sign-in methods, sessions, tokens, requests, delegations |
| Tenant | `tenant`, `domains`, `connections`, `webhooks`, `keys`, `audit`, `export` | |
| Platform | `tenants` | Only in the tenant `system` |
| Directories | `/scim/v2/...` | SCIM 2.0 |

## Who is calling

| Caller | How |
|---|---|
| An application | `Authorization: Bearer` with an access token from `client_credentials`, for the audience of its application, with the scope `authz.check` or `authz.write` |
| A script or another system | An API token `agt_...`, made in the console, with scopes `admin`, `authz.check`, `authz.write`, `scim`, `clients.register` and an end |
| The command line | `wardreeve login` |
| The console | The session cookie and a header that other sites cannot send |

A scope limits a token; what the person or service account may do limits it further. Each operation names the
permission it needs in `x-permission`.

## Rules

- **Errors** are [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problems. Decide by `code`; `detail` is for people. 400
  `invalid`, 401, 403 `forbidden` or `step_up_required` (with `required`), 404 also for what you may not see, 409, 429 with
  `Retry-After`, 503 when no decision or change was made.
- **Unknown fields are refused**, so that a misspelled one cannot pass in silence.
- `PATCH` is a merge patch (RFC 7396): what is absent stays, `null` removes. `PUT` replaces.
- **Lists** return `items`, and `next` if there is more: send it as `after`. `limit` is 50 by default and 500 at most.
- **`X-Authz-Revision`** in the answer to a change can be used as `min_revision` in a check.
- `POST` is not repeated by the libraries. Adding a relationship twice is harmless; creating a user twice fails on the name.
- **`X-Request-Id`** is in every answer: with it, the logs and the audit log are found. If you send one, the log keeps it as `callers_id`.
- **Limits:** 4 MiB per body, 200 questions per check, 1000 relationships per change, 1 to 366 days for an API token.

## Asking for a decision

```http
POST /t/acme/api/v1/check
Authorization: Bearer <access token of the application>

{"requests": [{
  "token": "<access token of the person>",
  "action": "write",
  "resource": {"type": "docs.document", "id": "1", "attributes": {"locked": false}, "parents": [{"type": "docs.folder", "id": "hr"}]},
  "supports": ["mask_fields"]
}]}
```

```json
{"decisions": [{"allowed": false, "result": "deny", "reason": "step_up_required",
  "required": [{"kind": "require_aal", "args": ["2"]}], "revision": "4f74984bcc9d.1.812", "policy_version": 3}]}
```

- **Who:** `token` (the person's access token: brings their session, so sign-in strength and age count), or `principal` (an ID as Wardreeve writes it, in lower case with hyphens; for
  jobs), or `capability` (a delegation token), or `principal` with `on_behalf_of`.
- `resource.attributes` and `context` must fit the model. `parents` names containers that Wardreeve has not been told about.
- `supports` lists the obligations that you carry out.
- `explain: true` adds why; it needs the permission `application:decisions.explain`.
- All questions of one request are answered from the same state.
- The [authorization model](../authorization/README.md) defines every result and reason.

## Webhooks

In the console under *Webhooks*, or `POST /api/v1/webhooks` with `url` and `events`. Every audit event can be sent; a name in
`events` matches the start, so `user.` covers `user.created` and `user.deleted`, and `*` everything.

```json
{"id": "...", "type": "user.created", "at": "2026-12-29T10:00:00Z", "actor": "user:...", "target": "user:...", "outcome": "ok", "data": {}}
```

The signature follows [Standard Webhooks](https://www.standardwebhooks.com/) (`webhook-id`, `webhook-timestamp`,
`webhook-signature`), so its libraries can check it. Check it, refuse timestamps older than five minutes, and ignore an ID that you have seen:
delivery is *at least once*, not in order. Answer 2xx within 10 seconds. Otherwise it is tried 12 times over about two days; 400 and 410 end it
at once. Events hold IDs, no names or addresses.

## SCIM

`/scim/v2` with an API token of the scope `scim`: users and groups, create, replace, patch, delete, filters with `eq`, and paging.
Setting `active` to `false` ends all sessions and tokens in the same transaction. SCIM manages what it created; to change
other people, whoever made the token needs `tenant:users.write` as well. **If you give a role to a group that SCIM manages, you hand
membership in it, and so the role, to the other system.** Bulk, sorting and ETags are not supported, and
`ServiceProviderConfig` says so.

## Compatibility

Within `/v1` fields, endpoints and values of `code` and `reason` are only added: ignore fields that you do not know, and treat unknown
reasons by `allowed`. Removing something needs `/v2`, with at least one release in which both work. The names of schemas in
`openapi.json` are not part of this promise.

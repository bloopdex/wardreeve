# Webhooks

Wardreeve tells a server of yours when something happens: somebody signed in, an account was created, a role was assigned. Every event that the audit log records can be sent. The
[catalog](events.md) names them all; the console shows the same one, from the server.

## Make one

Console: *Webhooks*, *Add webhook*.

1. **Endpoint.** An `https` address of your server. Private networks are refused unless the operator [opened](../security/README.md#outgoing-requests) them.
2. **Events.** Search, choose single ones or a whole category, or everything, also what is added later. *Example message* shows an example of each.
3. **Review.** Then you see the signing secret, once. Put it where your server finds it.

*Send test* sends a message of the type `webhook.test`. Whether it arrived stands under *Deliveries*.

In a script, `events` names event types. A name matches the start, so `user.` brings `user.created`, `user.deleted` and what is added below it later; `*` brings everything:

```sh
wardreeve api POST webhooks '{"url": "https://hooks.example.com/wardreeve", "events": ["role.assigned", "role.unassigned"], "enabled": true}'
```

## What arrives

```json
{"id": "...", "type": "user.created", "at": "2026-12-29T10:00:00Z", "actor": "user:...", "target": "user:...", "outcome": "ok", "data": {}}
```

`actor` is who did it, `target` what it was done to. Events hold IDs and no names or addresses: [`POST /api/v1/names`](README.md) turns IDs into names, for those who may see them.

The signature follows [Standard Webhooks](https://www.standardwebhooks.com/) (`webhook-id`, `webhook-timestamp`, `webhook-signature`), so its libraries can check it.

- **[Check the signature](#check-the-signature)**, and refuse timestamps older than five minutes.
- **Ignore an ID that you have seen.** Delivery is *at least once*, and not in order. A repeated message has the same ID.
- **Answer 2xx within 10 seconds**, and do the work afterwards.

## Check the signature

Since 1.0.0-beta.5 every [client library](../../sdk/README.md) does it: signature, time, and both secrets while [one changes](#a-new-secret). Give it the body as it came: a framework that has parsed it and writes it again changes bytes. In TypeScript:

```ts
app.post('/wardreeve', async c => {
  const event = await webhook(process.env.WEBHOOK_SECRET!, c.req.raw.headers, await c.req.text());    // throws a WebhookError: answer 400
  if (await isNew(event.id)) await later(event);
  return c.body(null, 204);
});
```

An ID that was seen has to be remembered for the days in which a message can be repeated. Without a library: HMAC-SHA256 of `webhook-id`, `.`, `webhook-timestamp`, `.` and the body, with the bytes after `whsec_` (Base64) as key; one of the values in `webhook-signature`, which are separated by spaces, must be `v1,` and
the result in Base64. Compare in constant time.

## When it does not arrive

A message is tried 12 times over about two days, with growing pauses. The answer 400 ends it at once. The answer 410 says that nobody listens there any more, and switches the webhook off. The page of the webhook shows what waits, what was delivered and what was
given up in the last 30 days, with the reason, and sends one again with *Retry now* or *Resend*. 
If a message was given up and nothing has arrived since, those who can change webhooks get a mail, at most once a week, and the event `webhook.failing` is recorded. The webhook stays on. A disabled webhook gets nothing; what happened meanwhile is not sent later.

## A new secret

*New secret* makes one and shows it once. For the time that you choose, up to a week, messages carry a signature of the old secret too. So: make a new one, give it to your server, and nothing is lost.

| In a script | |
|---|---|
| New secret, the old one good for an hour more | `POST webhooks/{id}/secret` with `{"overlap_minutes": 60}` |
| A test message | `POST webhooks/{id}/test` |
| History; `state` is `waiting`, `delivered` or `failed` | `GET webhooks/{id}/deliveries` |
| Send again | `POST deliveries/{id}/retry` |

# The agent

`wardreeve agent` answers an application's authorization questions on the same machine, from a copy of what the decisions need.

**Use it** when the round trip to the server takes too long for you, or when decisions must go on during a short outage of the server.
**Do not use it** when access that was taken away must end everywhere at once, whatever happens: ask the server then. Most applications do
not need it; [measure first](../performance.md).

## What it can and cannot guarantee

| | The server | The agent, connected | The agent, cut off |
|---|---|---|---|
| Age of the data | None: one snapshot of the primary database | Normally under a second. Not guaranteed | Up to `WARDREEVE_AGENT_MAX_AGE`, 60 seconds by default |
| Access was taken away | The next check refuses | The next check after the change has arrived refuses | **Still permitted until the maximum age is reached** |
| Access was given | The next check permits | As soon as the change has arrived | Refused until it is back |
| A person was suspended or deleted | The next check refuses | As soon as the change has arrived | Not noticed until the maximum age |
| A session was ended, but the person may still sign in | Noticed at once | As soon as the change has arrived: tokens of that session go to the server, which refuses them | Not noticed until the maximum age |
| What an application was given was taken back: the person withdrew their consent or has a new password, or a refresh token was used twice | Noticed at once | The same. **Until 1.0.0-beta.5 only when its tokens had run out** | Not noticed until the maximum age |
| A client was switched off, or gave back one access token | Noticed at once | **Not noticed until its access tokens run out**, 5 minutes unless the client was set to more | The same |
| The question demands a certain state (`min_revision`) | Answered from it | If the copy is older, the server answers | Refused as `stale` if the copy is older |
| After the maximum age | – | – | **Refuses everything**, as `stale` |

So:

- **An answer of the agent is never as fresh as one of the server.** Treat its maximum age as the time for which somebody who was
  dismissed may keep their access if the network fails at that moment. Set it as low as you can bear outages.
- Where a change must be visible in the next question, pass the revision that the change returned: `min_revision`. An agent that is behind then
  leaves the question to the server instead of answering from old data.
- Where the end of a session must count at once, whatever happens, ask the server, or use opaque tokens: the agent leaves those to the server.
  An agent of 1.0.0-beta.3 needs a server of at least that version: upgrade the servers first.
- It never turns an error into a permit. It takes a copy only with a valid signature of its tenant, and never an older one than it has. Without a
  copy it asks the server, and refuses if that is away.
- It decides with the same code as the server. `TestReplicaFollows` compares both on random worlds.

## What it does alone

| Question | Who answers |
|---|---|
| `check` for objects of its application, about an ID or a signed access token | The agent |
| `explain`, capability tokens, `on_behalf_of`, opaque and bound tokens, tokens that are not valid, objects of other applications, policies that use approvals, risk or the obligation `audit` | It passes them on to the server. Without the server: refused, `center_unreachable` |
| Everything else in the API, and sign-in | Not the agent. Ask the server |

It reports the decisions that it made alone every five seconds, for the server's decision log. It keeps up to 20,000 while the server is away and drops
the rest; `wardreeve_agent_reports_dropped_total` counts them.

## Set it up

You need a running server and an application with an active policy.

1. A client of its own, with the scopes `authz.check` and `authz.sync` and nothing else:

   ```sh
   wardreeve client create docs "Agent on web-1" --kind agent
   ```

2. Run it beside the application, as a service or sidecar:

   ```sh
   export WARDREEVE_ISSUER=https://id.example.com/t/acme WARDREEVE_AGENT_APPLICATION=docs
   export WARDREEVE_AGENT_CLIENT_ID=... WARDREEVE_AGENT_CLIENT_SECRET_FILE=/run/secrets/agent
   wardreeve agent
   ```

   In Compose, `network_mode: service:docs` puts it beside the application `docs`
   ([example](docker.md#several-services)); in Kubernetes, a second container in the pod does.

3. Give its address to the client library: `Agent` in Go, `agent` in TypeScript and Python, `withAgent` in Java. `check` and
   `checkAll` then ask the agent, everything else goes to the server. Without a library, send `POST /api/v1/check` to it exactly as to the server.
   The libraries send nothing that goes to this machine through a proxy. Node does if you set `NODE_USE_ENV_PROXY`: then set `NO_PROXY=localhost,127.0.0.1` too.

4. Check: `curl http://127.0.0.1:8181/readyz` answers 200, and the console shows it as *current* under *Status*.

It listens on `127.0.0.1:8181`. On any other address it wants `WARDREEVE_AGENT_TOKEN`; then also give it a certificate (`WARDREEVE_AGENT_TLS_CERT` and
`WARDREEVE_AGENT_TLS_KEY`), or the token and the questions cross the network readable. Best keep it on the machine or in the pod.
Every setting: [configuration](configuration.md#agent).

## Looking after it

- `/healthz`: the program runs. `/readyz`: it has a copy that is young enough. `/metrics`: Prometheus.
- Raise an alarm when `wardreeve_agent_copy_age_seconds` exceeds half the maximum age.
- The copy is signed by the server, kept in memory only, and holds the relationships, roles and attributes of the application's people. After a
  restart it needs the server once before it can answer.
- Withdraw its client in the console, and it gets no more copies; the last one ends with its age.
- The copy may be up to 64 MiB. Very large applications should ask the server.

## If it refuses

| Reason | Meaning |
|---|---|
| `stale` | It could not reach the server for the maximum age, or is behind the `min_revision`. Its log says which |
| `center_unreachable` | The question needs the server, and that did not answer |
| 401 or 403 in its log | The client was disabled, its secret was replaced, or it lacks the scope `authz.sync` |

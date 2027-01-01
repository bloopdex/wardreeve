# ADR-033: The end of a session reaches everybody who relied on it

- Status: **Accepted.**
- Date: 2026-12-30

**Context.** A session that was ended took its refresh tokens with it and told the applications. One that ended for lack of use did not: refresh tokens went on for weeks. An agent answered for an access token until it expired, although the session was over.

**Requirements.** Every kind of end has the same effect. What cannot be immediate has a stated limit.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Ask the server for every token | Immediate | It is what an agent is there to avoid |
| Shorter tokens | Simple | Five minutes are already short; one minute multiplies the refreshes |
| A list of ended sessions in the agent's feed; idle sessions end by a job | Uses what is there | The agent keeps up to an hour of ended sessions |

**Evaluation criteria.** How long somebody who was signed out can go on, in each place.

**Evidence.** `TestIdleSession`, `TestAgent`, `TestReplicaFollows`.

**Decision.** The sessions that ended within the life of an access token are part of the signed copy that agents hold and of its changes. Tokens of such a session go to the server, which refuses them. A job ends idle sessions within a minute of their time, with the same effect as signing out: refresh tokens end, applications are told. Using a refresh token counts as using the session.

How long something can go on, exactly:

| Who checks | After a session was ended or a person suspended |
|---|---|
| Wardreeve: `check`, introspection, its own API | Refused in the next request |
| An agent that is connected | Refused when the change has arrived, normally under a second |
| An agent that is cut off | At most `WARDREEVE_AGENT_MAX_AGE`, 60 seconds by default |
| An application that only verifies the signature of the token | Until the token expires, 5 minutes by default. It hears of the end by back-channel logout, if it registered an address |

**Consequences.** Offline access (`offline_access`) is not tied to the session's idle time, as before.

**Compatibility.** An agent of beta.3 needs a server of beta.3: servers first.

**Security.** A signed token remains valid for whoever only verifies its signature. That is said wherever tokens are explained, and is why their life is short.

**Later (after 1.0.0-beta.5).** Agents also learn when what an application was given is taken back while the session goes on: a withdrawn consent, a refresh token that was used twice, a new password. Ending a session from a list takes its offline access along.

**Reconsider when** an application needs immediate ends without asking the server.

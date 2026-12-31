-- This one is last: sign-ins wait while it builds its indexes, and must not wait for those of the others too.
-- Everything done by somebody and everything done to them, found without reading the whole log. Plain columns and not a
-- shorter hash of them: behind row level security PostgreSQL uses an index only for functions that are leakproof.
CREATE INDEX ON audit_events (tenant_id, target, id);
-- Most events are about the one who acts, such as sign-ins. The index above finds them, so this one leaves them out.
CREATE INDEX ON audit_events (tenant_id, actor, id) WHERE actor <> target;
-- What the overview asks for each time it is opened, and what almost never happens.
CREATE INDEX ON audit_events (tenant_id, at) WHERE type = 'credential.passkey_clone_warning';

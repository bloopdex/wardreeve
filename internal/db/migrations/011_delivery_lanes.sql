-- What waits for one receiver, without passing by what waits for all others.
CREATE INDEX ON outbox (tenant_id, kind, target, next_at) WHERE done_at IS NULL;

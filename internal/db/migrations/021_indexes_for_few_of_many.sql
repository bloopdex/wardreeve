-- Roles are a few of very many relationships. Every change of a role looks for the owners, and holds the tenant meanwhile.
CREATE INDEX tuples_roles ON tuples (tenant_id, relation) WHERE starts_with(relation, 'role.');
-- What could not be delivered is little of what was sent in 30 days.
CREATE INDEX outbox_trouble ON outbox (tenant_id, done_at) WHERE error <> '';

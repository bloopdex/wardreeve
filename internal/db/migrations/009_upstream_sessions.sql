-- The session at the identity provider that somebody came from, by the name it has there: the provider
-- says it when that session ends (OpenID Connect Back-Channel Logout).
ALTER TABLE sessions ADD COLUMN upstream text;
CREATE INDEX ON sessions (tenant_id, connection_id, upstream) WHERE upstream IS NOT NULL;

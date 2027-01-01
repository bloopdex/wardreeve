-- Which tokens somebody has is asked for each person when unused accounts are looked for, and when an account is
-- deleted. Who agreed to a client is asked when clients that describe themselves are tidied away.
CREATE INDEX ON api_tokens (tenant_id, user_id);
CREATE INDEX ON consents (tenant_id, client_id);

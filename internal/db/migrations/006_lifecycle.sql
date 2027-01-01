-- An account can have an end, such as that of a contract. Every reader checks it; a job then suspends the account.
ALTER TABLE users ADD COLUMN valid_until timestamptz,
  ADD COLUMN warned_at timestamptz;      -- when its owner was told that it will be suspended for not being used
CREATE INDEX users_ending ON users (tenant_id, valid_until) WHERE valid_until IS NOT NULL;

-- A tenant is deleted in two steps: first it stops and gets a date, and only after that date it can go.
-- The database itself refuses anything else, whatever the program does.
ALTER TABLE tenants ADD COLUMN delete_at timestamptz,
  ADD CONSTRAINT tenants_delete_stopped CHECK (delete_at IS NULL OR status = 'suspended' AND slug <> 'system');
GRANT DELETE ON tenants TO wardreeve_runtime;
CREATE POLICY due ON tenants AS RESTRICTIVE FOR DELETE USING (delete_at <= now());

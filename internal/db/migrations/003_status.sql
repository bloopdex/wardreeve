-- What operators want to see in one place: the agents beside applications, and when the background
-- work and the last backup were done.
CREATE TABLE agents (
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  client_id  text NOT NULL,
  instance   text NOT NULL,             -- chosen by the agent when it starts
  version    text NOT NULL,
  revision   text NOT NULL,             -- of the copy it held when it last asked
  started_at timestamptz NOT NULL DEFAULT now(),
  seen_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, client_id, instance),
  FOREIGN KEY (tenant_id, client_id) REFERENCES clients(tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE marks (
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name      text NOT NULL,              -- jobs, backup
  at        timestamptz NOT NULL DEFAULT now(),
  data      jsonb NOT NULL DEFAULT '{}',
  PRIMARY KEY (tenant_id, name)
);
DROP INDEX decision_log_at_idx; -- every question names the tenant
CREATE INDEX ON decision_log (tenant_id, at);
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['agents', 'marks'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (tenant_id = app_tenant()) WITH CHECK (tenant_id = app_tenant())', t);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO wardreeve_runtime', t);
  END LOOP;
END $$;

-- What applications call their objects, so that people see "Q3 plan" and not an ID.
CREATE TABLE object_names (
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  object_type text NOT NULL,             -- app.type
  object_id   text NOT NULL,
  name        text NOT NULL CHECK (name <> '' AND length(name) <= 200),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, object_type, object_id)
);
ALTER TABLE object_names ENABLE ROW LEVEL SECURITY;
ALTER TABLE object_names FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON object_names USING (tenant_id = app_tenant()) WITH CHECK (tenant_id = app_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON object_names TO wardreeve_runtime;
-- The history of one webhook.
CREATE INDEX outbox_target ON outbox (tenant_id, target, id) WHERE kind = 'webhook';

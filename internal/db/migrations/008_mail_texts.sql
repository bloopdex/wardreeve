-- What an organization writes in its mails instead of the text that comes with Wardreeve.
CREATE TABLE mail_texts (
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name        text NOT NULL,             -- of the text, such as invite
  subject     text NOT NULL,
  body        text NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, name)
);
ALTER TABLE mail_texts ENABLE ROW LEVEL SECURITY;
ALTER TABLE mail_texts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mail_texts USING (tenant_id = app_tenant()) WITH CHECK (tenant_id = app_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON mail_texts TO wardreeve_runtime;

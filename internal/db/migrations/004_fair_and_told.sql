-- What a platform's operator allows one tenant, so that it cannot take everything from the others.
ALTER TABLE tenants ADD COLUMN limits jsonb NOT NULL DEFAULT '{}';

-- A tenant's logo is kept here and served from its own address, so that no other server sees who signs in.
CREATE TABLE logos (
  tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  hash      text NOT NULL,
  type      text NOT NULL CHECK (type IN ('image/png', 'image/jpeg')),
  data      bytea NOT NULL CHECK (length(data) <= 262144)
);
ALTER TABLE logos ENABLE ROW LEVEL SECURITY;
ALTER TABLE logos FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON logos USING (tenant_id = app_tenant()) WITH CHECK (tenant_id = app_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON logos TO wardreeve_runtime;

-- Everybody who changed a draft, not only the last one: none of them may approve it.
ALTER TABLE policy_versions ADD COLUMN editors text[] NOT NULL DEFAULT '{}';
CREATE OR REPLACE FUNCTION policy_versions_frozen() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.state <> 'draft' AND (NEW.model, NEW.policies, NEW.scenarios, NEW.created_by, NEW.editors) IS DISTINCT FROM
                              (OLD.model, OLD.policies, OLD.scenarios, OLD.created_by, OLD.editors) THEN
    RAISE EXCEPTION 'policy version % is frozen', OLD.version USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF OLD.state = 'published' AND NEW.state <> 'published' THEN
    RAISE EXCEPTION 'policy version % is published', OLD.version USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END $$;

-- The job that ends sessions looks for those that nobody has ended.
CREATE INDEX sessions_running ON sessions (tenant_id, last_seen_at) WHERE revoked_at IS NULL;

DO $$
DECLARE t uuid;
BEGIN
  PERFORM set_config('app.platform', 'on', true);
  FOR t IN SELECT id FROM tenants LOOP
    PERFORM set_config('app.tenant', t::text, true);
    -- The address of a logo is no longer loaded; it has to be uploaded once.
    UPDATE tenants SET settings = settings #- '{branding,logo_url}' WHERE id = t AND settings #> '{branding,logo_url}' IS NOT NULL;
    -- Use of an application counts as use of the session from now on. Without this, everybody who has only used
    -- applications for the idle time would be signed out of them by the upgrade. Where a client keeps its refresh
    -- token, nobody wrote down when it was last used: those get the benefit of the doubt once.
    UPDATE sessions s SET last_seen_at = g.at
      FROM (SELECT g.session_id, max(CASE WHEN c.settings->>'keep_refresh' = 'true' AND r.consumed_at IS NULL AND r.expires_at > now() THEN now() ELSE r.created_at END) AS at
            FROM grants g JOIN refresh_tokens r ON r.tenant_id = g.tenant_id AND r.grant_id = g.id JOIN clients c ON c.tenant_id = g.tenant_id AND c.id = g.client_id
            WHERE g.tenant_id = t AND NOT g.offline AND g.revoked_at IS NULL GROUP BY 1) g
      WHERE s.tenant_id = t AND s.id = g.session_id AND s.revoked_at IS NULL AND s.last_seen_at < g.at;
    -- Those that were over already stay silent: nobody needs a message now about last month.
    UPDATE sessions SET revoked_at = now() WHERE tenant_id = t AND revoked_at IS NULL
      AND (expires_at <= now() OR last_seen_at <= now() - make_interval(secs => idle_seconds));
    -- Changing attributes is a permission of its own. Who could do it keeps it until somebody decides otherwise.
    UPDATE roles SET permissions = array_append(permissions, 'tenant:users.attributes') WHERE tenant_id = t AND 'tenant:users.write' = ANY(permissions);
    UPDATE roles SET effective = array_append(effective, 'tenant:users.attributes') WHERE tenant_id = t AND 'tenant:users.write' = ANY(effective);
  END LOOP;
  PERFORM set_config('app.platform', '', true);
  PERFORM set_config('app.tenant', '', true);
END $$;

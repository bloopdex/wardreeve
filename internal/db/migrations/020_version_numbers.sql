-- The highest number a version of this application ever had. A number that was given up is not given again: an approval
-- names the version by it. One tenant after the other, because the owner of the tables may see only one at a time.
ALTER TABLE applications ADD COLUMN last_version int NOT NULL DEFAULT 0;
DO $$
DECLARE t uuid;
BEGIN
  PERFORM set_config('app.platform', 'on', true);
  FOR t IN SELECT id FROM tenants LOOP
    PERFORM set_config('app.tenant', t::text, true);
    UPDATE applications a SET last_version = (SELECT max(version) FROM policy_versions v WHERE v.tenant_id = a.tenant_id AND v.app_id = a.id)
      WHERE tenant_id = t AND EXISTS (SELECT 1 FROM policy_versions v WHERE v.tenant_id = a.tenant_id AND v.app_id = a.id);
  END LOOP;
  PERFORM set_config('app.platform', '', true);
  PERFORM set_config('app.tenant', '', true);
END $$;

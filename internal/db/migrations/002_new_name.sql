-- Version 1.0.0-beta.1 had another name, and so had the role that the server works under. The new role,
-- made by Migrate, gets the same rights. The old one keeps them, so that servers of the old version go on
-- until they are replaced; afterwards: DROP OWNED BY aegis_runtime.
DO $$
DECLARE g record;
BEGIN
  FOR g IN SELECT c.relname, a.privilege_type FROM pg_class c, aclexplode(c.relacl) a JOIN pg_roles r ON r.oid = a.grantee
           WHERE r.rolname = 'aegis_runtime' AND c.relnamespace = 'public'::regnamespace LOOP
    EXECUTE format('GRANT %s ON %I TO wardreeve_runtime', g.privilege_type, g.relname);
  END LOOP;
  FOR g IN SELECT c.relname, t.attname, a.privilege_type FROM pg_class c JOIN pg_attribute t ON t.attrelid = c.oid, aclexplode(t.attacl) a JOIN pg_roles r ON r.oid = a.grantee
           WHERE r.rolname = 'aegis_runtime' AND c.relnamespace = 'public'::regnamespace LOOP
    EXECUTE format('GRANT %s (%I) ON %I TO wardreeve_runtime', g.privilege_type, g.attname, g.relname);
  END LOOP;
END $$;

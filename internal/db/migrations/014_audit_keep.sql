-- A tenant can say for how long its audit log is kept, never less than a year. The database itself refuses to delete
-- anything younger, or anything at all of a tenant that has not said so, whatever the program does.
GRANT DELETE ON audit_events, audit_seals TO wardreeve_runtime;
CREATE FUNCTION audit_kept_since() RETURNS timestamptz LANGUAGE sql STABLE AS $$
  SELECT now() - make_interval(days => greatest((settings->'audit'->>'keep_days')::int, 365)) FROM tenants
  WHERE id = app_tenant() AND (settings->'audit'->>'keep_days')::int > 0
$$;
CREATE POLICY old ON audit_events AS RESTRICTIVE FOR DELETE USING (at < (SELECT audit_kept_since()));
CREATE POLICY old ON audit_seals AS RESTRICTIVE FOR DELETE USING (at < (SELECT audit_kept_since()));

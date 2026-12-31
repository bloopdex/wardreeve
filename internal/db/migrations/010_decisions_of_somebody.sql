-- What was decided about one person, to show it and to erase it with them. Without this, deleting somebody read the whole
-- log while every other change of the tenant waited.
CREATE INDEX ON decision_log (tenant_id, principal, id);

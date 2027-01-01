-- The highest number a version of this application ever had. A number that was given up is not given again: an approval
-- names the version by it.
ALTER TABLE applications ADD COLUMN last_version int NOT NULL DEFAULT 0;
UPDATE applications a SET last_version = (SELECT coalesce(max(version), 0) FROM policy_versions v WHERE v.tenant_id = a.tenant_id AND v.app_id = a.id);

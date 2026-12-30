DROP INDEX IF EXISTS uq_projects_active_repository_branch;
ALTER TABLE projects DROP COLUMN IF EXISTS legacy_duplicate;

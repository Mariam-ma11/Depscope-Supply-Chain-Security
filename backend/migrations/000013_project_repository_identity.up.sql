-- Preserve historical project IDs, scan ownership, and verified report provenance.
-- Keep the oldest identity active and mark only pre-existing duplicates as history.
ALTER TABLE projects ADD COLUMN legacy_duplicate boolean NOT NULL DEFAULT false;
WITH ranked AS (
    SELECT id, row_number() OVER (
        PARTITION BY owner_id, regexp_replace(lower(repository_url), '[.]git$', ''), default_branch
        ORDER BY created_at ASC, id ASC
    ) AS duplicate_rank
    FROM projects
)
UPDATE projects SET legacy_duplicate = true FROM ranked
WHERE projects.id = ranked.id AND ranked.duplicate_rank > 1;
-- Unique within each owner. Branch names remain case-sensitive; GitHub URL case and
-- the optional .git suffix cannot bypass this invariant. ZIP digest rows also qualify.
CREATE UNIQUE INDEX uq_projects_active_repository_branch
    ON projects (owner_id, regexp_replace(lower(repository_url), '[.]git$', ''), default_branch)
    WHERE NOT legacy_duplicate;

-- Refuse destructive rollback while ZIP scan history exists.
DO $$ BEGIN IF EXISTS (SELECT 1 FROM phase5_jobs WHERE source_kind='zip') THEN
 RAISE EXCEPTION 'ZIP scan history exists; refusing destructive downgrade'; END IF; END $$;
DROP TABLE phase5_zip_inputs;
ALTER TABLE phase5_jobs DROP CONSTRAINT phase5_source_identity,
 DROP COLUMN archive_verified, DROP COLUMN archive_sha256, DROP COLUMN source_kind;

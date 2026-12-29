-- Never silently erase phase 5 scan history. Refuse rollback if data exists.
DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM phase5_jobs) OR EXISTS (SELECT 1 FROM phase5_credentials) OR EXISTS(SELECT 1 FROM scans WHERE execution_mode='isolated') THEN
 RAISE EXCEPTION 'Phase 5 contains data; export and explicitly migrate it before rollback';
 END IF;
END $$;
DROP TABLE phase5_jobs;
DROP TABLE phase5_credentials;
ALTER TABLE scans DROP CONSTRAINT chk_scans_execution_mode;
ALTER TABLE scans ADD CONSTRAINT chk_scans_execution_mode CHECK (execution_mode IN ('none','mock','real'));

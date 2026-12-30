ALTER TABLE phase5_jobs ADD COLUMN source_kind text NOT NULL DEFAULT 'github',
 ADD COLUMN archive_sha256 text,
 ADD COLUMN archive_verified boolean NOT NULL DEFAULT false;
ALTER TABLE phase5_jobs ADD CONSTRAINT phase5_source_identity CHECK (
 (source_kind='github' AND archive_sha256 IS NULL AND NOT archive_verified) OR
 (source_kind='zip' AND archive_sha256 IS NOT NULL AND archive_sha256 ~ '^[a-f0-9]{64}$'
 AND repository_url='zip://sha256/' || archive_sha256 AND branch='zip'
 AND requested_commit IS NULL AND resolved_commit IS NULL AND retry_of IS NULL));
CREATE TABLE phase5_zip_inputs (
 scan_id uuid PRIMARY KEY REFERENCES phase5_jobs(scan_id) ON DELETE CASCADE,
 payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 8388608)
);

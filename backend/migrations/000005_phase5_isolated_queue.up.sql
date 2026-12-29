-- Forward-only data-preserving extension of the original scans/users schema.
ALTER TABLE scans DROP CONSTRAINT chk_scans_execution_mode;
ALTER TABLE scans ADD CONSTRAINT chk_scans_execution_mode CHECK (execution_mode IN ('none','mock','real','isolated'));
CREATE TABLE phase5_credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    digest BYTEA NOT NULL UNIQUE CHECK (octet_length(digest)=32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '7 days')
);
CREATE INDEX phase5_credentials_owner ON phase5_credentials(user_id);
CREATE TABLE phase5_jobs (
    scan_id UUID PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    request_id UUID NOT NULL,
    repository_url TEXT NOT NULL CHECK (length(repository_url) BETWEEN 1 AND 300),
    branch VARCHAR(200) NOT NULL,
    requested_commit VARCHAR(40),
    resolved_commit VARCHAR(40),
    status VARCHAR(16) NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','completed','partial','failed','cancelled')),
    lease_id UUID,
    lease_until TIMESTAMPTZ,
    cancel_requested_at TIMESTAMPTZ,
    retry_of UUID REFERENCES phase5_jobs(scan_id),
    error_code VARCHAR(80),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(owner_id,request_id),
    CHECK (requested_commit IS NULL OR requested_commit ~ '^[a-f0-9]{40}$'),
    CHECK (resolved_commit IS NULL OR resolved_commit ~ '^[a-f0-9]{40}$'),
    CHECK ((status='running') = (lease_id IS NOT NULL AND lease_until IS NOT NULL))
);
CREATE INDEX phase5_jobs_queue ON phase5_jobs(status,created_at,scan_id);
CREATE INDEX phase5_jobs_owner ON phase5_jobs(owner_id,status);

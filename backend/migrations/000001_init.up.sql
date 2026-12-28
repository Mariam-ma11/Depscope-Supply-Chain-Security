CREATE TABLE projects (
    id UUID PRIMARY KEY,
    name VARCHAR(200) NOT NULL CHECK (length(trim(name)) > 0),
    source VARCHAR(10) NOT NULL CHECK (source IN ('github','zip')),
    repository_url TEXT NOT NULL DEFAULT '',
    default_branch VARCHAR(255) NOT NULL DEFAULT '',
    image_reference TEXT NOT NULL DEFAULT '',
    sample VARCHAR(60) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (source <> 'github' OR repository_url <> '')
);
CREATE UNIQUE INDEX uq_projects_repository ON projects (lower(repository_url)) WHERE repository_url <> '';
CREATE UNIQUE INDEX uq_projects_sample ON projects (sample) WHERE sample <> '';

CREATE TABLE scans (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    trigger VARCHAR(20) NOT NULL CHECK (trigger IN ('manual','push','pull_request')),
    ref TEXT NOT NULL DEFAULT '',
    commit_sha VARCHAR(64) NOT NULL DEFAULT '',
    pull_request_number INTEGER,
    status VARCHAR(12) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','completed','partial','failed')),
    error_message TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    CHECK (finished_at IS NULL OR started_at IS NULL OR finished_at >= started_at)
);
CREATE INDEX idx_scans_project ON scans (project_id, created_at DESC);

CREATE TABLE scan_tasks (
    id UUID PRIMARY KEY,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    scanner VARCHAR(20) NOT NULL CHECK (scanner IN ('osv-scanner','syft','gitleaks','trivy')),
    scanner_version VARCHAR(40) NOT NULL DEFAULT '',
    integrity_verified BOOLEAN NOT NULL DEFAULT FALSE,
    status VARCHAR(12) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','completed','failed','skipped')),
    error_message TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    raw_count INTEGER NOT NULL DEFAULT 0,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    UNIQUE (scan_id, scanner)
);

CREATE TABLE components (
    id UUID PRIMARY KEY,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    ecosystem VARCHAR(40) NOT NULL DEFAULT '',
    purl TEXT NOT NULL DEFAULT '',
    is_direct BOOLEAN,
    dependency_path JSONB NOT NULL DEFAULT '[]',
    UNIQUE (scan_id, ecosystem, name, version)
);

CREATE TABLE findings (
    id UUID PRIMARY KEY,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    task_id UUID NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
    component_id UUID REFERENCES components(id) ON DELETE SET NULL,
    fingerprint CHAR(64) NOT NULL,
    category VARCHAR(20) NOT NULL CHECK (category IN ('vulnerability','malicious','lookalike','secret','container','misconfiguration')),
    severity VARCHAR(10) NOT NULL CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN')),
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    advisory_id TEXT NOT NULL DEFAULT '',
    aliases JSONB NOT NULL DEFAULT '[]',
    package_name TEXT NOT NULL DEFAULT '',
    installed_version TEXT NOT NULL DEFAULT '',
    ecosystem VARCHAR(40) NOT NULL DEFAULT '',
    fixed_version TEXT NOT NULL DEFAULT '',
    known_exploited BOOLEAN NOT NULL DEFAULT FALSE,
    epss_score DOUBLE PRECISION,
    cvss_score DOUBLE PRECISION,
    file_path TEXT NOT NULL DEFAULT '',
    line_number INTEGER,
    evidence_redacted TEXT NOT NULL DEFAULT '',
    reference_url TEXT NOT NULL DEFAULT '',
    group_key TEXT NOT NULL DEFAULT '',
    fix_first_rank INTEGER NOT NULL DEFAULT 0,
    rank_reason TEXT NOT NULL DEFAULT '',
    UNIQUE (scan_id, fingerprint)
);
CREATE INDEX idx_findings_rank ON findings (scan_id, fix_first_rank);

CREATE TABLE package_flags (
    id UUID PRIMARY KEY,
    component_id UUID NOT NULL REFERENCES components(id) ON DELETE CASCADE,
    kind VARCHAR(20) NOT NULL CHECK (kind IN ('malicious','needs_review')),
    advisory_id TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL
);

CREATE TABLE sbom_documents (
    id UUID PRIMARY KEY,
    scan_id UUID NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    format VARCHAR(20) NOT NULL DEFAULT 'cyclonedx-json' CHECK (format = 'cyclonedx-json'),
    sha256 CHAR(64) NOT NULL,
    content BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE risk_summaries (
    scan_id UUID PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    level VARCHAR(10) NOT NULL,
    totals_by_severity JSONB NOT NULL,
    totals_by_category JSONB NOT NULL,
    ranking_mode VARCHAR(20) NOT NULL,
    ranking_note TEXT NOT NULL DEFAULT '',
    ranking_data_date VARCHAR(40) NOT NULL DEFAULT '',
    passed BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE webhook_events (
    delivery_id VARCHAR(100) PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    event_type VARCHAR(30) NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);


CREATE TABLE threat_intel_metadata (
 source text PRIMARY KEY CHECK (source IN ('kev','epss')),
 data_date date NOT NULL,
 version text NOT NULL,
 synced_at timestamptz NOT NULL DEFAULT now(),
 payload jsonb NOT NULL
);
ALTER TABLE scan_tasks ADD COLUMN tool_name text,
 ADD COLUMN tool_version text, ADD COLUMN duration_ms bigint CHECK (duration_ms >= 0),
 ADD COLUMN execution_status text CHECK (execution_status IN ('finished','not_run','failed','partial')),
 ADD COLUMN status_reason text;
CREATE TABLE scan_dependency_paths (
 scan_id uuid PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
 payload jsonb NOT NULL
);
CREATE TABLE scan_supply_chain_reports (
 scan_id uuid PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
 payload jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);

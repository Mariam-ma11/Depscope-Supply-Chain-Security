CREATE TABLE container_analysis_reports (
 scan_id UUID PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
 payload JSONB NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

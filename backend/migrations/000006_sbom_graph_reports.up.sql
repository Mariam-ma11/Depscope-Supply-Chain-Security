-- Owner scope is inherited from scans -> projects. No raw BOM or file path.
CREATE TABLE sbom_graph_reports (
 scan_id UUID PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
 source_sha256 CHAR(64) NOT NULL,
 payload JSONB NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

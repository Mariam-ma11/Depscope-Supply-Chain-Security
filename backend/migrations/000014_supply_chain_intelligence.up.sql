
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
-- Typed reporting views over the immutable scan projection. No duplicate mutable
-- enrichment columns on the original scanner records.
CREATE VIEW scan_remediation_actions AS
SELECT r.scan_id, a->>'id' AS remediation_action_id,
       a->>'ecosystem' AS ecosystem, a->>'package_name' AS package_name,
       a->>'fixed_version' AS fixed_version, a->>'priority_tier' AS priority_tier,
       (a->>'findings_count')::integer AS findings_count, a AS payload
FROM scan_supply_chain_reports r CROSS JOIN LATERAL jsonb_array_elements(r.payload->'actions') a;
CREATE VIEW scan_finding_intelligence AS
SELECT a.scan_id, a.remediation_action_id, f->>'id' AS finding_evidence_id,
       (f->>'is_cisa_kev')::boolean AS is_cisa_kev,
       (f->>'epss_score')::double precision AS epss_score,
       (f->>'epss_percentile')::double precision AS epss_percentile,
       (f->>'cvss_score')::double precision AS cvss_score,
       f->'dependency_path' AS dependency_path_json,
       (f->>'dev_only')::boolean AS is_dev_dependency, f AS payload
FROM scan_remediation_actions a CROSS JOIN LATERAL jsonb_array_elements(a.payload->'technical_details') f;
CREATE VIEW scan_component_intelligence AS
SELECT r.scan_id, c->>'id' AS component_id, c->'dependency_path' AS dependency_path_json,
       (c->>'dev_only')::boolean AS is_dev_dependency, c->>'relationship' AS relationship,
       (c->>'findings_count')::integer AS findings_count
FROM scan_supply_chain_reports r CROSS JOIN LATERAL jsonb_array_elements(r.payload->'components') c;

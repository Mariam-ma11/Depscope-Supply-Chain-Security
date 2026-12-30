DROP VIEW scan_component_intelligence;
DROP VIEW scan_finding_intelligence;
DROP VIEW scan_remediation_actions;

DROP TABLE scan_supply_chain_reports;
DROP TABLE scan_dependency_paths;
ALTER TABLE scan_tasks DROP COLUMN status_reason, DROP COLUMN execution_status,
 DROP COLUMN duration_ms, DROP COLUMN tool_version, DROP COLUMN tool_name;
DROP TABLE threat_intel_metadata;

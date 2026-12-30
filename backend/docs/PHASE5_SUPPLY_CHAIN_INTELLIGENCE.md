# Supply-chain intelligence candidate
Migration 000014 adds PostgreSQL threat intelligence cache, execution columns, dependency paths and a bounded scan projection. JSONB stores enriched findings and remediation action IDs without mutating original scanner rows. Existing reports remain intact. The dedicated worker seeds from the verified feed, downloads public KEV/EPSS on startup and every 12 hours, validates size, dates and rows, and retains last-good data. No project data is sent. Report snapshots are created following terminal scan persistence; historical scans and projection failures use a labeled report-time projection.
 
Paths: BFS over reported CycloneDX edges; npm lock v2/v3 resolved packages and dev flags; concrete direct go.mod and pom.xml requirements. Unknown paths, Maven property interpolation, npm peers/workspace links, or missing graph relationships are not guessed. Dev-only is scoped to evidence, not runtime reachability. CVSS v3 base vector fallback; unsupported vectors remain unassessed. Trivy image CVSS v3 reported values retained when available.
 
Priority: exact OSV MAL package-version match, KEV, critical/high EPSS (>=0.10), high or unassessed severity, lower priority and development evidence. Fix endpoints are candidates, not guarantees. Commands are displayed, never executed. Secret findings and heuristics remain in their separate existing modules. Raw finding severity distribution and grouped action counts are separate denominators.
 
GET /api/v1/scans/:scan_id/actions?page=1&limit=20
GET /api/v1/scans/:scan_id/components?with_findings=true&page=1&limit=20
GET /api/v1/scans/:scan_id/report-summary
 
Routes use existing owner authorization, terminal scans only. Version probe uses the same immutable isolated scanner image with empty source; failed probes are null. Duration includes supplemental history/image checks. No approved image means static scan partial and image CVEs not scanned.
 
Acceptance requires migrated PostgreSQL, Go race tests, frontend builds/browser tests, and real scanner closeout. Back up DB and migrate before upgrading API and worker. Do not promote without passing CI.

Typed SQL views scan_remediation_actions, scan_finding_intelligence and scan_component_intelligence expose relational reporting fields over the immutable projection. Apply owner-scoped API authorization; do not expose database views directly to clients.

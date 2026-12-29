# M3 Phase 5 — verified graph and SBOM explorer

T01: isolated Syft CycloneDX artifact (source digest, original bytes private);
persist normalized graph and license labels in a new owner-scoped PostgreSQL
table, atomically with the existing inventory. Opaque IDs preserve distinct
BOM references; PURL qualifiers/subpaths, raw paths, properties and original
document bytes are withheld. Maximum 30,001 nodes, 100,000 edges and 8 MiB
normalized projection. Over-limit or corrupt graph fails the SBOM persistence
transaction; it is not represented as a clean graph.

T02: only edges actually reported by Syft or existing explicit Go manifest
enrichment. Select root or component, cycle-safe BFS, direct/transitive
labels and shortest reported path, incoming/outgoing neighbors. No complete
graph, package resolution, executable reachability or attack exploitability
claim. Unlinked nodes stay unknown.

T03: same-scan M2 report matched by exact base PURL ecosystem/package/version
(with Go v-prefix, PyPI and NuGet canonicalization). Duplicate instances are
preserved; candidate coordinate match, not evidence that code is reachable.
No finding or graph edge invented.

T04: preserve old inventory and add graph explorer, search, matched-only
filter, same-project snapshot comparison (base-PURL occurrence counts) and
normalized CycloneDX 1.6, SPDX 2.3, XLSX and graph JSON exports. Original
CycloneDX is never delivered through this API; generated files use no
license conclusions, no formula cells, and are not signed original documents.

T05: unit bounds, malformed graph, cycles, duplicate refs/PURLs, 10k nodes,
ownership and source digest reconciliation, actual isolated multi-language
Syft fixture, two independent real repository scans, browser search,
comparison and export, and official JSON-schema check of actual browser
CycloneDX/SPDX exports. Old-version prior tests remain in M3 CI.
Older scans without a stored graph require a new isolated scan. No migration
or deployment on user Mac or hosted service occurs automatically.

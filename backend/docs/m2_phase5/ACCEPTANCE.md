# M2 Phase 5 — dependency scanner and remediation

T01: expand the operator-built OSV snapshot image to npm, Go, PyPI, Maven,
NuGet, RubyGems, crates.io and Packagist. OSV runs with network disabled,
read-only source, no build/install, and trusted configuration. This does not
resolve unpinned ranges, guarantee transitive extraction, or execute code.
Each reported ecosystem/manifest type comes from the actual detector result;
absence is not coverage. All isolated dependency tasks remain partial.

T02: normalize exact package coordinates from OSV JSON; collapse same primary
advisory within ecosystem/name/version; keep unknown severity when no matched
package-specific evidence. Embedded OSV advisory data works offline.
Optional worker-only DEPSCOPE_PHASE5_ADVISORY_MODE=online refreshes public
advisory IDs via the existing pinned HTTPS API, up to 50 IDs/25 seconds,
falling back to embedded metadata. It does not send package names, source
paths, tokens or project code. It is not a full online discovery scan.
Refreshed text cannot silently erase a detector match or override offline
affected-version evidence. Snapshot hashes are printed when building the
image; operators must rebuild and approve the immutable image periodically.

T03: display reason, observed package version, ecosystem, known manifest type
(not arbitrary paths), matching npm/Go direct/transitive evidence, advisory reference, priority, package-specific fixed
endpoints and manual verification guidance. Fixed endpoints are candidates,
not verified upgrades or proof of reachability. Unknown stays unknown.
No dependency changes/installations or remediation commands are run.

T04: existing owner-scoped dependency-analysis endpoint, committed atomically
with normalized findings; existing dashboard adds a searchable remediation
panel, per-scan dependency JSON and Excel XLSX (inline text, no formulas).
Full JSON includes the normalized remediation details. Existing PDF shows
reported fixed version only when unambiguous, not the complete remediation
detail. All exports remain local to the browser, even if filters are active.

T05: real pinned OSV executable, real PostgreSQL and isolated worker, real
repository, browser download and owner scope, fixture tests across 8
ecosystems. npm, Go, PyPI are strict detection gates; other fixture misses
must be reported explicitly as unverified, not assumed supported. Online
advisory refresh requires separate real HTTPS acceptance. No production
deployment or Mac portal upgrade claimed.

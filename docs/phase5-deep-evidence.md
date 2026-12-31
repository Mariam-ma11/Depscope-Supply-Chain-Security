# Phase 5 — deep evidence
Candidate extension; no change to the stable deployment. No package managers or repository code are executed by the isolated worker.

## Dependency evidence
In addition to supported lockfiles and SBOM graph relationships, upload bounded regular metadata files alongside the manifests:
- `go-mod-graph.txt`: output of `go mod graph` generated on trusted infrastructure, beside its `go.mod`. Only explicit direct requirements anchor root edges; exact module versions are preserved.
- `maven-dependency-tree.json`: Maven dependency plugin JSON tree produced on trusted infrastructure.
- `pip-inspect.json`: pip inspect JSON from a trusted, already-resolved environment. Only unconditional bare requirements or exact pins are linked; requested roots are not necessarily runtime roots.

These exports are supplied evidence, not authenticated provenance. Missing/ambiguous graph edges and dev/runtime scope stay unassessed. Do not execute build plugins or resolve untrusted packages in the scan sandbox.

## MAL coverage
Exact version matches in eight OSV ecosystem feeds (npm, PyPI, Go, Maven, NuGet, RubyGems, crates.io, Packagist). Withdrawn advisories, range-only evidence, and unsupported coordinates are not converted into exact matches. Refresh the verified catalog before relying on newly supported ecosystems; missing matches do not establish safety.

## What-if
Create a reviewed lockfile update externally and scan it using the same isolated workflow. Use the new action comparison control with the candidate scan UUID. It checks that the exact proposed coordinate was reported by OSV; matching advisory IDs must no longer be reported, with no other version of that package remaining in checked coordinates. This is an observation, not proof of reachability, source equivalence, or identical advisory feeds. The disposable acceptance benchmark also submits a real additional controlled upgrade scan. The UI renders clickable, evidence-only chain nodes.

## Real-project benchmark
Four immutable open-source revisions, manifest-only ZIPs; 229 positive registry/PyPI reference pairs from the supplied comparison material, not exhaustive truth. CI runs the four isolated jobs after the existing controlled benchmark. Unlabelled findings are not false positives; reference detection rate is not global recall. The existing controlled benchmark retains its labelled negatives, precision, recall and F1.

From a trusted local checkout with the local API/worker running and an authorized disposable token in `P5_ZIP_TOKEN`:
```
python3 backend/scripts/real_project_benchmark.py --prepare-dir ./comparison-inputs --out ./comparison.json
```
Run the independent competitor against exactly these ZIPs (do not execute project code), then normalize its export to the following JSON shape keyed by project slug:
```json
{"nodegoat":{"archive_sha256":"<actual SHA256>","status":"partial","wall_seconds":12,"checked_coordinates":[{"ecosystem":"npm","name":"example","version":"1.0"}],"coordinate_list_truncated":false,"findings":[{"ecosystem":"npm","name":"example","version":"1.0","advisory_ids":["CVE-2020-1234"]}]}}
```
Invoke the benchmark again with `--baseline ./independent.json`. The SHA must match; operator-provided metadata is not independently verified. If the competitor cannot export checked coordinates, use an empty list and set truncated true. No precision claim is produced from these positive-only controls. No competitor source code or export is committed.

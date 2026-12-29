# M4 Phase 5 — secrets
T01: pinned Gitleaks rules and isolated current archive, normalized fixed categories, deduplicated per file/rule/line; never persist values, snippets, raw filenames or value-derived fingerprints.
T02: current pinned commit plus at most three first-parent snapshots, separately bounded to three minutes. Complete applies only to exhausting the first-parent chain; merge parents, other branches, deleted or unselected commits and Git history metadata beyond these snapshots are not inspected. A bounded/failed history is partial. Repeated occurrences across commits are not unique credentials.
T03: potential match classifications and issuer-specific rotation/revocation advice; no attempt to authenticate with leaked credentials. Aliased file type and line intentionally omit raw paths.
T04: owner-scoped PostgreSQL report, dashboard Findings/Reports, redacted PDF (60 occurrences), full JSON and Excel. No secret values.
T05: isolated real Gitleaks synthetic removed-credential test, live repository history, API cross-owner/anonymous checks, browser exports and regression gates. Requires migration 000007. Existing clients/scans have no history report until rescanned.

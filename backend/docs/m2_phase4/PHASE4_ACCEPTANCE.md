# DEPSCOPE — M2 Dependency Scanner / Phase 4

**Private implementation and testing handoff — 2026-12-29.** The earlier M2 phases and M1/M3–M8 components are retained. This archive continues the T01 private snapshot. No GitHub push, no user scan data, no credentials, no migrations or new dependencies. The T02–T05 decomposition follows the project discussion rather than a separately supplied university rubric.

## Task acceptance matrix

| Task | Implemented | Executed here | Remaining live gates |
|---|---|---|---|
| T01 Dependency Results Validation | Strict M2.3 validation and optional raw M2.2 lineage / persisted row comparison; original T01 preserved with T05 limits and indexed lookup | 34 original T01 tests and new cross-task cases PASS | Validate a real stored OSV result and its matching raw report if available |
| T02 Severity & Deduplication | Independent severity oracle, mapping and alias checks, downgrade / unsupported escalation detection, overlapping aliases flagged for examination without inventing equivalence; Go processor regression | 11 new Python tests PASS | Go processor tests and actual OSV advisory evidence |
| T03 Database & API Integration | New Go persistence field correspondence check, transactional rollback and owner-scope integration tests; read-only real-scan acceptance script | 11 simulated API unit tests and 2 actual loopback HTTP tests with synthetic responses PASS | Go build, direct PostgreSQL integration, actual API/data verification |
| T04 Dashboard & Reports | Shared severity/scanner/search filter used by React and offline viewer, reset stale results, explicit fix caveat in PDF, full-scan export independent of filters, synthetic Playwright test | 6 new Node tests + 8 retained tests PASS; bundled viewer simulated DOM PASS, PDF text inspected | React TypeScript build and actual browser Playwright |
| T05 Performance & Error Handling | Indexed package/version lookup, maximum 10,000 raw findings, bounded input/response budget, transport failure codes and deadline checks, synthetic benchmarks | 11 new Python error/scale tests PASS, 100/1,000/5,000-row timings recorded | Live scanner timings, Go race and database/browser performance |

Total current offline suite: **76 Python tests + 14 Node tests = 90 passing tests**, plus the separate bundled viewer and synthetic CLI checks. The newer Go and Playwright tests are supplied but were not executed here. Loopback HTTP tests exercise the real Python HTTP implementation with a synthetic server, which is distinct from the actual Go API.

## 1. Fast checks from the extracted project directory

Requires Python 3.9+ and Node 22+ (only these runtimes, no dependencies).

```bash
bash verify-m2-phase4.sh
```

This command runs all M2 Python cases, the synthetic T01 and T02 checks, T05 timing samples, offline viewer checks and all Node regressions. The current evidence is in `delivery/m2-p4-complete-offline.txt`, with benchmark JSON in `delivery/m2-p4-t05-benchmark.json`.

## 2. Full isolated backend and browser run

Start Docker Desktop and run:

```bash
bash verify-m2-phase4.sh --full
```

This first runs all offline tests, then the existing `verify.sh` against disposable PostgreSQL 16, a Go container, and Playwright. It does not use your original database. The direct Go tests include the new M2 severity and normalized report comparison checks, and the M2.4 integration verifies rejection/rollback of a contradictory payload and owner isolation. The browser checks include a synthetic routed fixture and the existing isolated mock lifecycle. Go, PostgreSQL, Chromium and external dependencies need to be available in your environment; network pulls are not part of offline tests. The full isolated checks still do not invoke OSV against a real repository.

## 3. Acceptance on an existing real scan

Use your already running authorized local API, with a saved completed/partial **real** scan containing M2 analysis. Use the port that the API actually listens on (8085/8086/8090). In the project's root:

```bash
cd backend
export DEPSCOPE_DEMO_API_TOKEN="$(cat "$HOME/.config/depscope/demo.token")"
echo "Paste the existing real scan UUID:"
read -r SCAN_ID
python3 -B scripts/m2_p4_t03_acceptance.py --url http://127.0.0.1:8086 --scan-id "$SCAN_ID"
unset SCAN_ID DEPSCOPE_DEMO_API_TOKEN
```

Replace the token-file path if yours differs. Never share the token, real report JSON, or private evidence. The script does **GET** only, rejects non-loopback origins/proxies/redirects, verifies missing and wrong token rejection, task state, exact identity and fields for every persisted dependency page, and re-reads the snapshot to test stability. It requires 4 distinct terminal tasks; incomplete scan coverage is review-required. It does not claim a direct SQL connection. The Go integration suite is the separate direct DB check.

For genuine raw source severity and inventory corroboration, add `--source /absolute/path/to/the/exact-m2-2-export.json`. Do not generate a separate new scan and present it as the original raw data. If the raw export isn't available, the source check remains NOT_RUN. To validate exported files without any API, see T01's dedicated handoff and the T02 command:

```bash
python3 -B scripts/m2_p4_t02_review.py --analysis /path/to/m2-3.json --source /path/to/matching-m2-2.json
```

Do not interpret PASS_WITH_REVIEW as safety. An alias collision is a review item, not an automatic merge. Missing fixes or metadata, partial scans and unknown severity still require human review. Advisory metadata must be independently verified before making upgrade decisions.

## 4. Dashboard & reporting

Open `Open_Report.html` to explore the synthetic report offline. Filter by severity/scanner and search the safe displayed fields. The PDF covers the full snapshot (top 60 findings in priority order), not just the filtered view; the JSON export from the React report preserves the full redacted snapshot. Use `bash verify.sh --demo` for the existing disposable mock dashboard.

T04 browser regression uses a synthetic routed API to check dependency filters, visible version/advisory and missing-result behavior, full report download, and omission of hidden tokens. This browser regression is included in the full Docker runner but has not run in the hosted environment.

## 5. T05 performance limits & evidence

The timing benchmark generates fictional packages, including multiple versions of the same package name to exercise indexed matching. It measures offline T01/T02 and comparison with synthetic saved rows. It excludes data generation, external OSV, DB, HTTP, PDF/browser and real scan latency. Five timed samples per size after one warm-up; nearest-rank p95 from five samples is the maximum, not a reliable production percentile. No absolute wall-time acceptance guarantee. The script caps raw findings at 10,000, source JSON at 64 MiB, and cumulative API response bytes at 64 MiB per getter. Each getter has a 120-second elapsed budget checked between reads plus socket operation timeouts (not a hard process kill deadline). Large repeated API reads may reach server rate limits or these bounds; do not silently truncate or declare them passed.

Failure codes are aggregate only, including malformed JSON, duplicate keys, size, timeouts, missing/changed pages, unauthorized/invalid states and inconsistent result fields. No scan is started by these tests.

## Rollback and outstanding validation

- New Python, Node and Go test files and docs are confined to the project. The only runtime changes concern (i) Go M2 normalized-result correspondence checks, (ii) React/standalone report filtering and caveat text, and (iii) the QA scripts' limits. Existing database migrations are unchanged.
- For rollback restore the earlier T01 archive; no database migration is required. Existing source checks should be retained.
- The hosted environment had Node/Python but no usable Go compiler, Docker, PostgreSQL or runnable Chromium. No Go compile, SQL transaction or real browser claim is made. Confirm those gates on the Mac before declaring official completion; the synthetic fixtures do not prove exploitability or correct safe upgrades.

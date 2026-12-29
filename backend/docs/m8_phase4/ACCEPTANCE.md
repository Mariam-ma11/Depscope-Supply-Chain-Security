# M8 Phase 4 — private frontend acceptance package

Base: M7 Phase 4 private archive. Original visual design retained. Task labels are the proposed five-task scope, not verified against an original task assignment. No publishing, remote deployment, or real scanning was performed.

| Task | Deliverable | Acceptance status |
| --- | --- | --- |
| T01 Dashboard Functional Testing | Clear stale scan results on refresh, distinguish unavailable findings/SBOM/package reviews from empty successful results, current page state; added M8 browser case | Local JS checks pass; compiled React browser acceptance pending |
| T02 Backend & API Integration | Validate SBOM scan identity/duplicate components, preserve scan attribution into exports, validate package review scope, 20-second per-request cancellation and bounded paginated accumulation | Local contract/abort tests pass; real authenticated API and DB acceptance pending |
| T03 UI/UX & Responsive Testing | Existing design retained, mobile layout changes, keyboard-scrollable table, current navigation state, labelled progress and alert semantics | Browser mobile check supplied; actual render and keyboard acceptance pending |
| T04 PDF & JSON Report Testing | Gate exports by current terminal scan and source success; SBOM export checks scan attribution and metadata; prevent stale imported file from replacing newer demo selection | Node regression and simulated DOM checks pass; actual browser downloads pending |
| T05 Performance & Error Handling | Page window limits rendering to 25 rows; benchmark up to 100,000 synthetic records; PDF serialization benchmark up to 10,000 synthetic findings; timeout and cancellation checks | Local benchmark and regression pass; no browser/API latency claim |

Run `bash verify-m8-phase4.sh` for dependency-free Node regressions, benchmarks and simulated viewer. For the combined Docker/Go/PostgreSQL/browser checks and actual offline browser file-download test, run `bash verify-m8-phase4.sh --full` on a machine with Docker Desktop, Node, npm registry access, and Chromium installation support. The Docker dashboard runner now includes the M8 Playwright case alongside previous release and M2 cases. Mock API tests use fixture data; external scanner binaries are not exercised by the release suite. See the previous live acceptance instructions for separately authorized real scan tests.

## Evidence and boundaries
- 29/29 cumulative JS test cases passed (6 new M8 tests); simulated DOM viewer and delayed-import regression passed. Shell/JS syntax checks passed for the new scripts.
- Measurements in delivery/m8-p4-local.txt are in-memory CPU timings, not real scan or page latency.
- Build could not run because Vite was not cached and dependency installation is unavailable here. TypeScript/TSX compilation has not been verified. Browser startup attempted, but the local Chromium executable is absent. M8 browser spec is not a passing test yet.
- SBOM export remains normalized inventory JSON, not the original CycloneDX artifact or dependency graph. Risk scores remain separate from heuristic package review. No change to production access model.
- All M1–M7 source files retained except integration runner and shared frontend/notes changed for this scope. The existing live Go/API/scanner and private staging release gates remain pending.

# M6 Phase 4 — private acceptance record
Scope is proposed, not verified against the original assignment sheet.
- T01: labeled synthetic typosquatting and dependency-confusion fixtures, existing detector regression. Seven fixtures, not a real-world accuracy estimate.
- T02: missing metadata stays unknown; provisional signals retain evidence-collection priority; existing tampering and deterministic ranking tests.
- T03: existing isolated PostgreSQL/HTTP integration gate and frontend scan attribution/duplicate checks. Live database and fresh scan remain pending.
- T04: normalized review JSON preserves rank, provisional status and unknown scores; rejects invalid scores and cross-scan exports. Dashboard displays provisional flag. PDF retains aggregate package coverage, not individual review details. Browser/build acceptance pending.
- T05: synthetic 100/1000/10000 package benchmark and malformed evidence regression. No registry network, package installation or execution.
Run `bash verify-m6-phase4.sh` for offline checks; `--full` additionally requires isolated scanova_test PostgreSQL and dependencies and runs existing release gates. For fresh real scan use `go run ./cmd/m6verify` from backend with local authorized project, token file and DEPSCOPE_M6_CONFIRM_LOCAL=yes, DEPSCOPE_M6_INTEGRATION_ENABLED=true on server; see Phase 3 documentation. Full package compile blocked in delivery environment by unavailable Gorm dependency; Docker unavailable. No GitHub push or deployment. See delivery/m6-p4-offline.txt for executed checks.

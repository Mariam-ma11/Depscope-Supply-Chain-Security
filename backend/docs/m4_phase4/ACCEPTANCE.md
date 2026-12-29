# M4 Phase 4 — incremental acceptance package
Based on the supplied M3 private archive; task names are the proposed five-task scope, not verified original team assignments.

- T01: existing real default-rule and custom-rule Gitleaks fixture tests retained; normalization tests pass. Real scanner unavailable here; detection accuracy not certified.
- T02: duplicate location, distinct line, clean and malformed fixture cases tested. Real false-positive/negative rates remain unmeasured.
- T03: known synthetic markers, unsafe paths, contract rejection and normalized JSON/PDF export tested. Trusted scanner metadata assumption remains; arbitrary secrets in metadata and crash cleanup are not proven safe.
- T04: existing orchestrator and PostgreSQL integration tests retained; orchestrator blocked by unavailable cached Gorm dependency. Live database and authenticated HTTP acceptance pending.
- T05: bounded report and record count, malformed reports, existing adapter cleanup tests, and synthetic normalization benchmarks. Avoided a full-report string copy. Benchmark excludes scanner, network, database and UI.

Run `bash verify-m4-phase4.sh` for local checks. `--full` requires Gitleaks and an explicitly disposable loopback scanova_test database via M4_TEST_DATABASE_URL, then runs existing release checks. Inspect SKIP lines; a skip is not a pass. No deployment or GitHub push. Existing M1–M3 files retained. Logs in delivery/m4-p4-*.txt. Full Phase 4 acceptance remains pending.

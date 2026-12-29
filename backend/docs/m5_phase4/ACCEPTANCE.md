# M5 Phase 4 — private delivery
Scope follows the proposed five tasks, not a verified original task sheet.
- T01: synthetic CVE normalization, duplicate finding suppression, severity and fix metadata; live Trivy pending.
- T02: existing reference validation and configuration normalization regression, raw snippet exclusion; real image configuration scan pending.
- T03: existing PostgreSQL/HTTP integration tests retained, frontend pagination contract tested; integration compilation blocked by missing Go dependencies in offline environment. Live DB/API pending.
- T04: frontend filter, normalized export and PDF content tests passed; browser acceptance pending.
- T05: reject malformed top-level report envelopes and bound input size; synthetic parser benchmarks passed. Null Results accepted as empty for compatibility. No end-to-end performance claim.
Run `bash verify-m5-phase4.sh` for local regression. Full mode requires Trivy, Docker, approved registry access, dependencies and disposable local DB (see existing M5 integration tests for restrictions). Existing m5verify remains available for authorized local real orchestration. No production deployment or GitHub push. Logs in delivery/m5-p4-*.txt. Previous M1–M4 files retained. Duplicate CVE IDs retain first record; conflicting metadata reconciliation is not implemented.

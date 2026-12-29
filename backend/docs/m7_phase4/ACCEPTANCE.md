# M7 Phase 4 — private validation and deployment preparation

Base: M6 Phase 4 private ZIP. Scope follows the five proposed task labels; the original task sheet is not available. Nothing has been pushed, provisioned or publicly exposed.

| Task | Delivered | Remaining acceptance |
| --- | --- | --- |
| T01 GitHub Integration Testing | Existing repository-access tests and read-only API client retained; included in M7 race-test gate | Run Go tests; authorized real repository access |
| T02 Webhook & Automated Scan Testing | Reject duplicate security headers, canonicalize delivery UUID and commit SHA, reject conflicting delivery reuse; local binary smoke with signed requests, wrong repository/branch and restart | Run Go and binary smoke; real GitHub delivery and real scan orchestration |
| T03 CI/CD Pipeline Testing | Added CI acceptance job with read-only permissions, no checkout credentials persistence, unified runner and frontend production build | Hosted CI must execute on an authorized branch; no deployment job |
| T04 Docker & Deployment Validation | Fixed fresh ledger directory permissions (0700); named-volume smoke uses non-root read-only container; excluded test outputs from build context | Build and run Docker smoke on target; existing volume modes may require operator migration; private hosting not provisioned |
| T05 Reliability & Error Handling | New replay/conflict regression and signed-replay benchmark; Python fixture harness; documented fail-closed boundaries | Execute Go race tests and benchmark; live load/availability validation |

## Run once
Use `bash verify-m7-phase4.sh` for targeted checks. Use `bash verify-m7-phase4.sh --full` on a machine with Docker Desktop, Go, Python 3, Node and dependency/registry access to include the Docker and existing release tests. Exit 2 means a missing required compiler, not success. The binary smoke starts an isolated loopback receiver with ephemeral synthetic credentials and a fake HTTP backend; it does not call GitHub or run scanners. It never uses existing databases. First-run Docker downloads may take time.

Existing real-mode M7 verifier remains at `backend/cmd/m7verify`. Use only the configured authorized local workspace and an isolated database, following `backend/docs/M7_REAL_TRIGGER_PHASE3.md`. The verifier reads a webhook-created scan; it does not create it. Do not publish or configure a real webhook unless explicitly authorized.

## Delivery limitations
The receiver has a bounded in-memory cache (4096 accepted IDs) and intentionally fails closed at capacity; no automatic eviction/recovery was added. The create-only ledger must remain dedicated to a single project/repository configuration and does not guarantee exactly-once when HTTP outcomes are ambiguous. Real mode keeps a durable intent and requires reconciliation after an ambiguous result. The same workspace must remain unchanged for the entire real scan; no immutable checkout isolation was added. Docker receiver remains create-only, with a loopback-published port; it cannot scan remote repositories merely from a webhook. Fresh Docker volume permission checks do not repair old volumes. No public ingress, GitHub credentials, or remote hosting have been installed.

## Evidence
`delivery/m7-p4-local.txt`: 2 Python fixture tests and 23 cumulative Node tests passed. Go compiler and Docker absent in this execution environment; Go source, benchmark, compiled receiver smoke, Docker, full integration and CI execution remain pending. Static shell/YAML checks are recorded separately. No claim of full Phase 4 closure.

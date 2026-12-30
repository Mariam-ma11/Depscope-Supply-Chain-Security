# DEPSCOPE labelled accuracy controls

`expected.json` identifies 16 published advisory/package pairs, each with a vulnerable and a negative-control version. Negative controls are only negative for the named advisory, not completely safe. Original synthetic manifests use real package names and versions. The benchmark does not download or execute application code or claim coverage of arbitrary real-world repositories.

Run from backend against a disposable local Phase 5 environment (API port 8090, verified scanner image, worker, PostgreSQL migrated to 000015). Set two **disposable** invitation tokens in P5_ZIP_TOKEN and P5_ZIP_OTHER_TOKEN without printing them. Run:

    go run ./cmd/evalbench --persist

The Go operator runner invokes the existing six-job Python harness, validates the resulting labelled totals and persists the measured result, including dataset SHA-256 and per-run timings. The authenticated API GET /api/v1/accuracy returns the latest measured result or not_run. No public endpoint accepts benchmark results. CI runs the same command. The six scans are concurrent submissions to the existing serial worker. Unassessed or truncated coordinates invalidate the run rather than create false negatives/true negatives. Metrics do not measure unlabelled findings, runtime reachability, secret or image detection accuracy, or other tools' performance. No result is pre-seeded.

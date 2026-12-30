# Phase 5: local ZIP snapshots
Invited users may upload a ZIP in the existing dashboard. The upload is a raw
application/zip body (8 MiB maximum) with explicit authorization and a UUID
idempotency key. Normal global and per-owner queue limits apply. The worker
checks SHA-256 and extracts without executing user code. Limits: 20,000 entries,
25 MiB per file, 250 MiB expanded total. Reject unsafe paths, links, .git,
duplicate/case-colliding entries, encrypted and unsupported archives. Actual
decompression is bounded independently.
The archive is temporarily stored in PostgreSQL and logically deleted following
verified extraction, cancellation or terminal failure. The worker expires queued
ZIP inputs after an hour when running; an offline worker cannot enforce expiry
until restarted. Logical deletion is not secure erasure of DB pages/WAL/backups.
Protect the database and backups accordingly. No user filename or raw archive
is returned by the API. An archive digest identifies a snapshot, not a Git commit;
different archive bytes create a different project, identical owner/archive bytes
reuse project metadata. Re-upload to rescan. Git history, commit policy gate and
built image are unavailable for ZIP sources. Dependency advisories and container
coverage remain honest about available evidence. Deployment needs migration 10,
updated API/worker/frontend and reverse proxy upload limit.

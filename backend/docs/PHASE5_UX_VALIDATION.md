# Phase 5 UX and backend validation audit

## User-facing corrections

- Workspace-level Operations, Monitoring, Projects and Add Repository do not mount review components. Scan Details presents execution and coverage; Reports presents selected-scan module evidence links; detailed reviews are mounted exactly once on their dedicated pages. No result panels are populated while a selected scan is loading.
- Active repositories have a PostgreSQL unique identity (owner, case-insensitive GitHub URL with optional .git suffix removed, case-sensitive branch). Migration 000013 marks pre-existing duplicates as preserved histories rather than deleting rows, moving scans, or altering report provenance. New API-created rows are active; concurrent inserts and conflicting identity changes return HTTP 409 / DUPLICATE_PROJECT. Legacy duplicate records are displayed separately. Different branches and owners remain independent.
- Progress reports terminal task count, completed/partial/failed/cancelled outcomes, and never equates execution with comprehensive security. Colors distinguish scan outcomes.
- Unified package risk scoring and malicious package review display separate unassessed counts. Neither is a measurement of complete vulnerability coverage.
- Container review shows static checks and offline approved image checks independently. Image state is not-provided, failed, or scanned; only verified reported image rows count toward image CVEs. No automatic image builds, registry pulls, loads or execution are introduced. The operator must preapprove a trusted Docker-save archive and bind it to account, repository, exact commit and digest.
- Upload admission validates ZIP metadata and reads all regular entries to a bounded discard sink before the encrypted queue write. Limits: 8 MiB compressed, 250 MiB total expanded, 25 MiB per file, 20,000 entries including implicit directories, maximum 64 path components, 15-second validation deadline. Worker extraction independently verifies size, paths and hash. No user filename or raw decompressor error is sent to clients. The UI maps only approved error codes to fixed instructions.

## Database rollout

Back up the PostgreSQL database; apply all migrations using the project's migrate command before starting the updated API or worker. There is no destructive merge of legacy projects. The scanner images and advisory feeds are unchanged. Existing owner checks, token handling, secret redaction, queue bounds, archive encryption and purge rules remain in place. Downgrading the migration removes duplicate protection, so do not downgrade during normal operation.

## Regression coverage

- PostgreSQL HTTP 409, concurrent insert race, separate owner/branch, update conflict, no job/project created for rejected ZIP, data-preserving migration using a temporary table.
- ZIP traversal, special file, oversized input, aggregate/entry limits, real forged decompressed-size mismatch, valid upload, cancellation; existing worker ZIP security tests still run.
- Playwright synthetic endpoint fixtures for workspace-page isolation, legacy history separation, safe inline 409/ZIP error messages, partial execution count, image missing/failed/scanned, and risk scope.
- Run the repository frontend build, unit tests, browser routing/UX tests, and full Phase 5 closeout workflow. Mock browser fixtures verify presentation contracts, not scanner accuracy. Real scan coverage continues to be reported by scanner evidence rather than guaranteed by a UI test.

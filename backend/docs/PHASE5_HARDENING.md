# Hardening acceptance (private release)
- Migrate only after draining/cancelling pending ZIP uploads. Migration refuses
  existing plaintext rows. Generate one random 32-byte key (openssl rand -hex 32),
  inject it securely into both API and worker; don't rotate with uploads pending.
  AES-256-GCM authenticates owner, scan ID and content digest. Prior backups are
  not retroactively encrypted. Decrypted content is still temporary in the
  existing restricted worker; this isn't full database/disk encryption.
- Monitoring opt-in plus separate email opt-in: recipient is the operator-invited
  account email; operator must verify ownership before issuing invitations.
  Worker sends one generic count notice for new matches, not baseline. Fixed
  operator SMTP endpoint with TLS verification, port 465. No user-defined URL.
  Durable bounded retry, at-least-once semantics (SMTP acceptance followed by a
  crash may duplicate); opting out cancels pending mail, not in-flight delivery.
  SMTP credentials go only into worker. No external delivery in CI: test sender.
- Optional retention 30–365 days (default disabled); hourly maintenance by
  dedicated worker, bounded deletions from the database and artifact root.
  Retains live jobs, active monitoring subscriptions and retry ancestors.
  Reports older than retention may disappear; deploy only after notifying
  users and choosing backup retention policy. Disk usage logs warn at 85%.
  Existing workspace janitor handles worker temporary files, scanner containers.
  Opt-in daily feed pruning: set DEPSCOPE_FEED_PRUNE_DAYS=14 (14–365) in
  /etc/depscope/feed-retention.env on the dedicated daemon. Only expired
  generations with matching receipts and a recently active worker are eligible.
  Active/current and two newest generations stay. Legacy generations without
  receipts require manual review; no broad or forced Docker prune.
- CI submits six real ZIP scans in parallel (two owners, 3 each; one worker
  deliberately serializes execution). Report queue/run durations, host peak
  CPU/RAM (not per-container or target production server), all scanner states,
  and precision/recall/F1 on eight labelled npm package/version/advisory pairs
  derived from K1–K4/F1–F4 in the supplied comparison dataset. Original
  tiny manifests; no competitor sources published. Unlabelled advisories are
  neither false positives nor scored. Partial coverage is visible. This is a
  controlled detection regression, not a claim of overall accuracy; full
  real-project dataset, larger monorepos and target-machine tests remain.

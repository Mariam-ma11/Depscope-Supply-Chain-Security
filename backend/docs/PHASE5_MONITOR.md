# Continuous vulnerability monitoring
Existing invited-account dashboard > select a terminal isolated scan with
completed SBOM > Monitoring > opt in. Each opt-in sends only allowlisted,
versioned PURLs (no qualifiers/subpaths, files, tokens or repository URLs) to
the official public OSV querybatch service. Package identifiers may themselves
be private/sensitive; explicit consent is required. No new external queries
are made for disabled snapshots, though a check already started can finish;
generation fencing prevents stale results from being committed.
Worker checks one due subscription per minute, at most 5,000 coordinates and
2,000 returned matches, five pages per batch of 100, three-minute timeout.
Maximum 10 active subscriptions per owner and 64 globally. First successful
check is the baseline, later new matches create up to 100 recent in-app
notifications. A failed or incomplete query cannot erase last successful
matches. Coverage for unsupported coordinates is partial; skip count is a
lower bound beyond the coordinate cap. OSV records may be withdrawn or
modified; a missing match is not proof of a fix. No CVSS or fix is fabricated.
Successful checks repeat after 12 hours (when worker/network available);
failed checks retry after an hour, abandoned checks become due in 15 minutes.
Saved scan findings, historical scores, source hashes and reports remain
immutable. Monitoring is separate current advisory evidence, not a complete
risk score or an automatic rebuild; re-scan to refresh other evidence. Alerts
are in-app, not email/push. Only the saved dependency inventory is monitored;
a changed repository or ZIP requires a fresh scan and subscription.
Deployment: migrate 11; restart the dedicated worker/API and rebuild existing
frontend. No additional database or provider account required. Host must
allow HTTPS to api.osv.dev, must maintain private DB/worker runtime and must
not expose the Docker daemon. The worker does not call OSV for unsubscribed
projects.

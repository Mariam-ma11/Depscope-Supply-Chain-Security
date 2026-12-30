# Phase 5 closeout acceptance

This continues the existing old-version branch, not a second website.

- Dependency scans request OSV's all-package output in the existing networkless
  read-only sandbox (no project code execution). Reports add a deterministic
  bounded list of supported extracted coordinates including versions without
  advisory matches, with count and truncation indicator. Older reports show
  "not recorded". Neither extracted coordinates nor no advisory matches prove
  complete dependency resolution or safety. Existing raw output/resource limits
  remain; very large/unsupported inputs may return incomplete coverage.
- All eight real ecosystem fixture tests must detect a known advisory (npm,
  Go, PyPI, Maven, NuGet, RubyGems, crates.io, Packagist). The six-job HTTP
  benchmark evaluates 32 explicitly labelled controls across npm, Python, Go
  and Java/Maven, including one synthetic 1,200-file tree. Labels selected from
  supplied known-version references; only original inert fixtures are checked
  in. A negative is scored only when OSV itself reports that coordinate.
  No claim of global precision, full real-repository dataset or production
  capacity. Host metrics measure the disposable CI runner.
- Email delivery state is owner-scoped; "sent" indicates acceptance by SMTP,
  not delivery to a person's inbox. A real TLS SMTP exchange is tested against
  a disposable localhost sink, including rejection of an untrusted certificate;
  no external email or production account is used. Keep worker SMTP credentials
  private, verify recipient ownership, and configure provider before launch.
- The production Caddyfile is tested with actual HTTPS, an ephemeral local CA,
  authenticated API, noindex header and the existing 8 MiB ZIP-specific
  body limit. No public DNS, certificate, hosting, or billing action is made.
  Deployment remains deferred by operator request. Real HTTPS, SMTP, feed
  retention and target host capacity must still be checked before launch.
- Source-only ZIP cannot prove Git history or an unbuilt container image; don't
  build user Dockerfiles or run package scripts just to manufacture a green
  status. Language reachability and all dependency resolution are not guaranteed.
  Existing honest partial statuses and security gate remain.

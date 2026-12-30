# Daily advisory generation
Dedicated Linux amd64 Docker host only. Operator clones the trusted branch
to /opt/depscope-source, owns it and /var/lib/depscope-feeds (not writable by
untrusted users). Run refresh-advisories.sh /var/lib/depscope-feeds to prepare
official OSV archives, Trivy DB, CISA KEV, FIRST EPSS and exact MAL catalog.
Install and enable the provided daily systemd timer. Set
DEPSCOPE_FEED_MANIFEST=/var/lib/depscope-feeds/manifest.json in both API and
worker environment; bootstrap once before starting these processes.
A failed refresh cannot replace the current manifest. New immutable scanner
image/catalog are adopted between scans; API reloads validated KEV/EPSS lazily
at most once/minute. No scanner rebuild executes an uploaded project. Existing
running jobs do not switch generations halfway through. Old saved findings
remain historical. Live OSV monitoring independently checks current matches.
Do not expose PostgreSQL, Docker socket, or direct Go API publicly. Use HTTPS
gateway, personal invitations, and noindex headers (noindex is not auth).
The timer needs disk and network; review logs and disk use. Old generations
and image tags are deliberately not pruned automatically: operators may remove
only generations proven unused by all worker processes, not global Docker data.

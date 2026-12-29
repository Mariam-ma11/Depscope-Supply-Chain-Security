# Private team staging — deployment checklist (not yet deployed)
Goal: a single HTTPS URL for the team, with the Mac switched off.

1. Select an always-on authorized host or managed VM, and an access gateway with team-only identities. Keep the URL private; a secret URL alone is not access control.
2. Keep PostgreSQL, backend and worker ports private. Use a same-origin HTTPS gateway for the dashboard and API. Set up TLS, firewall, backups, private storage and operator-controlled credentials. Do not reuse demo test tokens for public access.
3. Use the existing development profiles only on a trusted isolated staging host; the current one-owner demo identity is not multi-user authentication. The production reader is read-only and does not provide interactive scanning. Implement or verify team authentication and scan authorization before remote write access.
4. Provision approved scanner tools and explicitly authorized test workspace and image. Real webhook mode requires the trusted checkout to be unchanged through the scan. Do not expose arbitrary repository cloning, image inputs, or untrusted execution without separate isolation controls and approval.
5. Run M1–M8 acceptance against the staging instance; validate stored scans, report downloads, access-denial, scanner errors and restart behavior. Verify the HTTPS URL from a second device outside the host network. Only then share the link with approved friends.
6. CI runs tests/builds; deploying updates is a separate operator-controlled action. Do not enable GitHub Actions deployment or change repository settings without authorization.

This document is a release gate, not a cloud configuration or a live link. The previous local demo is still available via the existing launcher script, but uses mock scanner tasks.

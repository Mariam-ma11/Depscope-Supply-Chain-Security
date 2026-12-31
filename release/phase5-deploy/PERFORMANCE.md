# Phase 5 delivery performance and coverage

## Concurrent scans
The dedicated worker still owns its single PostgreSQL advisory lock. It now
claims up to two leased jobs per batch by default, configurable with
`DEPSCOPE_PHASE5_CONCURRENT_JOBS=1..4`. Four isolated scanner tasks run in
parallel per job; the entire daemon has at most eight active scanner containers.
Each container retains existing memory, CPU, network and filesystem restrictions.
Feed generation changes and maintenance occur only between fully joined batches.

## History and caches
Public GitHub ancestry can use a private, bounded bare Git object pack fetched
once per scan. The original safe ZIP acquisition remains the fallback for
unavailable packs or token-scoped repos. No Git checkout, hooks, submodules or
project execution. History outside the selected commit's reachable ancestry,
oversized packs, and time limits are not claimed as covered. Git and prlimit
must be available for the optimized path.

Online advisory detail cache TTL: 15 minutes; exact-coordinate query cache TTL:
5 minutes. Bounded in-memory caches only; no raw secret, source content or
whole-scan result is reused. Offline feed evaluation runs each time.

## Optional hybrid OSV
Default offline mode discloses no package coordinates. Ordinary online mode
continues to send advisory IDs only, now with metadata caching.
To explicitly authorize package name/ecosystem/version disclosure to OSV for
ONE repository under ONE workspace, configure the dedicated worker:
```sh
DEPSCOPE_PHASE5_ADVISORY_MODE=hybrid
DEPSCOPE_HYBRID_OWNER=<workspace owner UUID>
DEPSCOPE_HYBRID_REPOSITORY=https://github.com/OWNER/REPO
```
Only the exact matching GitHub project uses online coordinate queries; ZIPs and
all other projects remain offline. Offline matches are never removed. Failed,
capped or paginated online queries are disclosed. No reachability claim.

## Approved registry images
Install the trusted `skopeo` package on the worker host. Independently confirm
the exact platform-specific public registry manifest digest was built from the
selected Git commit. Run locally as the operator (never from an HTTP request):
```sh
python3 release/phase5-deploy/approve-registry-image.py \
 --folder /PRIVATE/approved-images --owner WORKSPACE_UUID \
 --repository https://github.com/OWNER/REPO --commit FULL_COMMIT \
 --reference ghcr.io/OWNER/IMAGE@sha256:MANIFEST_DIGEST \
 --confirm-source-binding
```
Docker Hub, GHCR and Quay digest-pinned public references only. No mutable tags,
private credentials, image execution or untrusted builds. The helper fetches an
archive and verifies its manifest and archive digest prior to using the existing
approval flow. The existing isolated Trivy worker scans that archive. No
automatic image-to-source attestation is invented. Images exceeding the
existing 200 MiB cap require a separately reviewed deployment profile.

## Coverage
Report distinguishes online coordinate coverage, additional advisory matches,
and unavailable online evidence. Missing results remain non-evidence. No
universal 100% security assurance or forced green status.

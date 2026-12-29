# Build context contains only checksum-verified binaries and operator-owned rules.
FROM scratch
COPY runtime/ /
COPY --chmod=0555 syft gitleaks /usr/local/bin/
COPY --chmod=0444 gitleaks.toml ignore /rules/

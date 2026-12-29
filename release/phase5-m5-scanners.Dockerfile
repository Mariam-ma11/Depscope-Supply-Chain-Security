FROM scratch
COPY runtime/ /
COPY --chmod=0555 syft gitleaks osv-scanner trivy /usr/local/bin/
COPY rules/ /rules/
COPY osv-db/ /osv-db/
COPY trivy-db/ /trivy-db/

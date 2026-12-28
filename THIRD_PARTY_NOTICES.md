# Third-party notices

The code of DEPSCOPE is under the [MIT License](LICENSE). It works with the following software and data, which keep their own licenses.

## Programs that DEPSCOPE downloads and runs

They are not part of this repository. Each one is downloaded from its own publisher and compared with a fixed SHA-256 checksum.

| Program | License |
| --- | --- |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Apache-2.0 |
| [Syft](https://github.com/anchore/syft) | Apache-2.0 |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | MIT |
| [Trivy](https://github.com/aquasecurity/trivy) | Apache-2.0 |
| [PostgreSQL](https://www.postgresql.org) | PostgreSQL License |

## Go packages in the program

| License | Packages |
| --- | --- |
| MIT | gin, gin-contrib/sse, go-pdf/fpdf, golang-migrate, gorm, gorm postgres driver, pgx, pgpassfile, pgservicefile, puddle, lib/pq, validator, locales, universal-translator, mimetype, inflection, now, go-urn, go-isatty, go-toml, ugorji/codec, uber atomic, yaml.v3 |
| BSD-3-Clause | golang.org/x/crypto, net, sync, sys and text, google.golang.org/protobuf |
| MPL-2.0 | hashicorp/errwrap, hashicorp/go-multierror (used without changes) |

## JavaScript packages in the interface

React, React DOM, Scheduler and three.js, all under the MIT License. Vite (MIT) and TypeScript (Apache-2.0) build the interface and are not part of it.

## Fonts

The files in `frontend/src/assets` and `backend/internal/report/fonts` are reduced versions of these fonts.

| Font | License |
| --- | --- |
| Encode Sans | SIL Open Font License 1.1, [text](licenses/Encode-Sans-OFL.txt) |
| Alexandria | SIL Open Font License 1.1, [text](licenses/Alexandria-OFL.txt) |
| IBM Plex Sans Arabic | SIL Open Font License 1.1, [text](licenses/IBM-Plex-Sans-Arabic-OFL.txt) |
| DejaVu Sans Mono | Bitstream Vera and DejaVu license, [text](licenses/DejaVu.txt) |

## Data

| Source | Used for |
| --- | --- |
| [OSV](https://osv.dev) and the advisory databases behind it, such as the GitHub Advisory Database (CC BY 4.0) | Known vulnerabilities and malicious packages |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Weaknesses used in real attacks |
| [EPSS](https://www.first.org/epss) by FIRST | The chance of an attack in the next 30 days |

## Test projects

`backend/dataset/real-projects` holds the dependency files of NodeGoat (Apache-2.0), uptime-kuma (MIT), redash (BSD-2-Clause) and microblog (MIT). The license of each project is in its folder.

## Trailer

The cartoon was made for this project. Its voices and music are computer generated.

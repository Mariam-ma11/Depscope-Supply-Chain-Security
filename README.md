# DEPSCOPE

DEPSCOPE scans a software project for known vulnerabilities, exposed secrets, unsafe container images and malicious or look-alike packages, then shows what to fix first and why.

## Start on Windows

You need [Node.js](https://nodejs.org) and [Git](https://git-scm.com). Docker is not needed.

If you cloned this repository, build the program once with `node scripts/build.mjs`. It needs [Go](https://go.dev/dl) 1.27.

1. Double-click `start.bat`.
2. Wait for the browser to open. The first start downloads about 200 MB: PostgreSQL 16 and the four scanners.
3. Choose **Scan the sample project**.

Keep the black window open while you use DEPSCOPE. Press Ctrl+C in it to stop. `evaluate.bat` scans the test projects and prints how many of the known problems were found.

The first container scan also downloads the Trivy vulnerability database, so it takes longer than the next ones. Downloaded tools, the database and the logs are in `%LOCALAPPDATA%\DEPSCOPE`.

If Windows Smart App Control refuses `depscope.exe`, `start.bat` runs the platform in Linux inside Windows (WSL) and explains what to install.

## Languages

The interface and the PDF report exist in English and Arabic. The button at the top changes the language. The first visit follows the language of the browser. Texts are written in English in the code. The Arabic ones are in `frontend/src/ar.ts` and `backend/internal/lang/ar.go`, and a test fails when a text of the advice has no Arabic version. Titles of public advisories stay in English, as they were published.

## Start on Linux or on your own server

On Linux, run `bash start.sh`. As root it creates a separate `depscope` user and works in `/opt/depscope`.

From Windows, write the server address in `server.json`, then open `server.bat`. It sends the program over SSH, runs it on the server, and opens it in your browser through the SSH connection. The platform is not reachable from the internet this way.

```
{"host": "root@203.0.113.10", "key": "~/.ssh/id_ed25519"}
```

## Start with Docker

Copy `.env.example` to `.env`, fill in `DEPSCOPE_TOKEN` (at least 16 characters) and `POSTGRES_PASSWORD` (letters and numbers), then run:

```
docker compose up --build
```

Open `http://localhost:8080` and enter the token. To run the evaluation: `docker compose exec depscope /app/depscope evaluate`

## How it works

| Part | Built with |
| --- | --- |
| API and scan coordinator (`backend/`) | Go, Gin, GORM, golang-migrate |
| Interface (`frontend/`) | React, TypeScript, Vite |
| Database | PostgreSQL 16 |
| Dependencies | OSV-Scanner |
| Component inventory (CycloneDX) | Syft |
| Secrets | Gitleaks |
| Container images | Trivy |

1. A scan starts from the interface, a ZIP file, or a signed GitHub event.
2. The project is copied to a private folder. Its code is never run, and the copy is deleted after the scan.
3. Every scanner file is compared with its approved SHA-256 checksum. A changed file is not used.
4. The four scanners run at the same time. If one fails, the scan says that the project was not fully checked.
5. Findings with the same fix are grouped into steps. The most pressing step is number 1. Problems used in real attacks (CISA KEV), malicious packages, serious problems with a likely attack (EPSS of 0.088 or more) and exposed secrets come first, then the rest by severity and an available fix. Tools that only build or test the project come after parts that ship. Without attack data the order uses severity only, and the page says so.

## Written for everyone

Every result starts with an answer in plain words: how bad it is, what could happen, and what to do now. Each step has a label from “Today” to “Later”, the reason for the label, and the exact change. What could happen comes from the weakness type (CWE) in the published advisory. When the advisory is not clear, DEPSCOPE says so and does not guess. The same text is in the page and in the PDF report. The first page of the report is for any reader, and the next pages are for the developer.

## Test dataset

`backend/dataset/expected.json` holds 477 known problems and 56 fixed versions, in four projects:

- `storefront-api`: an online store that nobody updated since January 2021, with a shop, an API, reports, search and payments. It also has malicious packages, copied names and exposed values, planted on purpose.
- `real-projects`: the dependency files of four real open-source projects (NodeGoat, uptime-kuma, redash and microblog). The answers come from npm and PyPI, not from DEPSCOPE.
- `notes-service`: a clean project. Any secret or suspicious package reported there is a false alarm.
- `known-versions`: old versions with a well-known problem, which must be found, and fixed versions of the same packages, which must not be reported.

The secrets are fake and are generated when the scan starts, so no key is stored in this repository. No harmful code is included.

On 28 December 2026 DEPSCOPE was also run on 20 public repositories, and every vulnerable package version was compared with the answer of the npm registry, PyPI and the Go vulnerability database for the same files: about 650 vulnerable versions, none missed after the fixes that this test led to. Maven has no such second source here, so Java results were not part of that comparison.

## Development

Needs Go 1.27 and Node.js 22.

```
node scripts/build.mjs           build the interface and the program
cd backend && go test ./...      run the tests
cd frontend && npm run dev       work on the interface with a running server
```

## Pull requests

Open **Setup** in DEPSCOPE for the steps. GitHub must be able to reach the server, so this part needs a public address.

## Limits

DEPSCOPE reports what public advisories and scanner rules can detect on the scan date. A similar package name is a warning sign, not proof. The platform has one access token and no user accounts.

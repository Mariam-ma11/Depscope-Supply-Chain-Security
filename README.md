# DEPSCOPE • Phase 4 integration candidate

This branch continues the original Go, PostgreSQL and React platform at commit `0ba0c88a4afa2bd990603dcfc2e246516cbe2dd0` (PR #21). It is independent of the replacement on the team's main branch. This source branch contains no database, credentials or private scan results.

**ابدأ من هنا** — افتح `Open_Report.html` في المتصفح. الصفحة بتعرض عينة تجريبية وبتفتح ملفات JSON من المنصة، وتقدر تنزّل منها PDF من غير ما ترفع أي بيانات. عشان تشغّل المشروع نفسه اقرأ [دليل التشغيل](START_HERE.md).

| What you want | From the extracted folder |
| --- | --- |
| Offline viewer | Open `Open_Report.html` |
| Local React demo with a temporary database | `bash verify.sh --demo` |
| Database, API, race, performance and browser checks | `bash verify.sh` |
| Local Python and Node checks only | `bash verify.sh --offline` |
| Changes and verification limits | [Release notes](delivery/STATUS.md) |

Docker runs require Docker Desktop, network access for dependencies and free storage. The demo and the automated browser test use mock scanner tasks. A successful mock scan does not assess the security of a repository.

## M2 Phase 4 T01

Run `bash verify-m2-p4-t01.sh` for the new dependency results validation suite and synthetic end-to-end data check. See [T01 handoff](backend/docs/m2_phase4/T01_DEPENDENCY_RESULTS_VALIDATION.md) for existing real scan validation.

## M2 Phase 4 — T01 through T05

Run `bash verify-m2-phase4.sh` for all local M2 quality, report and performance checks. Run `bash verify-m2-phase4.sh --full` with Docker for the isolated Go/PostgreSQL/browser gates. Read the [complete M2 Phase 4 acceptance guide](backend/docs/m2_phase4/PHASE4_ACCEPTANCE.md) before marking the real scan accepted.

## Integrated Phase 4 acceptance

See [Phase 4 integration](PHASE4_INTEGRATION.md). Offline tests, Go/PostgreSQL/mock browser gates and opt-in real scanner verification are different checks. Do not merge into the replacement on main.

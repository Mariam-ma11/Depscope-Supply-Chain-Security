#!/usr/bin/env python3
"""Read-only API acceptance for an existing real M2 scan; no POST or DB writes."""
import argparse
import json
import os
import secrets
import sys
import uuid

import m2_p4_t01_validate as qa
from m2_p4_t02_review import review


def snapshot(scan_id, get, reject_missing, reject_wrong, source=None):
    try:
        qa.need(str(uuid.UUID(scan_id)) == scan_id, "SCAN_ID_FORMAT")
    except ValueError:
        raise qa.InvalidReport("SCAN_ID_FORMAT") from None
    root = "/api/v1/scans/" + scan_id
    for request in (reject_missing, reject_wrong):
        try:
            request(root + "/dependency-analysis")
        except qa.InvalidReport as exc:
            qa.need(str(exc) == "API_HTTP_401", "AUTH_NOT_401")
        else:
            raise qa.InvalidReport("AUTH_ACCEPTED_UNAUTHORIZED")
    meta = qa.obj(get(root), "SCAN_RESPONSE")
    scan = qa.obj(meta.get("scan"), "SCAN_RESPONSE")
    qa.need(scan.get("id") == scan_id and scan.get("execution_mode") == "real" and
            scan.get("status") in ("completed", "partial"), "REAL_TERMINAL_SCAN_REQUIRED")
    tasks = qa.obj(get(root + "/tasks"), "TASKS_RESPONSE")
    qa.need(tasks.get("scan_id") == scan_id, "TASK_SCAN_SCOPE")
    rows = qa.arr(tasks.get("tasks"), "TASK_ROWS")
    states = {}
    for row in rows:
        row = qa.obj(row, "TASK_ROW")
        scanner = row.get("scanner_type")
        qa.need(row.get("scan_id") == scan_id and scanner in ("dependency","sbom","secret","container")
                and scanner not in states, "TASK_SCOPE")
        states[scanner] = row.get("status")
    qa.need(len(states) == 4 and states["dependency"] in ("completed", "partial"), "DEPENDENCY_TASK_STATUS")
    qa.need(all(state in ("completed","partial","failed") for state in states.values()) and
            (scan["status"] != "completed" or all(state == "completed" for state in states.values())),
            "TASK_TERMINAL_STATUS")
    analysis, pages = qa.fetch_existing(scan_id, get)
    qa.need(analysis["analysis"]["scanner_status"] == states["dependency"], "DEPENDENCY_TASK_REPORT_STATUS")
    out = qa.validate(analysis, source, pages)
    t02 = review(analysis, source)
    # Second full collection catches concurrent mutation, dropped rows and replay instability.
    again, pages_again = qa.fetch_existing(scan_id, get)
    qa.validate(again, source, pages_again)
    qa.need(again == analysis and pages_again == pages, "READ_INSTABILITY")
    return {"validation": "PASS_WITH_REVIEW" if "PASS_WITH_REVIEW" in
            (out["validation"], t02["validation"]) or scan["status"]=="partial" else "PASS",
            "authentication_probes": "PASS", "existing_real_scan": "PASS",
            "stored_result_crosscheck": "PASS", "repeat_read": "PASS",
            "t01": out, "t02": t02, "direct_sql_test": "RUN_SEPARATELY"}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--scan-id", required=True)
    p.add_argument("--url", default="http://127.0.0.1:8086")
    p.add_argument("--source")
    a = p.parse_args()
    try:
        get = qa.local_getter(a.url, os.getenv("DEPSCOPE_DEMO_API_TOKEN", ""))
        missing = qa.local_getter(a.url, "", allow_unauthenticated=True)
        wrong = qa.local_getter(a.url, secrets.token_hex(32))
        print(json.dumps(snapshot(a.scan_id, get, missing, wrong,
                                  qa.load(a.source) if a.source else None), indent=2))
    except (qa.InvalidReport, ValueError, TypeError, KeyError, OSError, RecursionError) as exc:
        print(json.dumps({"validation": "FAIL", "code": str(exc) if isinstance(exc, qa.InvalidReport)
                          else "INPUT_INVALID"}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""M2 Phase 4 T01: validate exports offline or read existing local API data; no writes."""
import argparse
from collections import Counter
import hashlib
import json
import os
import re
import stat
import socket
import time
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

MAX_BYTES = 64 * 1024 * 1024
MAX_FINDINGS = 10000
MAX_API_BYTES = 64 * 1024 * 1024
MAX_API_SECONDS = 120
SEVERITIES = {"CRITICAL": "P1", "HIGH": "P2", "MEDIUM": "P3",
              "LOW": "P4", "INFO": "P5", "UNKNOWN": "REVIEW"}
MATCH = ("matched", "unmatched", "ambiguous")
RELATION = ("direct", "transitive", "unknown")
KEY = ("package_name", "installed_version", "ecosystem", "manifest",
       "match_status", "relationship", "primary_advisory_id")
ADVISORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{2,127}\Z")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z", re.I)


class InvalidReport(Exception):
    pass


def need(ok, code):
    if not ok:
        raise InvalidReport(code)


def obj(v, code):
    need(isinstance(v, dict), code)
    return v


def arr(v, code):
    need(isinstance(v, list), code)
    return v


def count(v, code):
    need(type(v) is int and v >= 0, code)
    return v


def string(v, code, empty=False):
    need(isinstance(v, str) and (bool(v.strip()) or (empty and v == ""))
         and v == v.strip() and not any(ord(c) < 32 or ord(c) == 127 for c in v), code)
    return v


def unique_strings(v, code):
    values = [string(x, code) for x in arr(v, code)]
    need(len(values) == len(set(values)), code)
    return values


def advisory(v):
    need(ADVISORY.fullmatch(v) is not None, "ADVISORY_ID_FORMAT")
    if v.upper().startswith("CVE-"):
        need(CVE.fullmatch(v) is not None, "CVE_FORMAT")


def sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def stable_id(f):
    return sha("\0".join(f.get(k, "") for k in KEY))


def checked_counts(reported, actual, keys, code):
    reported = obj(reported, code)
    for k, v in reported.items():
        need(k in keys, code)
        count(v, code)
    need({k: v for k, v in reported.items() if v} == dict(actual), code)


def validate(payload, source=None, pages=None):
    payload = obj(payload, "REPORT_OBJECT")
    scan_id = payload.get("scan_id")
    r = obj(payload.get("analysis", payload), "ANALYSIS_OBJECT")
    need(r.get("schema_version") == "m2.3-v1" and
         r.get("source_schema_version") == "m2.2-v1", "SCHEMA")
    status = r.get("scanner_status")
    need(status in ("completed", "partial"), "SCANNER_STATUS")
    need(r.get("metadata_mode") in ("online", "offline"), "METADATA_MODE")
    fs = arr(r.get("findings"), "FINDINGS_ARRAY")
    s = obj(r.get("summary"), "SUMMARY_OBJECT")
    inv = obj(r.get("inventory_summary"), "INVENTORY_OBJECT")
    raw_n = count(s.get("source_findings"), "SOURCE_COUNT")
    n = count(s.get("processed_findings"), "PROCESSED_COUNT")
    collapsed = count(s.get("collapsed_duplicates"), "COLLAPSED_COUNT")
    need(n == len(fs) and raw_n == n + collapsed, "FINDING_COUNTS")
    need(raw_n <= MAX_FINDINGS, "FINDING_LIMIT")
    for k in ("metadata_fetched", "metadata_unavailable", "with_reported_fix"):
        count(s.get(k), "SUMMARY_COUNT")
    for k in ("total_dependencies", "direct_dependencies", "transitive_dependencies",
              "unknown_dependencies", "total_findings", "matched_findings",
              "unmatched_findings", "ambiguous_findings"):
        count(inv.get(k), "INVENTORY_COUNT")
    need(inv["total_dependencies"] == sum(inv[k+"_dependencies"] for k in RELATION),
         "INVENTORY_DEPENDENCY_COUNTS")
    need(inv["total_findings"] == raw_n == sum(inv[k+"_findings"] for k in MATCH),
         "INVENTORY_FINDING_COUNTS")
    severities, priorities, matches = Counter(), Counter(), Counter()
    seen, lineage = set(), {}
    review = Counter()
    fixes = 0
    for f in fs:
        f = obj(f, "FINDING_OBJECT")
        for k in KEY:
            string(f.get(k, "") if k in ("ecosystem", "manifest") else f.get(k),
                   "IDENTITY_FIELD", empty=True)
        need(f["match_status"] in MATCH and f["relationship"] in RELATION, "MATCH_RELATION")
        if f["match_status"] == "matched":
            need(all(f.get(k) for k in ("package_name", "installed_version", "manifest", "ecosystem")),
                 "MATCHED_IDENTITY_MISSING")
        else:
            need(f["relationship"] == "unknown" and not f.get("manifest") and
                 not f.get("ecosystem"), "UNVERIFIED_MATCH_METADATA")
            review["unmatched_or_ambiguous"] += 1
        if not f["package_name"] or not f["installed_version"]:
            review["missing_package_identity"] += 1
        primary = f["primary_advisory_id"]
        aliases = unique_strings(f.get("advisory_ids"), "ADVISORY_ALIASES")
        source_advisories = unique_strings(f.get("source_vulnerability_ids"), "SOURCE_ADVISORIES")
        for a in aliases + source_advisories + ([primary] if primary else []):
            advisory(a)
        need((primary in aliases) if aliases else primary == "", "PRIMARY_ADVISORY")
        if not primary:
            review["missing_advisory"] += 1
        fid = string(f.get("id"), "FINDING_ID")
        need(fid == stable_id(f) and fid not in seen, "STABLE_ID")
        seen.add(fid)
        sources = unique_strings(f.get("source_finding_ids"), "SOURCE_IDS")
        need(bool(sources), "SOURCE_IDS")
        for sid in sources:
            need(sid not in lineage, "SOURCE_ID_REUSED")
            lineage[sid] = f
        matches[f["match_status"]] += len(sources)
        severity = f.get("severity")
        need(isinstance(severity, str) and severity in SEVERITIES and
             f.get("priority") == SEVERITIES[severity], "SEVERITY_PRIORITY")
        string(f.get("severity_source"), "SEVERITY_SOURCE")
        need(f.get("metadata_status") in ("offline", "unavailable", "fetched"), "METADATA_STATUS")
        if severity == "UNKNOWN":
            review["unknown_severity"] += 1
        severities[severity] += 1
        priorities[f["priority"]] += 1
        versions = unique_strings(f.get("fixed_versions"), "FIX_VERSIONS")
        single = string(f.get("fixed_version", ""), "FIX_VERSION", empty=True)
        evidence = string(f.get("fix_evidence"), "FIX_EVIDENCE")
        if versions:
            fixes += 1
            need(not evidence.startswith("not available") and
                 (evidence == "reported by M2.2 scanner" or
                  evidence == "multiple source records; review reported OSV fixed versions" or
                  evidence == "OSV affected[].ranges[].events[].fixed for matching package; installed-version range not independently verified"),
                 "FIX_PROVENANCE")
            need(single == (versions[0] if len(versions) == 1 else ""), "PRIMARY_FIX")
            review["reported_fix_not_verified_upgrade"] += 1
        else:
            need(not single, "PRIMARY_FIX")
            review["no_reported_fix"] += 1
    need(len(lineage) == raw_n, "SOURCE_TRACE_COUNT")
    need(all(matches[k] == inv[k+"_findings"] for k in MATCH), "MATCH_COUNTS")
    need(fixes == s["with_reported_fix"], "FIX_COUNT")
    checked_counts(s.get("severity_counts"), severities, SEVERITIES, "SEVERITY_COUNTS")
    checked_counts(s.get("priority_counts"), priorities, SEVERITIES.values(), "PRIORITY_COUNTS")
    if status == "partial":
        review["partial_scan"] = 1
    if not fs:
        review["zero_findings_not_proof_of_safety"] = 1
    if s["metadata_unavailable"]:
        review["metadata_unavailable"] = s["metadata_unavailable"]
    if source is not None:
        cross_source(r, obj(source, "SOURCE_REPORT"), lineage)
    if pages is not None:
        cross_persisted(scan_id, fs, pages)
    return {"validation": "PASS_WITH_REVIEW" if review else "PASS",
            "schema": "m2-p4-t01-v1", "source_findings": raw_n,
            "processed_findings": n, "reported_fixes": fixes,
            "source_crosscheck": "PASS" if source is not None else "NOT_RUN",
            "persisted_export_crosscheck": "PASS" if pages is not None else "NOT_RUN",
            "review": dict(sorted(review.items()))}


def cross_source(r, source, lineage):
    need(source.get("schema_version") == "m2.2-v1" and
         source.get("scanner_status") == r["scanner_status"], "SOURCE_SCHEMA_STATUS")
    need(source.get("summary") == r["inventory_summary"], "SOURCE_SUMMARY")
    inventory = obj(source.get("inventory"), "SOURCE_INVENTORY")
    need(inventory.get("schema_version") == "m2.1-v1", "SOURCE_INVENTORY_SCHEMA")
    deps = arr(inventory.get("dependencies"), "SOURCE_DEPENDENCIES")
    manifests = set(unique_strings(inventory.get("manifests"), "SOURCE_MANIFESTS"))
    need(bool(manifests), "SOURCE_MANIFESTS")
    inventory_counts = Counter()
    exact = {}
    go_versions = {}
    for d in deps:
        d = obj(d, "SOURCE_DEPENDENCY")
        for k in ("name", "ecosystem", "manifest", "relationship"):
            string(d.get(k), "SOURCE_DEPENDENCY")
        string(d.get("version", ""), "SOURCE_DEPENDENCY", empty=True)
        need(d["relationship"] in RELATION and d["manifest"] in manifests, "SOURCE_DEPENDENCY")
        inventory_counts[d["relationship"]] += 1
        v = d.get("version", "")
        if d["ecosystem"] == "go":
            go_versions.setdefault((d["name"], v.removeprefix("v")), []).append(d)
        else:
            exact.setdefault((d["name"], v), []).append(d)
    inv_summary = obj(inventory.get("summary"), "SOURCE_INVENTORY_COUNTS")
    need(count(inv_summary.get("total"), "SOURCE_INVENTORY_COUNTS") == len(deps) ==
         r["inventory_summary"]["total_dependencies"], "SOURCE_INVENTORY_COUNTS")
    for k in RELATION:
        need(count(inv_summary.get(k), "SOURCE_INVENTORY_COUNTS") == inventory_counts[k] ==
             r["inventory_summary"][k+"_dependencies"], "SOURCE_INVENTORY_COUNTS")
    seen = set()
    raw_advisories = {}
    for entry in arr(source.get("findings"), "SOURCE_FINDINGS"):
        entry = obj(entry, "SOURCE_ENTRY")
        raw = obj(entry.get("finding"), "SOURCE_FINDING")
        sid = string(raw.get("id"), "RAW_ID")
        need(sid in lineage and sid not in seen, "RAW_ID_MISMATCH")
        seen.add(sid)
        f = lineage[sid]
        for k in ("package_name", "installed_version"):
            need(raw.get(k, "") == f[k], "SOURCE_PACKAGE_VERSION")
        candidates = []
        if f["package_name"] and f["installed_version"]:
            a = exact.get((f["package_name"], f["installed_version"]), [])
            b = go_versions.get((f["package_name"], f["installed_version"].removeprefix("v")), [])
            candidate_count = len(a) + len(b)
            if candidate_count == 1:
                candidates = a or b
        else:
            candidate_count = 0
        expected = ("matched" if candidate_count == 1 else
                    "ambiguous" if candidate_count else "unmatched")
        need(f["match_status"] == expected, "SOURCE_INVENTORY_MATCH")
        if expected == "matched":
            need(all(f.get(k) == candidates[0][k]
                     for k in ("ecosystem", "manifest", "relationship")), "SOURCE_INVENTORY_MATCH")
        for k in ("match_status", "relationship", "ecosystem", "manifest"):
            need(entry.get(k, "") == f.get(k, ""), "SOURCE_MATCH_METADATA")
        ids = raw_advisories.setdefault(f["id"], set())
        if raw.get("vulnerability_id"):
            aid = string(raw["vulnerability_id"], "SOURCE_ADVISORY_MISMATCH")
            ids.add(aid)
            need(aid in f["source_vulnerability_ids"], "SOURCE_ADVISORY_MISMATCH")
    need(seen == set(lineage), "SOURCE_COVERAGE")
    for f in r["findings"]:
        need(raw_advisories.get(f["id"], set()) == set(f["source_vulnerability_ids"]),
             "SOURCE_ADVISORY_MISMATCH")


def cross_persisted(scan_id, fs, pages):
    need(isinstance(scan_id, str) and bool(scan_id), "SCAN_ID_REQUIRED")
    need(all(f["package_name"] and f["installed_version"] and f["primary_advisory_id"]
             for f in fs), "PERSISTED_IDENTITY_REQUIRED")
    pages = pages if isinstance(pages, list) else [pages]
    need(bool(pages), "PAGES_REQUIRED")
    expected = {sha("dependency|" + f["id"] + "|" + f["package_name"] + "|" +
                    f["installed_version"] + "|"): f for f in fs}
    seen, row_ids = set(), set()
    offset = 0
    for page in pages:
        page = obj(page, "PAGE_OBJECT")
        need(page.get("scan_id") == scan_id, "PAGE_SCAN_ID")
        need(count(page.get("total"), "PAGE_TOTAL") == len(fs), "PAGE_TOTAL")
        need(count(page.get("offset"), "PAGE_OFFSET") == offset, "PAGE_OFFSET")
        limit = count(page.get("limit"), "PAGE_LIMIT")
        items = arr(page.get("findings"), "PAGE_FINDINGS")
        need(0 < limit <= 100 and len(items) == min(limit, len(fs)-offset), "PAGE_LENGTH")
        need(offset < len(fs) or (offset == 0 and len(pages) == 1), "EXTRA_PAGE")
        for row in items:
            row = obj(row, "ROW_OBJECT")
            rid = string(row.get("id"), "ROW_ID")
            fp = string(row.get("fingerprint"), "ROW_FINGERPRINT")
            need(rid not in row_ids and fp in expected and fp not in seen, "ROW_IDENTITY")
            row_ids.add(rid)
            seen.add(fp)
            f = expected[fp]
            need(row.get("scan_id") == scan_id and row.get("scanner_type") == "dependency"
                 and row.get("category") == "dependency", "ROW_SCOPE")
            for db, report in (("package_name", "package_name"),
                               ("installed_version", "installed_version"),
                               ("vulnerability_id", "primary_advisory_id"),
                               ("fixed_version", "fixed_version"), ("severity", "severity")):
                value = row.get(db)
                need(("" if value is None else value) == f.get(report, ""), "ROW_FIELD_MISMATCH")
        offset += len(items)
    need(seen == set(expected), "PERSISTED_COVERAGE")


def reject_duplicate_keys(pairs):
    result = {}
    for k, v in pairs:
        need(k not in result, "DUPLICATE_JSON_KEY")
        result[k] = v
    return result


def load(path):
    with open(path, "rb") as fp:
        info = os.fstat(fp.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_BYTES, "INPUT_SIZE_TYPE")
        data = fp.read(MAX_BYTES + 1)
        need(len(data) <= MAX_BYTES, "INPUT_SIZE_TYPE")
    return json.loads(data, object_pairs_hook=reject_duplicate_keys,
                      parse_constant=lambda _: need(False, "INVALID_JSON_NUMBER"))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def local_getter(base, token, *, allow_unauthenticated=False):
    try:
        parsed = urllib.parse.urlsplit(base)
        port = parsed.port
    except ValueError:
        raise InvalidReport("LOCAL_API_URL") from None
    need(parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "::1") and
         not parsed.username and not parsed.password and not parsed.query and not parsed.fragment
         and parsed.path in ("", "/") and port is not None, "LOCAL_API_URL")
    need((allow_unauthenticated and token == "") or
         (isinstance(token, str) and bool(re.fullmatch(r"[!-~]{32,4096}", token))
          and "," not in token), "LOCAL_API_TOKEN")
    # Explicitly disable proxies and redirects so credentials never leave loopback.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    deadline = time.monotonic() + MAX_API_SECONDS
    remaining = MAX_API_BYTES

    def get(path):
        nonlocal remaining
        need(isinstance(path, str) and path.startswith("/api/v1/") and not path.startswith("//")
             and ".." not in path and chr(92) not in path and "#" not in path, "API_PATH")
        need(time.monotonic() < deadline, "API_DEADLINE")
        req = urllib.request.Request(base.rstrip("/") + path, method="GET",
                                     headers={"Authorization": "Bearer " + token} if token else {})
        try:
            with opener.open(req, timeout=min(20, max(0.1, deadline-time.monotonic()))) as res:
                chunks = []
                while True:
                    need(time.monotonic() < deadline, "API_DEADLINE")
                    chunk = res.read1(min(65536, remaining + 1))
                    remaining -= len(chunk)
                    need(remaining >= 0, "API_INPUT_SIZE")
                    if not chunk:
                        break
                    chunks.append(chunk)
                return json.loads(b"".join(chunks), object_pairs_hook=reject_duplicate_keys,
                                  parse_constant=lambda _: need(False, "INVALID_JSON_NUMBER"))
        except urllib.error.HTTPError as exc:
            raise InvalidReport("API_HTTP_" + str(exc.code)) from None
        except (TimeoutError, socket.timeout):
            raise InvalidReport("API_TIMEOUT") from None
        except (OSError, ValueError):
            raise InvalidReport("API_UNAVAILABLE_OR_INVALID") from None
    return get


def fetch_existing(scan_id, get):
    try:
        need(str(uuid.UUID(scan_id)) == scan_id, "SCAN_ID_FORMAT")
    except ValueError:
        raise InvalidReport("SCAN_ID_FORMAT") from None
    path = "/api/v1/scans/" + scan_id
    analysis = obj(get(path + "/dependency-analysis"), "API_ANALYSIS")
    need(analysis.get("scan_id") == scan_id, "PAGE_SCAN_ID")
    metrics = validate(analysis)
    total = metrics["processed_findings"]
    need(total <= 10000, "API_RESULT_LIMIT")
    pages = []
    for offset in range(0, max(total, 1), 100):
        page = obj(get(path + "/findings?scanner_type=dependency&limit=100&offset=" +
                       str(offset)), "PAGE_OBJECT")
        need(page.get("scan_id") == scan_id and
             count(page.get("total"), "PAGE_TOTAL") == total and
             count(page.get("offset"), "PAGE_OFFSET") == offset and
             count(page.get("limit"), "PAGE_LIMIT") == 100, "API_PAGE_MISMATCH")
        need(len(arr(page.get("findings"), "PAGE_FINDINGS")) == min(100, total-offset),
             "PAGE_LENGTH")
        pages.append(page)
    return analysis, pages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--analysis", help="M2.3 report or API wrapper")
    mode.add_argument("--scan-id", help="read an EXISTING authorized scan from loopback API")
    parser.add_argument("--url", default="http://127.0.0.1:8085", help="literal loopback HTTP origin")
    parser.add_argument("--source", help="optional matching M2.2 report")
    parser.add_argument("--persisted", help="optional complete ordered findings API pages (JSON)")
    args = parser.parse_args()
    try:
        source = load(args.source) if args.source else None
        if args.scan_id:
            need(not args.persisted, "CHOOSE_API_OR_EXPORTED_PAGES")
            analysis, pages = fetch_existing(args.scan_id, local_getter(
                args.url, os.environ.get("DEPSCOPE_DEMO_API_TOKEN", "")))
        else:
            analysis = load(args.analysis)
            pages = load(args.persisted) if args.persisted else None
        result = validate(analysis, source, pages)
    except InvalidReport as exc:
        print(json.dumps({"validation": "FAIL", "code": str(exc)}), file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        print(json.dumps({"validation": "FAIL", "code": "INPUT_INVALID"}), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

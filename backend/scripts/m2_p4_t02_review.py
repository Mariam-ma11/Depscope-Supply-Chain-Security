"""Independent severity and dedup acceptance oracle for M2.3 + matching M2.2."""
from collections import defaultdict, Counter
import m2_p4_t01_validate as qa

RANK = {s: i for i, s in enumerate(reversed(tuple(qa.SEVERITIES)))}


def review(analysis, source=None):
    out = qa.validate(analysis, source)
    report = analysis.get("analysis", analysis)
    groups = report["findings"]
    alias_owner = {}
    overlaps = set()
    for f in groups:
        # Do not combine findings across versions, manifests, ecosystems or match context.
        scope = tuple(f.get(k, "") for k in qa.KEY[:-1])
        ids = f["advisory_ids"]
        if ids:
            ordered = sorted(ids)
            expected = next((a for p in ("CVE-", "GHSA-", "GO-")
                             for a in ordered if a.upper().startswith(p)), ordered[0])
            qa.need(f["primary_advisory_id"] == expected, "PRIMARY_ALIAS_ORDER")
        for alias in ids:
            key = (scope, alias.upper())
            previous = alias_owner.setdefault(key, f["id"])
            if previous != f["id"]:
                overlaps.add(key)
    if source is not None:
        raw = {e["finding"]["id"]: e["finding"] for e in source["findings"]}
        for f in groups:
            severities = [raw[x].get("severity") for x in f["source_finding_ids"]]
            qa.need(all(isinstance(s, str) and s in RANK for s in severities), "RAW_SEVERITY")
            maximum = max(severities, key=RANK.get)
            qa.need(RANK[f["severity"]] >= RANK[maximum], "SEVERITY_DOWNGRADE")
            # Known scanner severities are never replaced. UNKNOWN may gain
            # verified metadata only for a matched package and fetched advisory.
            can_enrich = ("UNKNOWN" in severities and f["match_status"] == "matched"
                          and f["metadata_status"] == "fetched"
                          and report["metadata_mode"] == "online")
            if not can_enrich:
                qa.need(f["severity"] == maximum, "UNSUPPORTED_SEVERITY_UPGRADE")
            elif RANK[f["severity"]] > RANK[maximum]:
                qa.need(f["severity_source"].startswith("osv-"), "SEVERITY_PROVENANCE")
    return {"validation": "PASS_WITH_REVIEW" if overlaps or out["review"] else "PASS",
            "severity_counts": dict(Counter(f["severity"] for f in groups)),
            "collapsed_duplicates": report["summary"]["collapsed_duplicates"],
            "overlapping_aliases_require_review": len(overlaps),
            "raw_severity_crosscheck": "PASS" if source is not None else "NOT_RUN"}


def main():
    import argparse, json, sys
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--analysis", required=True)
    p.add_argument("--source")
    a = p.parse_args()
    try:
        out = review(qa.load(a.analysis), qa.load(a.source) if a.source else None)
        print(json.dumps(out, indent=2))
    except (qa.InvalidReport, OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        print(json.dumps({"validation":"FAIL","code":str(exc) if isinstance(exc, qa.InvalidReport)
                          else "INPUT_INVALID"}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

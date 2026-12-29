"""Report controlled task diagnostics for the disposable local fixture only."""
import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.request

api = os.environ["DEPSCOPE_VERIFY_API"]
if api != "http://127.0.0.1:8090":
    raise SystemExit("Diagnostics only support the isolated local API")
scan = sys.argv[1]
if not re.fullmatch(r"[0-9a-fA-F-]{36}", scan):
    raise SystemExit("Invalid scan identifier")
req = urllib.request.Request(
    f"{api}/api/v1/scans/{scan}/tasks",
    headers={"Authorization": "Bearer " + os.environ["DEPSCOPE_DEMO_API_TOKEN"]},
)
with urllib.request.urlopen(req, timeout=20) as r:
    report = json.load(r)
if report["scan_id"] != scan:
    raise SystemExit("Unexpected task scope")
workspace = pathlib.Path(os.environ["DEPSCOPE_SCAN_WORKSPACE"])
# Only reproduce scanner CLI failures against the exact generated fixture.
if set(p.name for p in workspace.iterdir()) != {".git", "go.mod", "go.sum", "main.go", "package.json", "package-lock.json"}:
    raise SystemExit("Refusing diagnostics on non-fixture workspace")
env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "XDG_CACHE_HOME", "XDG_CONFIG_HOME") if k in os.environ}
cmds = {
    "dependency": ["osv-scanner", "scan", "source", "-r", "--format=json", "--no-call-analysis=go", str(workspace)],
    "sbom": ["syft", "scan", "dir:"+str(workspace), "-o", "cyclonedx-json", "--quiet"],
    "container": ["trivy", "image", "--quiet", "--format", "json", "--scanners", "vuln,misconfig", "--image-config-scanners", "misconfig", os.environ["DEPSCOPE_CONTAINER_IMAGE"]],
}
for t in report["tasks"]:
    kind, status, code = t["scanner_type"], t["status"], t.get("error_code") or "none"
    if kind not in ("dependency", "sbom", "secret", "container") or status not in ("pending", "queued", "running", "completed", "partial", "failed"):
        continue
    code = code if re.fullmatch(r"[A-Z_]{1,40}", code) else "none"
    print(f"Task {kind}: {status} ({code})", flush=True)
    if status != "failed" or code != "SCANNER_FAILED" or kind not in cmds:
        continue
    try:
        p = subprocess.run(cmds[kind], capture_output=True, env=env, timeout=180)
        try:
            data = json.loads(p.stdout)
            json_valid = isinstance(data, dict)
        except (ValueError, UnicodeError):
            json_valid = False
        # Never print raw stdout/stderr, tokens, potential evidence or paths.
        message = p.stderr.decode("utf-8", "replace").lower()
        categories = [
            (("too many requests", "toomanyrequests", "rate limit", "429"), "registry_or_api_rate_limit"),
            (("unknown flag", "flag provided but not defined", "unknown option", "invalid argument"), "incompatible_cli_option"),
            (("certificate", "x509", "tls"), "tls_or_certificate"),
            (("unauthorized", "denied", "401", "403"), "registry_or_api_access_denied"),
            (("connection", "timeout", "deadline", "no such host", "network"), "network_or_timeout"),
            (("no package", "no lockfiles", "no supported"), "missing_fixture_inventory"),
            (("database", "db update"), "scanner_database"),
        ]
        flags = [label for patterns, label in categories if any(x in message for x in patterns)]
        print(f"Fixture CLI {kind}: exit={p.returncode}, valid_json={json_valid}, categories={','.join(flags) or 'unclassified'}", flush=True)
    except subprocess.TimeoutExpired:
        print(f"Fixture CLI {kind}: diagnostic timed out", flush=True)

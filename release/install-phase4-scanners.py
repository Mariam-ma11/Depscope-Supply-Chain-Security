"""Install pinned Linux/amd64 scanner binaries; verify archive and executable bytes."""
import hashlib
import json
import os
import pathlib
import shutil
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
import http.client
import time

ROOT = pathlib.Path(__file__).resolve().parent
LIMIT = 250 * 1024 * 1024

def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def copy_bounded(source, target):
    total = 0
    with target.open("wb") as out:
        while block := source.read(1024 * 1024):
            total += len(block)
            if total > LIMIT:
                raise ValueError("scanner size limit exceeded")
            out.write(block)

def install(destination):
    if sys.platform != "linux" or os.uname().machine != "x86_64":
        raise SystemExit("This pinned installer is Linux amd64 only")
    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    manifest = json.loads((ROOT / "scanners-linux-amd64.json").read_text())
    for entry in manifest["scanners"]:
        name = entry["name"]
        url = urllib.parse.urlparse(entry["url"])
        if url.scheme != "https" or url.netloc != "github.com" or "/releases/download/" not in url.path:
            raise ValueError("unexpected release URL")
        if name not in ("osv-scanner", "syft", "gitleaks", "trivy") or entry["binary"] != name:
            raise ValueError("unexpected scanner")
        with tempfile.TemporaryDirectory() as tmp:
            archive = pathlib.Path(tmp) / "download"
            binary = pathlib.Path(tmp) / name
            for attempt in range(3):
                try:
                    with urllib.request.urlopen(entry["url"], timeout=120) as src:
                        if urllib.parse.urlparse(src.geturl()).scheme != "https":
                            raise ValueError("insecure scanner redirect")
                        copy_bounded(src, archive)
                    break
                except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.IncompleteRead):
                    if attempt == 2:
                        raise
                    time.sleep(2 ** (attempt + 1))
            if sha(archive) != entry["download_sha256"]:
                raise ValueError(f"{name}: archive checksum mismatch")
            if url.path.endswith(".tar.gz"):
                with tarfile.open(archive, "r:gz") as tar:
                    matches = [m for m in tar if m.isfile() and pathlib.PurePosixPath(m.name).name == name]
                    if len(matches) != 1 or matches[0].size > LIMIT:
                        raise ValueError(f"{name}: unexpected archive layout")
                    with tar.extractfile(matches[0]) as src:
                        copy_bounded(src, binary)
            else:
                shutil.copyfile(archive, binary)
            if sha(binary) != entry["binary_sha256"]:
                raise ValueError(f"{name}: executable checksum mismatch")
            target = destination / name
            if target.exists() or target.is_symlink():
                raise ValueError(f"{name}: target already exists")
            shutil.copyfile(binary, target)
            target.chmod(0o700)
            print(f"Verified {name} {entry['version']}", flush=True)

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: install-phase4-scanners.py DESTINATION")
    install(pathlib.Path(sys.argv[1]).resolve())

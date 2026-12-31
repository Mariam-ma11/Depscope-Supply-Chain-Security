"""Check Trivy schema and vendor update time before publishing the new generation."""
import datetime as dt
import json
import pathlib
import sys


def check(folder, now):
    meta = folder / "metadata.json"
    db = folder / "trivy.db"
    for file in (meta, db):
        if file.is_symlink() or not file.is_file() or not file.stat().st_size:
            raise ValueError("Missing or empty Trivy data")
    if meta.stat().st_size > 16384:
        raise ValueError("Oversized Trivy metadata")
    record = json.loads(meta.read_bytes())
    if record.get("Version") != 2:
        raise ValueError("Unexpected Trivy DB schema")
    updated = dt.datetime.fromisoformat(record["UpdatedAt"].replace("Z", "+00:00"))
    if updated.tzinfo is None or not -dt.timedelta(minutes=1) <= now - updated <= dt.timedelta(days=7):
        raise ValueError("Trivy DB date is stale or invalid")
    return updated.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


if __name__ == "__main__":
    print(check(pathlib.Path(sys.argv[1]), dt.datetime.now(dt.timezone.utc)))

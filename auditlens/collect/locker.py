"""Evidence locker: where each run is stored, hashed, chained and compared with the previous run.

    <locker>/
      index.json                      one line per run (newest last)
      runs/<run_id>/
        raw/<system>/<target>/*.json  exact API responses (minimised)
        records/<record_id>.json      test results
        rendered/<record_id>.html|png the auditor-friendly view
        manifest.json                 SHA-256 of every file + hash of the previous run's manifest
        drift.json                    what changed since the previous run
        summary.md                    one-page summary

Hash chain: each manifest includes the previous manifest's SHA-256, so deleting or editing an old
run breaks every later link. `verify` recomputes everything.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .render import sha256

SCHEMA = "auditlens.config-evidence/v1"


def load_index(locker: Path) -> list[dict]:
    p = locker / "index.json"
    return json.loads(p.read_text()) if p.exists() else []


def previous_records(locker: Path, index: list[dict]) -> dict[str, dict]:
    if not index:
        return {}
    d = locker / "runs" / index[-1]["run_id"] / "records"
    return {p.stem: json.loads(p.read_text()) for p in d.glob("*.json")} if d.exists() else {}


def drift(prev: dict[str, dict], records: list[dict]) -> dict:
    out = {"newly_failing": [], "fixed": [], "still_failing": [], "new_controls": []}
    for r in records:
        old = prev.get(r["record_id"])
        bad = r["status"] in ("fail", "error")
        if old is None:
            out["new_controls"].append(r["record_id"])
            if bad:
                out["newly_failing"].append(r["record_id"])
        elif bad and old["status"] not in ("fail", "error"):
            out["newly_failing"].append(r["record_id"])
        elif not bad and old["status"] in ("fail", "error"):
            out["fixed"].append(r["record_id"])
        elif bad:
            out["still_failing"].append(r["record_id"])
    return out


def write_manifest(run_dir: Path, run: dict, previous_sha: str | None) -> str:
    files = []
    for p in sorted(run_dir.rglob("*")):
        if p.is_file() and p.name != "manifest.json":
            files.append({"path": str(p.relative_to(run_dir)), "sha256": sha256(p), "bytes": p.stat().st_size})
    manifest = {"schema": SCHEMA, **run, "previous_manifest_sha256": previous_sha, "files": files}
    path = run_dir / "manifest.json"
    path.write_text(json.dumps(manifest, indent=2))
    return sha256(path)


def append_index(locker: Path, entry: dict) -> None:
    idx = load_index(locker)
    idx.append(entry)
    (locker / "index.json").write_text(json.dumps(idx, indent=2))


def verify(locker: Path) -> list[str]:
    """Recompute every file hash and every chain link. Returns a list of problems (empty = intact)."""
    problems, prev_sha = [], None
    for entry in load_index(locker):
        run_dir = locker / "runs" / entry["run_id"]
        mpath = run_dir / "manifest.json"
        if not mpath.exists():
            problems.append(f"{entry['run_id']}: manifest.json missing")
            continue
        if sha256(mpath) != entry["manifest_sha256"]:
            problems.append(f"{entry['run_id']}: manifest.json was changed after the run")
        m = json.loads(mpath.read_text())
        if m.get("previous_manifest_sha256") != prev_sha:
            problems.append(f"{entry['run_id']}: chain broken (previous-run hash does not match)")
        for f in m["files"]:
            p = run_dir / f["path"]
            if not p.exists():
                problems.append(f"{entry['run_id']}: {f['path']} missing")
            elif sha256(p) != f["sha256"]:
                problems.append(f"{entry['run_id']}: {f['path']} was modified")
        prev_sha = entry["manifest_sha256"]
    return problems


def coverage(locker: Path, days: int = 90, now: datetime | None = None) -> dict[str, dict]:
    """Operating effectiveness over a period: for each record, how many runs passed."""
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(days=days)).isoformat()
    out: dict[str, dict] = {}
    for entry in load_index(locker):
        if entry["started_at"] < since:
            continue
        for rid, status in entry.get("statuses", {}).items():
            c = out.setdefault(rid, {"runs": 0, "passed": 0, "first": entry["started_at"], "last": entry["started_at"],
                                     "failures": []})
            c["runs"] += 1
            c["last"] = entry["started_at"]
            if status == "pass":
                c["passed"] += 1
            else:
                c["failures"].append(entry["started_at"][:10])
    return out

"""Turn control failures into tracked work: one GitHub issue per failing control and target.

- A control that fails (or can't be verified) gets an issue, unless one is already open.
- A control that passes again gets its issue closed, with a comment pointing at the passing run.
Issues are found by a hidden marker, so titles can be edited freely.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import locker
from .core import http

API = "https://api.github.com"
LABEL = "control-failure"


def _h(token: str) -> dict:
    return {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json"}


def _req(method, url, token, body=None):
    data = json.dumps(body).encode() if body is not None else None
    return http(url, _h(token), method, data)[0]


def marker(record_id: str) -> str:
    return f"<!-- auditlens-control:{record_id} -->"


def sync(lk: Path, repo: str, token: str, catalog: dict, run_url: str = "") -> int:
    if not token:
        print("GITHUB_TOKEN is not set; skipping issue sync.")
        return 0
    idx = locker.load_index(lk)
    if not idx:
        print("Locker is empty.")
        return 0
    run_id = idx[-1]["run_id"]
    run_dir = lk / "runs" / run_id
    records = [json.loads(p.read_text()) for p in (run_dir / "records").glob("*.json")]
    open_issues = _req("GET", f"{API}/repos/{repo}/issues?state=open&labels={LABEL}&per_page=100", token) or []
    by_marker = {}
    for i in open_issues:
        for line in (i.get("body") or "").splitlines():
            if line.startswith("<!-- auditlens-control:"):
                by_marker[line.strip()] = i
    opened = closed = 0
    for r in records:
        m = marker(r["record_id"])
        existing = by_marker.get(m)
        bad = r["status"] in ("fail", "error")
        c = catalog.get(r["control_id"], {})
        if bad and not existing:
            exc = [x for x in r.get("population", []) if x.get("_ok") is False]
            rows = "\n".join("- " + ", ".join(f"{k}: {v}" for k, v in x.items() if k != "_ok") for x in exc[:20])
            body = (f"{m}\n**{r['control_id']} · {c.get('title', '')}** is "
                    f"{'failing' if r['status'] == 'fail' else 'not verified'} on `{r['target']}`.\n\n"
                    f"**Result:** {r['summary']}\n\n**Test:** {c.get('test', '')}\n\n"
                    + (f"**Exceptions:**\n{rows}\n\n" if rows else "")
                    + f"Evidence: run `{run_id}`, record `{r['record_id']}`" + (f" ({run_url})" if run_url else "") + ".\n\n"
                    "This issue closes automatically when the control passes again.")
            _req("POST", f"{API}/repos/{repo}/issues", token,
                 {"title": f"[{r['control_id']}] {c.get('title', 'Control failing')} — {r['target']}", "body": body,
                  "labels": [LABEL]})
            opened += 1
        elif not bad and existing:
            _req("POST", f"{API}/repos/{repo}/issues/{existing['number']}/comments", token,
                 {"body": f"✅ Passing again in run `{run_id}`: {r['summary']}"})
            _req("PATCH", f"{API}/repos/{repo}/issues/{existing['number']}", token,
                 {"state": "closed", "state_reason": "completed"})
            closed += 1
    # Issues for records this run no longer produces (a target renamed or removed from the
    # config, e.g. a placeholder like YOUR_OKTA_DOMAIN) would otherwise stay open forever.
    current = {marker(r["record_id"]) for r in records}
    for m, issue in by_marker.items():
        if m not in current:
            _req("POST", f"{API}/repos/{repo}/issues/{issue['number']}/comments", token,
                 {"body": f"➖ Closing: run `{run_id}` no longer collects this record "
                          "(its target was renamed or removed from the evidence config)."})
            _req("PATCH", f"{API}/repos/{repo}/issues/{issue['number']}", token,
                 {"state": "closed", "state_reason": "not_planned"})
            closed += 1
    print(f"Issues: {opened} opened, {closed} closed.")
    return 0

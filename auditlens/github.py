"""Post or update the AuditLens comment on a pull request."""
from __future__ import annotations

import json
import os

from .http import request_json
from .report import MARKER

API = "https://api.github.com"


def pr_number_from_event() -> int | None:
    path = os.environ.get("GITHUB_EVENT_PATH")
    if not path or not os.path.exists(path):
        return None
    with open(path) as fh:
        event = json.load(fh)
    return (event.get("pull_request") or {}).get("number")


def upsert_comment(repo: str, pr: int, body: str, token: str) -> str:
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    comments = request_json(f"{API}/repos/{repo}/issues/{pr}/comments?per_page=100", headers=headers)
    for c in comments:
        if MARKER in (c.get("body") or ""):
            request_json(f"{API}/repos/{repo}/issues/comments/{c['id']}", method="PATCH",
                         body={"body": body}, headers=headers)
            return "updated"
    request_json(f"{API}/repos/{repo}/issues/{pr}/comments", method="POST", body={"body": body}, headers=headers)
    return "created"


def post_suggestions(repo: str, pr: int, suggestions: list, token: str, render) -> int:
    """Post one-click fixes as a single PR review. Suggestions already posted on an earlier run
    (same file, line and fix) are skipped, so re-runs don't pile up duplicate comments."""
    if not suggestions:
        return 0
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    existing = request_json(f"{API}/repos/{repo}/pulls/{pr}/comments?per_page=100", headers=headers)
    posted = {c.get("body", "").split("-->")[0] for c in existing if "auditlens-suggestion:" in (c.get("body") or "")}
    new = [s for s in suggestions if f"<!-- auditlens-suggestion:{s.key()} " not in posted]
    if not new:
        return 0
    comments = [{"path": s.file, "line": s.line, "side": "RIGHT", "body": render(s)} for s in new]
    request_json(f"{API}/repos/{repo}/pulls/{pr}/reviews", method="POST", headers=headers, body={
        "event": "COMMENT", "comments": comments,
        "body": f"🛠️ AuditLens: {len(new)} one-click fix{'es' if len(new) != 1 else ''}. "
                "Review each suggestion and click **Commit suggestion** to apply it.",
    })
    return len(new)

"""Core types for automated configuration evidence.

A collector reads a system's configuration through its API (read-only), saving every raw
response as it goes. Control tests then turn those snapshots into one EvidenceRecord per
control and target: the result, the full population tested, the exceptions, and exactly which
API calls produced the data, so an auditor can reproduce it.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

USER_AGENT = "AuditLens-Evidence/1.0"


@dataclass
class EvidenceRecord:
    control_id: str
    system: str
    target: str                       # repo name, Okta domain, AWS account
    status: str                       # pass | fail | error | not_applicable
    summary: str                      # one line an auditor can read
    columns: list[str] = field(default_factory=list)
    population: list[dict] = field(default_factory=list)   # every item tested; "_ok" marks pass/fail per row
    parameters: dict = field(default_factory=dict)          # thresholds the test used
    sources: list[dict] = field(default_factory=list)       # raw snapshot files + the request that made each
    collected_at: str = ""
    record_id: str = ""

    def __post_init__(self):
        if not self.record_id:
            safe = re.sub(r"[^A-Za-z0-9._-]+", "_", self.target)
            self.record_id = f"{self.control_id}__{safe}"

    @property
    def exceptions(self) -> list[dict]:
        return [r for r in self.population if r.get("_ok") is False]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["population_count"] = len(self.population)
        d["exception_count"] = len(self.exceptions)
        return d


class Snapshots:
    """Saves each raw API response to disk and remembers the request that produced it."""

    def __init__(self, root: Path, system: str, target: str):
        self.dir = root / "raw" / system / re.sub(r"[^A-Za-z0-9._-]+", "_", target)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.system, self.target = system, target
        self.index: dict[str, dict] = {}

    def save(self, name: str, data, request: str) -> dict:
        path = self.dir / f"{name}.json"
        path.write_text(json.dumps(data, indent=2, sort_keys=True, default=str))
        ref = {"name": name, "file": str(path), "request": request,
               "retrieved_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        self.index[name] = ref
        return ref

    def refs(self, *names: str) -> list[dict]:
        return [self.index[n] for n in names if n in self.index]


class HttpError(RuntimeError):
    def __init__(self, status: int, url: str, body: str, headers: dict | None = None):
        super().__init__(f"HTTP {status} from {url}: {body[:300]}")
        self.status, self.body, self.headers = status, body, headers or {}


def http(url: str, headers: dict | None = None, method: str = "GET", data: bytes | None = None,
         timeout: int = 30) -> tuple[object, dict, int]:
    """Returns (parsed JSON or None, response headers, status). Raises HttpError on 4xx/5xx."""
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", USER_AGENT)
    req.add_header("Accept", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode()
            return (json.loads(raw) if raw.strip() else None), dict(resp.headers), resp.status
    except urllib.error.HTTPError as e:
        raise HttpError(e.code, url, e.read().decode(errors="ignore"), dict(e.headers or {})) from e


def next_link(headers: dict) -> str | None:
    """RFC 5988 Link header pagination (GitHub and Okta both use it)."""
    link = headers.get("Link") or headers.get("link") or ""
    for part in link.split(","):
        m = re.search(r'<([^>]+)>\s*;\s*rel="next"', part)
        if m:
            return m.group(1)
    return None


def paginate(url: str, headers, max_pages: int = 50) -> list:
    """headers: a dict, or a function(url) -> dict for schemes that sign every request (DPoP)."""
    out: list = []
    for _ in range(max_pages):
        data, hdrs, _ = http(url, headers(url) if callable(headers) else headers)
        out.extend(data or [])
        url = next_link(hdrs)
        if not url:
            break
    return out


def days_since(ts: str | None, now: datetime) -> int | None:
    if not ts or ts in ("N/A", "no_information", "not_supported"):
        return None
    try:
        t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return (now - t).days


def error_record(control_id: str, system: str, target: str, err: Exception, now: datetime) -> EvidenceRecord:
    """A failed collection is evidence too: it shows the control could not be verified."""
    msg = str(err)
    hint = ""
    if "invalid_client" in msg or "signature is invalid" in msg:
        hint = " The private key does not match the public key saved in the app (or the key isn't active)."
    elif "403" in msg and "Okta" not in msg and "custom admin role" not in msg:
        hint = " The read-only credential is missing a permission for this call."
    elif "401" in msg:
        hint = " The credential was rejected or has expired."
    elif "explicit deny" in msg and "service control policy" in msg:
        hint = " An AWS Organizations service control policy blocks this call, whatever the role allows."
    elif "AccessDenied" in msg:
        hint = " The read-only role is missing a permission for this call."
    return EvidenceRecord(control_id, system, target, "error",
                          f"Could not collect evidence: {msg[:600]}.{hint}",
                          collected_at=now.isoformat(timespec="seconds"))

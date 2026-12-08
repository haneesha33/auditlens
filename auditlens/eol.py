"""End-of-life runtimes and base images.

Software past end of life gets no security patches, so every future CVE in it stays open for good.
This checks Docker base images (FROM lines) and version pins (.python-version, .nvmrc,
runtime.txt) added in the change against endoflife.date, and offers a one-click upgrade to the
newest supported release line.
"""
from __future__ import annotations

import re
from datetime import date, timedelta
from pathlib import Path

from .fixes import Suggestion
from .http import request_json
from .models import Finding

API = "https://endoflife.date/api/{product}.json"
SOON_DAYS = 90

# Docker image name -> endoflife.date product
IMAGES = {
    "python": "python", "node": "nodejs", "ubuntu": "ubuntu", "debian": "debian", "alpine": "alpine",
    "golang": "go", "eclipse-temurin": "eclipse-temurin", "openjdk": "eclipse-temurin", "nginx": "nginx",
    "postgres": "postgresql", "redis": "redis", "mysql": "mysql", "ruby": "ruby", "php": "php",
}
FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(?:docker\.io/)?(?:library/)?([a-z0-9\-]+):([A-Za-z0-9.\-_]+)", re.I)
PIN_FILES = {".python-version": "python", ".nvmrc": "nodejs", "runtime.txt": "python"}


def _cycle_for(tag: str, cycles: list[dict]) -> dict | None:
    """Match a tag like '3.8-slim', '16-alpine', '18.04' or 'buster' to a release cycle."""
    for c in cycles:                                      # codenames (debian 'bookworm', ubuntu 'jammy')
        if c.get("codename") and str(c["codename"]).lower().split()[0] in tag.lower():
            return c
    m = re.match(r"v?(\d+(?:\.\d+)?)", tag)
    if not m:
        return None
    v = m.group(1)
    for c in cycles:
        if str(c.get("cycle")) == v:
            return c
    major = v.split(".")[0]                               # '16.20' -> cycle '16'
    return next((c for c in cycles if str(c.get("cycle")) == major), None)


def _eol_date(c: dict) -> date | None:
    e = c.get("eol")
    if e is True:
        return date.min
    if isinstance(e, str):
        try:
            return date.fromisoformat(e)
        except ValueError:
            return None
    return None


def _newest_supported(cycles: list[dict], today: date) -> dict | None:
    for c in cycles:                                      # API lists newest first
        d = _eol_date(c)
        if d is None or d > today + timedelta(days=SOON_DAYS):
            return c
    return None


def _targets(added: dict[str, list[tuple[int, str]]]) -> list[tuple[str, int, str, str, str]]:
    """(file, line, text, product, tag) for every pinned runtime in added lines."""
    out = []
    for path, lines in added.items():
        name = Path(path).name
        for ln, text in lines:
            if name.lower().startswith("dockerfile") or name.endswith(".dockerfile"):
                m = FROM_RE.match(text)
                if m and m.group(1).lower() in IMAGES:
                    out.append((path, ln, text, IMAGES[m.group(1).lower()], m.group(2)))
            elif name in PIN_FILES and text.strip():
                out.append((path, ln, text, PIN_FILES[name], text.strip().replace("python-", "")))
    return out


def scan(added, warnings: list[str], offline: bool = False, fetch=None,
         today: date | None = None) -> tuple[list[Finding], list[Suggestion]]:
    targets = _targets(added)
    if not targets:
        return [], []
    if offline:
        warnings.append(f"Offline mode: {len(targets)} runtime/base-image version(s) not checked for end of life.")
        return [], []
    fetch = fetch or (lambda product: request_json(API.format(product=product), timeout=20))
    today = today or date.today()
    cache: dict[str, list[dict]] = {}
    findings, suggestions = [], []
    for path, ln, text, product, tag in targets:
        try:
            cycles = cache.setdefault(product, fetch(product))
        except Exception as e:  # noqa: BLE001
            warnings.append(f"endoflife.date unavailable for {product} ({e}); end-of-life check skipped.")
            continue
        c = _cycle_for(tag, cycles)
        eol = _eol_date(c) if c else None
        if not c or eol is None:
            continue
        newest = _newest_supported(cycles, today)
        when = "is past end of life" if eol <= today else f"reaches end of life on {eol}"
        if eol <= today:
            sev = "high"
        elif eol <= today + timedelta(days=SOON_DAYS):
            sev = "medium"
        else:
            continue
        since = "" if eol == date.min else (f" (since {eol})" if eol <= today else "")
        findings.append(Finding(
            title=f"{product} {c['cycle']} {when}{since}", severity=sev, source="eol", control_ids=["AL-11", "AL-12"],
            file=path, line=ln, category="dependency",
            detail=f"`{text.strip()[:120]}`: no security patches after end of life, so future CVEs will never be fixed.",
            fix=(f"Move to {product} {newest['cycle']} (supported" + (f" until {newest['eol']}" if isinstance(newest.get('eol'), str) else "")
                 + ")." if newest else "Move to a supported release line."),
        ))
        if newest and str(newest["cycle"]) != str(c["cycle"]):
            old_code = str(c.get("codename") or "").lower().split(" ")[0]
            new_code = str(newest.get("codename") or "").lower().split(" ")[0]
            if old_code and old_code in tag.lower() and new_code:
                new_tag = tag.lower().replace(old_code, new_code, 1)
            else:
                new_tag = tag.replace(str(c["cycle"]), str(newest["cycle"]), 1)
            new_text = text.replace(f":{tag}", f":{new_tag}") if "FROM" in text.upper() else text.replace(tag, new_tag, 1)
            if new_text != text:
                suggestions.append(Suggestion(path, ln, text, new_text,
                                              f"Upgrade {product} {c['cycle']} → {newest['cycle']} (supported release)",
                                              "Rebuild and run your tests: newer runtimes can change behaviour."))
    return findings, suggestions

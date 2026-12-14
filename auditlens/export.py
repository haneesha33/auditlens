"""Exports for other security tools.

- SARIF 2.1.0: GitHub code scanning (Security tab) and most SAST dashboards read it.
- JSON lines events: one line per finding, attack path and review, shaped for a SIEM
  (Wazuh's JSON decoder reads them as-is; Splunk, Elastic and Sentinel accept JSON lines too).
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from typing import TYPE_CHECKING

from .models import Finding

if TYPE_CHECKING:                      # keeps this module importable without PyYAML (used by lab/pipeline.py)
    from .controls import ControlCatalog

SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _rule_id(f: Finding) -> str:
    base = f.control_ids[0] if f.control_ids else "AL"
    slug = "".join(c if c.isalnum() else "-" for c in f.title.lower())[:48].strip("-")
    return f"{base}/{slug}"


def sarif(findings: list[Finding], cat: "ControlCatalog", version: str = "1.0") -> dict:
    rules, results = {}, []
    for f in findings:
        if not f.file:
            continue
        rid = _rule_id(f)
        refs = cat.refs_inline(f.control_ids)
        rules.setdefault(rid, {
            "id": rid, "name": f.title[:100],
            "shortDescription": {"text": f.title[:200]},
            "fullDescription": {"text": (f.detail or f.title)[:1000]},
            "help": {"text": f"{f.fix}\n\nControls: {', '.join(f.control_ids)} ({refs})",
                     "markdown": f"**Fix:** {f.fix}\n\n**Controls:** {', '.join(f.control_ids)} — {refs}"},
            "properties": {"tags": list(dict.fromkeys(["security", f.category, *f.control_ids])), "security-severity": SECURITY_SEVERITY.get(f.severity, "5.0")},
        })
        fp = hashlib.sha1(f"{rid}|{f.file}|{f.title}".encode()).hexdigest()
        results.append({
            "ruleId": rid, "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.title}. {f.fix}"[:1000]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                "region": {"startLine": max(1, f.line or 1)}}}],
            "partialFingerprints": {"auditlens/v1": fp},
            "properties": {"severity": f.severity, "controls": f.control_ids, "source": f.source},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "AuditLens", "version": version,
                                      "informationUri": "https://github.com/", "rules": list(rules.values())}},
                  "results": results}],
    }


def siem_events(record: dict) -> list[dict]:
    """Flatten an evidence record into SIEM events. Every event carries the same review context."""
    ts = record.get("generated_at") or datetime.now(timezone.utc).isoformat()
    ctx = {"repository": record.get("repository"), "pr": record.get("pr"), "commit": (record.get("head_sha") or "")[:12]}
    events = []
    counts = {s: sum(1 for f in record.get("findings", []) if f.get("severity") == s) for s in ("critical", "high", "medium", "low")}
    verdict = ("blocking" if counts["critical"] or any(p["severity"] == "critical" for p in record.get("attack_paths", []))
               else "needs_attention" if counts["high"] else "pass")
    events.append({"timestamp": ts, "integration": "auditlens", "auditlens": {
        **ctx, "event_type": "review", "verdict": verdict, **{f"count_{k}": v for k, v in counts.items()},
        "attack_paths": len(record.get("attack_paths", [])),
        "failing_controls": [c["id"] for c in record.get("controls", []) if c.get("status") == "fail"],
        "checks": record.get("checks", [])}})
    for f in record.get("findings", []):
        dep = next((d for d in record.get("dependencies", []) if f.get("title", "").endswith(d.get("vuln", "~"))), None)
        events.append({"timestamp": ts, "integration": "auditlens", "auditlens": {
            **ctx, "event_type": "finding", "severity": f.get("severity"), "title": f.get("title"),
            "category": f.get("category"), "source": f.get("source"), "controls": f.get("control_ids", []),
            "file": f.get("file"), "line": f.get("line"),
            "cve": dep.get("vuln") if dep else None, "kev": bool(dep and dep.get("kev")),
            "kev_due": dep.get("kev_due") if dep else None, "epss": dep.get("epss") if dep else None}})
    for p in record.get("attack_paths", []):
        events.append({"timestamp": ts, "integration": "auditlens", "auditlens": {
            **ctx, "event_type": "attack_path", "path_id": p["id"], "name": p["name"], "severity": p["severity"],
            "escalated": p["escalated"], "techniques": [s["technique"] for s in p["steps"]],
            "locations": [s["location"] for s in p["steps"]]}})
    for t in record.get("agent_tools", []):
        if t.get("impact") in ("critical", "high") and not t.get("human_approval"):
            events.append({"timestamp": ts, "integration": "auditlens", "auditlens": {
                **ctx, "event_type": "agent_tool", "tool": t["tool"], "impact": t["impact"],
                "capabilities": t["capabilities"], "file": t["file"], "line": t["line"]}})
    return events


def write_all(record: dict, findings: list[Finding], cat: "ControlCatalog", out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "auditlens.sarif").write_text(json.dumps(sarif(findings, cat), indent=2))
    with (out_dir / "auditlens-events.jsonl").open("w") as fh:
        for e in siem_events(record):
            fh.write(json.dumps(e, separators=(",", ":")) + "\n")

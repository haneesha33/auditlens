"""AI assistance for the evidence locker, kept honest by construction.

1. Control narratives: a draft "how this control operates" write-up per control, built only from
   that run's records. The model must cite record IDs, and a validator rejects drafts that cite
   unknown records or describe a failing control as passing. Without an API key (or if the draft
   is rejected) a plain template is used instead.
2. Auditor requests ("show MFA enforcement for Q3"): AuditLens picks the matching controls and
   period, then pulls the facts (runs, pass rate, failure dates, evidence files) straight from the
   locker. The model only words the cover note; every number comes from the locker.
"""
from __future__ import annotations

import json
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from .. import llm
from . import locker

AI_NOTE = "🤖 Draft written by AI from the evidence records below. Review before sending to an auditor."


# ---------------- 1. control narratives ----------------

def template_narrative(cid: str, control: dict, recs: list[dict]) -> str:
    lines = [f"## {cid} · {control.get('title', '')}", "",
             f"**Control.** {control.get('title', '')} ({control.get('policy', '')}).", "",
             f"**How it is tested.** AuditLens tests this automatically every day through read-only API access: "
             f"{control.get('test', '')}", "", "**Result in this run.**"]
    for r in recs:
        lines.append(f"- `{r['record_id']}` ({r['target']}): **{r['status']}**: {r['summary']}")
    return "\n".join(lines) + "\n"


SCHEMA = {
    "type": "object",
    "properties": {
        "narrative_markdown": {"type": "string", "description": "Control narrative in Markdown, 120-220 words."},
        "cited_record_ids": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["narrative_markdown", "cited_record_ids"],
}

SYSTEM = (
    "You write control narratives for SOC 2 / ISO 27001 audits. Use ONLY the facts in the evidence records "
    "provided. Structure: what the control is, how it operates and is tested (automated daily, read-only API), "
    "the result in this run including every exception by name, and the remediation needed if anything failed. "
    "Cite each record ID you rely on in backticks. Never state a control passed if its record status is fail or "
    "error. Do not invent people, dates, numbers or tools."
)


def _valid(draft: dict, recs: list[dict]) -> bool:
    ids = {r["record_id"] for r in recs}
    cited = set(draft.get("cited_record_ids") or [])
    text = draft.get("narrative_markdown") or ""
    if not cited or not cited <= ids or not all(i in text for i in cited):
        return False
    if any(r["status"] in ("fail", "error") for r in recs) and not re.search(r"(?i)\b(fail|exception|not verified|gap)", text):
        return False
    return True


def write_all(records: list[dict], catalog: dict, run_dir: Path, env: dict) -> None:
    out = run_dir / "narratives"
    out.mkdir(exist_ok=True)
    by_control: dict[str, list[dict]] = {}
    for r in records:
        by_control.setdefault(r["control_id"], []).append(r)
    for cid, recs in sorted(by_control.items()):
        control = catalog.get(cid, {})
        text = None
        if llm.available():
            facts = [{k: r[k] for k in ("record_id", "target", "status", "summary", "parameters", "collected_at")} |
                     {"exceptions": [{k: v for k, v in x.items() if k != "_ok"} for x in r["population"] if x.get("_ok") is False][:25],
                      "population_count": len(r["population"])} for r in recs]
            try:
                draft = llm.structured_call(
                    SYSTEM, json.dumps({"control": {"id": cid, **control}, "records": facts}, default=str),
                    "write_narrative", "Return the control narrative.", SCHEMA, max_tokens=1500)
                if _valid(draft, recs):
                    text = f"## {cid} · {control.get('title', '')}\n\n> {AI_NOTE}\n\n{draft['narrative_markdown'].strip()}\n"
            except Exception:  # noqa: BLE001
                text = None
        (out / f"{cid}.md").write_text(text or template_narrative(cid, control, recs))


# ---------------- 2. auditor requests ----------------

QUARTERS = {1: (1, 3), 2: (4, 6), 3: (7, 9), 4: (10, 12)}
MONTHS = {m: i for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}


def _month_end(y: int, m: int) -> date:
    return (date(y + (m == 12), m % 12 + 1, 1) - timedelta(days=1))


def parse_period(q: str, today: date) -> tuple[date, date, str]:
    s = q.lower()
    m = re.search(r"\bq([1-4])(?:\s*(?:of\s*)?(20\d\d))?", s)
    if m:
        qn = int(m.group(1))
        y = int(m.group(2)) if m.group(2) else today.year
        a, b = QUARTERS[qn]
        if not m.group(2) and date(y, a, 1) > today:
            y -= 1
        return date(y, a, 1), _month_end(y, b), f"Q{qn} {y}"
    m = re.search(r"last\s+(\d+)\s+days", s)
    if m:
        return today - timedelta(days=int(m.group(1))), today, f"last {m.group(1)} days"
    m = re.search(r"since\s+(20\d\d-\d\d-\d\d)", s)
    if m:
        return date.fromisoformat(m.group(1)), today, f"since {m.group(1)}"
    for name, num in MONTHS.items():
        if re.search(rf"\b{name}[a-z]*\b", s):
            y = today.year if num <= today.month else today.year - 1
            return date(y, num, 1), _month_end(y, num), f"{date(y, num, 1):%B %Y}"
    return today - timedelta(days=90), today, "last 90 days"


KEYWORDS = {
    "CF-01": "branch protection change management pull request force push",
    "CF-02": "security review required check sdlc auditlens",
    "CF-03": "secret scanning push protection secrets",
    "CF-04": "dependabot vulnerable dependencies vulnerability scanning",
    "CF-05": "vulnerability remediation sla patch dependabot alerts",
    "CF-06": "github admin access repository administrators",
    "CF-10": "okta password policy complexity lockout",
    "CF-11": "mfa multi-factor okta enrollment authentication",
    "CF-12": "inactive accounts terminated deprovisioning okta",
    "CF-13": "super admin privileged access okta administrators",
    "CF-14": "mfa sign-in policy authentication okta",
    "CF-20": "root account mfa aws",
    "CF-21": "aws iam password policy",
    "CF-22": "aws console mfa multi-factor iam users",
    "CF-23": "access keys rotation aws iam",
    "CF-24": "cloudtrail logging monitoring audit logs aws",
    "CF-25": "s3 public access storage exposure aws",
    "CF-26": "encryption ebs disks at rest aws",
}


STOP = {"the", "for", "and", "show", "give", "provide", "evidence", "please", "all", "our", "that", "this", "with",
        "from", "last", "days", "since", "during", "period", "are", "was", "were", "how", "what", "enforcement",
        "enforced", "control", "controls", "audit", "auditor", "need", "can", "you", "of", "in", "on", "is"}


def _ranges(days: list[str]) -> str:
    """['2026-10-25','2026-10-26','2026-10-28'] -> '2026-10-25 → 2026-10-26, 2026-10-28'"""
    ds = sorted(date.fromisoformat(d) for d in dict.fromkeys(days))
    out, start, prev = [], None, None
    for d in ds:
        if start is None:
            start = prev = d
        elif (d - prev).days <= 1:
            prev = d
        else:
            out.append((start, prev))
            start = prev = d
    if start:
        out.append((start, prev))
    return ", ".join(f"{a}" if a == b else f"{a} → {b}" for a, b in out)


def pick_controls(question: str, catalog: dict) -> list[str]:
    words = set(re.findall(r"[a-z0-9\-]+", question.lower())) - STOP
    ids = re.findall(r"\bCF-\d\d\b", question.upper())
    if ids:
        return [i for i in ids if i in catalog]
    scored = []
    for cid, kw in KEYWORDS.items():
        if cid not in catalog:
            continue
        text = f"{kw} {catalog[cid].get('title', '')}".lower()
        score = sum(1 for w in words if len(w) > 2 and w in text)
        if score:
            scored.append((score, cid))
    scored.sort(reverse=True)
    top = scored[0][0] if scored else 0
    return [cid for s, cid in scored if s >= max(1, top - 1)]


def answer(lk: Path, question: str, catalog: dict, env: dict, today: date | None = None) -> str:
    today = today or datetime.now(timezone.utc).date()
    start, end, label = parse_period(question, today)
    cids = pick_controls(question, catalog)
    if not cids:
        return "I couldn't match that request to a control. Try naming the area (MFA, password policy, CloudTrail, " \
               "branch protection...) or a control ID such as CF-11."
    runs = [e for e in locker.load_index(lk) if start.isoformat() <= e["started_at"][:10] <= end.isoformat()]
    facts, lines = [], [f"# Evidence request: {question}", "", f"**Period:** {label} ({start} to {end}) · "
                        f"**Runs in period:** {len(runs)}", ""]
    for cid in cids:
        c = catalog[cid]
        per_target: dict[str, dict] = {}
        for e in runs:
            for rid, st in e.get("statuses", {}).items():
                if rid.startswith(cid + "__"):
                    t = per_target.setdefault(rid, {"runs": 0, "passed": 0, "failures": [], "first": e["run_id"], "last": e["run_id"]})
                    t["runs"] += 1
                    t["passed"] += st == "pass"
                    t["last"] = e["run_id"]
                    if st != "pass":
                        t["failures"].append(e["run_id"])
        lines += [f"## {cid} · {c['title']}", f"*Test:* {c.get('test', '')}", ""]
        if not per_target:
            lines += ["No evidence for this control in the period.", ""]
        for rid, t in per_target.items():
            rate = 100 * t["passed"] / t["runs"]
            lines.append(f"- `{rid}`: passed **{t['passed']} of {t['runs']}** daily runs ({rate:.0f}%)")
            if t["failures"]:
                lines.append(f"  - Exceptions: {_ranges([f[:10] for f in t['failures']])} ({len(t['failures'])} runs)")
            picks = [t["first"]] + ([t["failures"][0], t["failures"][-1]] if t["failures"] else []) + [t["last"]]
            for run_id in dict.fromkeys(picks):
                lines.append(f"  - Evidence: `runs/{run_id}/rendered/{rid}.png` · `runs/{run_id}/records/{rid}.json`")
            facts.append({"record": rid, "control": cid, **t, "pass_rate_pct": round(rate)})
        lines.append("")
    lines += ["Integrity: every file above is listed with its SHA-256 in that run's `manifest.json`, which is signed "
              "(Sigstore) and hash-chained to the previous run. Run `python -m auditlens.collect verify` to check."]
    if llm.available() and facts:
        try:
            note = llm.structured_call(
                "Write a 2-3 sentence cover note to an auditor summarising the evidence. Use only these facts; "
                "quote numbers exactly; mention every exception date range plainly. No speculation.",
                json.dumps({"request": question, "period": label, "facts": facts}),
                "cover_note", "Return the note.",
                {"type": "object", "properties": {"note": {"type": "string"}}, "required": ["note"]}, max_tokens=400)["note"]
            if all(str(f["passed"]) in note for f in facts[:3]):
                lines[2:2] = [f"> {note.strip()}", f"> <sub>{AI_NOTE}</sub>", ""]
        except Exception:  # noqa: BLE001
            pass
    return "\n".join(lines)

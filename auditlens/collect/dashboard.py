"""Evidence dashboard: today's control status, operating effectiveness over the period, and links
to each control's latest evidence page. One self-contained HTML file, written into the locker so
links to rendered evidence work when opened from there.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import locker

STATUS = {"pass": ("#1a7f37", "✓", "Pass"), "fail": ("#cf222e", "✕", "Fail"),
          "error": ("#9a6700", "!", "Not verified"), "not_applicable": ("#8c959f", "–", "N/A"), None: ("#d0d7de", "", "No run")}
SYSTEM_NAME = {"github": "GitHub", "okta": "Okta", "aws": "AWS", "browser": "Browser captures (no API)"}


def build(lk: Path, out: Path, catalog_path: Path, days: int = 90) -> None:
    catalog = {c["id"]: c for c in yaml.safe_load(catalog_path.read_text())["controls"]}
    idx = locker.load_index(lk)
    if not idx:
        out.write_text("<p>No evidence runs yet.</p>")
        return
    recent = idx[-days:]
    latest = idx[-1]
    problems = locker.verify(lk)
    demo = "DEMO DATA" in json.loads((lk / "runs" / latest["run_id"] / "manifest.json").read_text()).get("collector", "")
    rows = []
    for rid in sorted(latest["statuses"]):
        cid, target = rid.split("__", 1)
        rec0 = json.loads((lk / "runs" / latest["run_id"] / "records" / f"{rid}.json").read_text())
        c = catalog.get(cid, {"system": rec0["system"], "title": cid})
        history = [e["statuses"].get(rid) for e in recent]
        tested = [h for h in history if h]
        passed = sum(1 for h in tested if h == "pass")
        rec = json.loads((lk / "runs" / latest["run_id"] / "records" / f"{rid}.json").read_text())
        rows.append({"cid": cid, "title": c.get("title", cid), "system": c.get("system", ""), "target": rec["target"],
                     "status": latest["statuses"][rid], "summary": rec["summary"], "history": history,
                     "rate": round(100 * passed / len(tested)) if tested else None,
                     "page": f"runs/{latest['run_id']}/rendered/{rid}.html",
                     "frameworks": "; ".join(f"{'SOC 2' if k == 'soc2' else 'ISO 27001'} {', '.join(v)}"
                                             for k, v in (c.get("frameworks") or {}).items())})
    n_pass = sum(1 for r in rows if r["status"] == "pass")
    n_fail = sum(1 for r in rows if r["status"] == "fail")
    n_err = sum(1 for r in rows if r["status"] == "error")
    total_tests = sum(len([h for h in r["history"] if h]) for r in rows)
    total_pass = sum(len([h for h in r["history"] if h == "pass"]) for r in rows)
    eff = round(100 * total_pass / total_tests) if total_tests else 0
    e = html.escape

    def strip(hist):
        cells = []
        for i, h in enumerate(hist):
            color, _, label = STATUS.get(h, STATUS[None])
            when = recent[i]["run_id"][:10]
            cells.append(f"<i style='background:{color}' title='{when}: {label}'></i>")
        return "<span class='strip'>" + "".join(cells) + "</span>"

    body = []
    for sysname in ("github", "okta", "aws", "browser"):
        group = [r for r in rows if r["system"] == sysname]
        if not group:
            continue
        body.append(f"<tr class='grp'><td colspan='6'>{SYSTEM_NAME[sysname]}</td></tr>")
        for r in group:
            color, icon, label = STATUS.get(r["status"], STATUS[None])
            body.append(
                f"<tr><td><b>{e(r['cid'])}</b><br><span class='muted'>{e(r['frameworks'])}</span></td>"
                f"<td>{e(r['title'])}<br><span class='muted'>{e(r['target'])}</span></td>"
                f"<td><span class='pill' style='color:{color};border-color:{color}'>{icon} {label}</span></td>"
                f"<td class='sum'>{e(r['summary'])}</td>"
                f"<td>{strip(r['history'])}<br><span class='muted'>{'' if r['rate'] is None else str(r['rate']) + '% of runs passed'}</span></td>"
                f"<td class='nw'><a href='{e(r['page'])}'>Evidence →</a></td></tr>")
    integrity = ("<span style='color:#1a7f37'>✓ intact</span>" if not problems else
                 f"<span style='color:#cf222e'>✕ {len(problems)} problem(s)</span>")
    page = f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AuditLens · Configuration evidence</title><style>
:root{{--bg:#fff;--fg:#1f2328;--muted:#57606a;--line:#d0d7de;--soft:#f6f8fa}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0d1117;--fg:#e6edf3;--muted:#8d96a0;--line:#30363d;--soft:#161b22}}}}
body{{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 -apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif}}
main{{max-width:1200px;margin:0 auto;padding:28px 24px}}h1{{font-size:22px;margin:0 0 4px}}.muted{{color:var(--muted);font-size:12px}}
.demo{{background:#fff8c5;color:#4d2d00;border:1px solid #d4a72c;padding:8px 12px;border-radius:6px;margin:12px 0}}
.kpis{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:20px 0}}.kpi{{border:1px solid var(--line);border-radius:8px;padding:14px}}
.kpi b{{display:block;font-size:26px}}table{{width:100%;border-collapse:collapse}}th,td{{text-align:left;padding:10px 8px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{font-size:12px;color:var(--muted);font-weight:600}}.grp td{{background:var(--soft);font-weight:600;padding:6px 8px}}
.pill{{border:1px solid;border-radius:999px;padding:2px 10px;font-weight:600;white-space:nowrap;font-size:12px}}
.strip{{display:inline-flex;gap:2px}}.strip i{{width:6px;height:16px;border-radius:2px;display:inline-block}}
.sum{{max-width:360px}}.nw{{white-space:nowrap}}a{{color:#0969da}}@media (prefers-color-scheme:dark){{a{{color:#4493f8}}}}
</style></head><body><main>
<h1>Configuration evidence</h1>
<div class="muted">Latest run {e(latest['run_id'])} · {len(idx)} runs in the locker · generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC</div>
{'<div class="demo">DEMO DATA: fictional GitHub, Okta and AWS systems, used to show how AuditLens works.</div>' if demo else ''}
<div class="kpis">
<div class="kpi"><span class="muted">Controls passing today</span><b>{n_pass} / {len(rows)}</b></div>
<div class="kpi"><span class="muted">Failing today</span><b style="color:#cf222e">{n_fail}</b></div>
<div class="kpi"><span class="muted">Not verified</span><b style="color:#9a6700">{n_err}</b></div>
<div class="kpi"><span class="muted">Operating effectiveness (last {len(recent)} runs)</span><b>{eff}%</b></div>
<div class="kpi"><span class="muted">Locker integrity (hashes + chain)</span><b style="font-size:18px">{integrity}</b></div>
</div>
<table><tr><th>Control</th><th>What it checks</th><th>Today</th><th>Result</th><th>Daily history (oldest → newest)</th><th></th></tr>
{''.join(body)}</table>
<p class="muted">Each run reads every system through read-only APIs, stores the raw responses, tests them, renders the
pages linked above and records every file's SHA-256 in a signed manifest chained to the previous run.</p>
</main></body></html>"""
    out.write_text(page)

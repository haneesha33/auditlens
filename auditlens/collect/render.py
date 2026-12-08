"""Render evidence records as auditor-friendly pages (HTML) and images (PNG).

The picture is a convenience for reviewers used to screenshots. It is generated from the raw API
data, shows where that data came from, and prints the SHA-256 of each raw file so anyone can
check the picture against the data.
"""
from __future__ import annotations

import hashlib
import html
from pathlib import Path

STATUS_STYLE = {"pass": ("#1a7f37", "PASS"), "fail": ("#cf222e", "FAIL"),
                "error": ("#9a6700", "NOT VERIFIED"), "not_applicable": ("#6e7781", "N/A")}

CSS = """
*{box-sizing:border-box}body{margin:0;background:#f6f8fa;font:14px/1.45 -apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;color:#1f2328}
.page{width:1000px;margin:0 auto;background:#fff;border:1px solid #d0d7de}
.top{display:flex;justify-content:space-between;align-items:center;padding:18px 24px;border-bottom:1px solid #d0d7de}
.brand{font-weight:600;color:#57606a;letter-spacing:.02em}.badge{color:#fff;font-weight:700;padding:6px 14px;border-radius:4px;letter-spacing:.06em}
h1{font-size:20px;margin:18px 24px 4px}.sub{margin:0 24px 14px;color:#57606a}
.test{margin:0 24px 16px;padding:10px 14px;background:#f6f8fa;border-left:3px solid #57606a}
table{border-collapse:collapse;width:calc(100% - 48px);margin:0 24px 18px}th,td{border:1px solid #d0d7de;padding:6px 10px;text-align:left;vertical-align:top}
th{background:#f6f8fa;font-weight:600}.meta th{width:180px}.bad td{background:#ffebe9}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;word-break:break-all}
h2{font-size:15px;margin:18px 24px 8px}.foot{padding:12px 24px;border-top:1px solid #d0d7de;color:#57606a;font-size:12px}
.summary{margin:0 24px 16px;font-size:15px}
"""


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _cell(v) -> str:
    if isinstance(v, bool):
        return "✔ yes" if v else "✘ no"
    return html.escape("" if v is None else str(v))


def record_html(rec: dict, control: dict, refs_inline: str, run: dict, root: Path) -> str:
    color, label = STATUS_STYLE.get(rec["status"], ("#57606a", rec["status"].upper()))
    e = html.escape
    meta = [("System", {"github": "GitHub", "okta": "Okta", "aws": "AWS", "browser": "Browser capture"}.get(rec["system"], rec["system"])), ("Target", rec["target"]), ("Collected at (UTC)", rec["collected_at"]),
            ("Collected by", run.get("collector", "")), ("Run", run.get("run_id", "")),
            ("Frameworks", refs_inline), ("Policy", control.get("policy", ""))]
    if rec.get("parameters"):
        meta.append(("Test parameters", ", ".join(f"{k}={v}" for k, v in rec["parameters"].items())))
    out = [f"<!doctype html><html><head><meta charset='utf-8'><title>{e(rec['record_id'])}</title><style>{CSS}</style></head><body><div class='page'>",
           f"<div class='top'><div class='brand'>AuditLens · Configuration evidence · {e(rec['control_id'])}</div>"
           f"<div class='badge' style='background:{color}'>{label}</div></div>",
           f"<h1>{e(control.get('title', rec['control_id']))}</h1>",
           f"<p class='sub'>{e(rec['target'])}</p>",
           f"<div class='test'><b>Test:</b> {e(control.get('test', ''))}</div>",
           f"<p class='summary'><b>Result:</b> {e(rec['summary'])}</p>",
           "<table class='meta'>" + "".join(f"<tr><th>{e(k)}</th><td>{e(str(v))}</td></tr>" for k, v in meta) + "</table>"]
    if rec.get("columns") and rec.get("population"):
        n, x = len(rec["population"]), len([r for r in rec["population"] if r.get("_ok") is False])
        out.append(f"<h2>Population tested: {n} item{'s' if n != 1 else ''} · {x} exception{'s' if x != 1 else ''}</h2>")
        out.append("<table><tr>" + "".join(f"<th>{e(c.replace('_', ' '))}</th>" for c in rec["columns"]) + "<th>result</th></tr>")
        for r in rec["population"]:
            res = "" if "_ok" not in r else ("exception" if r["_ok"] is False else "ok")
            out.append(f"<tr class='{'bad' if r.get('_ok') is False else ''}'>" +
                       "".join(f"<td>{_cell(r.get(c))}</td>" for c in rec["columns"]) + f"<td>{res}</td></tr>")
        out.append("</table>")
    shots = [x for x in rec.get("sources", []) if str(x["file"]).endswith(".png")]
    for x in shots:
        out.append(f"<h2>Screenshot ({e(x['request'])})</h2><img src='../{e(x['file'])}' style='width:calc(100% - 48px);"
                   "margin:0 24px 18px;border:1px solid #d0d7de'>")
    if rec.get("sources"):
        out.append("<h2>Source data (reproduce with these requests)</h2><table><tr><th>Request</th><th>Raw file</th><th>SHA-256</th></tr>")
        for s in rec["sources"]:
            p = Path(s["file"])
            full = p if p.is_absolute() else root / p
            digest = s.get("sha256") or (sha256(full) if full.exists() else "missing")
            out.append(f"<tr><td class='mono'>{e(s['request'])}</td><td class='mono'>{e(s['file'])}</td><td class='mono'>{digest}</td></tr>")
        out.append("</table>")
    out.append(f"<div class='foot'>Record {e(rec['record_id'])}. Generated automatically from the raw API data listed above; "
               "nothing on this page was typed by hand. Verify the raw files against manifest.json and its signed attestation.</div>")
    out.append("</div></body></html>")
    return "\n".join(out)


def to_png(html_files: list[Path]) -> int:
    """Screenshot each HTML page with headless Chromium. Returns how many images were made (0 if Playwright is missing)."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return 0
    made = 0
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1040, "height": 800}, device_scale_factor=2)
        for f in html_files:
            page.goto(f.resolve().as_uri())
            page.locator(".page").screenshot(path=str(f.with_suffix(".png")))
            made += 1
        browser.close()
    return made

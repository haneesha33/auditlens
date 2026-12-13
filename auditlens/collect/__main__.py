"""AuditLens configuration evidence.

    python -m auditlens.collect run    --config auditlens-evidence.yml --locker evidence-locker [--png] [--narratives]
    python -m auditlens.collect verify --locker evidence-locker
    python -m auditlens.collect ask    --locker evidence-locker "Show MFA enforcement for Q3"
    python -m auditlens.collect issues --locker evidence-locker --repo OWNER/REPO
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import aws, github, locker, okta, render

ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / "controls" / "config_controls.yaml"
COLLECTORS = {"github": github.collect, "okta": okta.collect, "aws": aws.collect}
FW_LABEL = {"soc2": "SOC 2", "iso27001": "ISO 27001"}


def load_catalog() -> dict[str, dict]:
    return {c["id"]: c for c in yaml.safe_load(CATALOG.read_text())["controls"]}


def refs_inline(control: dict) -> str:
    return "; ".join(f"{FW_LABEL.get(k, k)} {', '.join(v)}" for k, v in (control.get("frameworks") or {}).items())


def collector_identity(env: dict) -> str:
    if env.get("GITHUB_ACTIONS"):
        return (f"GitHub Actions · {env.get('GITHUB_REPOSITORY')} · workflow '{env.get('GITHUB_WORKFLOW')}' · "
                f"run {env.get('GITHUB_RUN_ID')} · read-only credentials")
    return f"Local run by {env.get('USER', 'unknown')} · read-only credentials"


def cmd_run(a) -> int:
    cfg = {} if a.demo else (yaml.safe_load(Path(a.config).read_text()) or {})
    env = dict(os.environ)
    now = datetime.now(timezone.utc)
    run_id = now.strftime("%Y-%m-%dT%H%M%SZ")
    lk = Path(a.locker)
    run_dir = lk / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    catalog = load_catalog()
    systems = [s for s in (a.systems.split(",") if a.systems else COLLECTORS) if s in cfg or a.systems]

    records = []
    fakes = demo_clients(a.demo) if a.demo else {}
    if a.demo:
        systems = ["github", "okta", "aws"]
        cfg = {"github": {"repos": ["demo-org/acme-support-app"], "required_check": "auditlens", "max_admins": 2},
               "okta": {"domain": "integrator-1234567.okta.com"}, "aws": {"regions": ["us-east-1"]}}
    for name in systems:
        print(f"[evidence] collecting {name} ...", file=sys.stderr)
        kw = {"client" if name != "aws" else "session": fakes[name]} if name in fakes else {}
        records += [r.to_dict() for r in COLLECTORS[name](cfg.get(name) or {}, run_dir, now, env, **kw)]

    if cfg.get("screenshots"):
        from . import screenshots
        print("[evidence] capturing browser screenshots ...", file=sys.stderr)
        for item in cfg["screenshots"]:
            catalog[item["id"]] = {"id": item["id"], "system": "browser", "title": item.get("title", item["id"]),
                                   "test": item.get("test", ""), "policy": item.get("policy", ""),
                                   "frameworks": item.get("frameworks", {})}
        records += [r.to_dict() for r in screenshots.collect(cfg["screenshots"], run_dir, now, env, a.session)]

    # Store raw-file paths relative to the run, with their hashes, inside each record.
    # Resolve both sides first: with a relative --locker (e.g. ../locker) the collectors
    # hand back paths like ../locker/runs/<id>/raw/..., which are relative to the CWD, not the run.
    run_root = run_dir.resolve()
    for r in records:
        for s in r["sources"]:
            p = Path(s["file"]).resolve()
            s["file"] = p.relative_to(run_root).as_posix() if p.is_relative_to(run_root) else str(p)
            s["sha256"] = render.sha256(run_root / s["file"])

    run = {"run_id": run_id, "started_at": now.isoformat(timespec="seconds"),
           "collector": ("DEMO DATA (fictional systems) · " if a.demo else "") + collector_identity(env),
           "systems": systems, "tool": "AuditLens configuration evidence", "git_sha": env.get("GITHUB_SHA")}
    index = locker.load_index(lk)
    prev = locker.previous_records(lk, index)
    changes = locker.drift(prev, records)

    (run_dir / "records").mkdir()
    (run_dir / "rendered").mkdir()
    html_files = []
    for r in records:
        (run_dir / "records" / f"{r['record_id']}.json").write_text(json.dumps(r, indent=2, default=str))
        ctl = catalog.get(r["control_id"], {})
        h = run_dir / "rendered" / f"{r['record_id']}.html"
        h.write_text(render.record_html(r, ctl, refs_inline(ctl), run, run_dir))
        html_files.append(h)
    pngs = render.to_png(html_files) if a.png else 0

    if a.narratives:
        from . import narrative
        narrative.write_all(records, catalog, run_dir, env)

    (run_dir / "drift.json").write_text(json.dumps(changes, indent=2))
    (run_dir / "summary.md").write_text(summary_md(records, catalog, changes, run))
    manifest_sha = locker.write_manifest(run_dir, run, index[-1]["manifest_sha256"] if index else None)
    counts = {k: sum(1 for r in records if r["status"] == k) for k in ("pass", "fail", "error", "not_applicable")}
    locker.append_index(lk, {"run_id": run_id, "started_at": run["started_at"], "manifest_sha256": manifest_sha,
                             "counts": counts, "statuses": {r["record_id"]: r["status"] for r in records}})
    print(f"[evidence] {len(records)} records · {counts['pass']} pass · {counts['fail']} fail · {counts['error']} not verified "
          f"· {pngs} images · manifest {manifest_sha[:12]}", file=sys.stderr)
    print(run_dir)
    if a.fail_on_drift and changes["newly_failing"]:
        return 2
    return 0


def summary_md(records, catalog, changes, run) -> str:
    icon = {"pass": "✅", "fail": "❌", "error": "⚠️", "not_applicable": "➖"}
    lines = [f"# Configuration evidence · {run['run_id']}", "", f"Collected by: {run['collector']}", "",
             "| Control | Target | Result | Summary | Frameworks |", "|---|---|---|---|---|"]
    for r in sorted(records, key=lambda r: (r["control_id"], r["target"])):
        c = catalog.get(r["control_id"], {})
        lines.append(f"| **{r['control_id']}** {c.get('title', '')} | `{r['target']}` | {icon.get(r['status'], '')} {r['status']} "
                     f"| {r['summary'].replace('|', '/')} | {refs_inline(c)} |")
    if changes["newly_failing"] or changes["fixed"]:
        lines += ["", "## Changes since the previous run"]
        lines += [f"- ❌ newly failing: `{x}`" for x in changes["newly_failing"]]
        lines += [f"- ✅ fixed: `{x}`" for x in changes["fixed"]]
    return "\n".join(lines) + "\n"


def demo_clients(scenario: str) -> dict:
    """Fictional GitHub/Okta/AWS APIs, so anyone can try the pipeline without accounts."""
    sys.path.insert(0, str(ROOT))
    from tests.fake_systems import FakeAWSSession, FakeGitHub, FakeOkta
    return {"github": FakeGitHub(scenario), "okta": FakeOkta(scenario), "aws": FakeAWSSession(scenario)}


def cmd_verify(a) -> int:
    problems = locker.verify(Path(a.locker))
    n = len(locker.load_index(Path(a.locker)))
    if problems:
        print(f"✘ Evidence locker FAILED verification ({len(problems)} problem(s)):")
        print("\n".join(f"  - {p}" for p in problems))
        return 1
    print(f"✔ Evidence locker intact: {n} run(s), every file hash and every chain link verified.")
    return 0


def cmd_ask(a) -> int:
    from . import narrative
    print(narrative.answer(Path(a.locker), a.question, load_catalog(), dict(os.environ)))
    return 0


def cmd_dashboard(a) -> int:
    from . import dashboard
    out = Path(a.out or Path(a.locker) / "dashboard.html")
    dashboard.build(Path(a.locker), out, CATALOG, a.days)
    print(out)
    return 0


def cmd_login(a) -> int:
    from . import screenshots
    screenshots.login(a.url, a.state)
    return 0


def cmd_issues(a) -> int:
    from . import drift_issues
    return drift_issues.sync(Path(a.locker), a.repo, os.environ.get("GITHUB_TOKEN", ""), load_catalog())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m auditlens.collect", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="collect evidence now")
    r.add_argument("--config", default="auditlens-evidence.yml")
    r.add_argument("--locker", default="evidence-locker")
    r.add_argument("--systems", help="comma-separated subset, e.g. github,okta")
    r.add_argument("--png", action="store_true", help="also save a PNG of each evidence page (needs Playwright)")
    r.add_argument("--narratives", action="store_true", help="draft control narratives with Claude (needs ANTHROPIC_API_KEY)")
    r.add_argument("--fail-on-drift", action="store_true", help="exit 2 if a control newly fails")
    r.add_argument("--demo", choices=["broken", "fixed"], help="use fictional systems instead of real accounts")
    r.add_argument("--session", help="saved browser session for screenshot pages behind a login")
    v = sub.add_parser("verify", help="check every hash and chain link in the locker")
    v.add_argument("--locker", default="evidence-locker")
    q = sub.add_parser("ask", help="answer an auditor's request from the locker")
    q.add_argument("question")
    q.add_argument("--locker", default="evidence-locker")
    i = sub.add_parser("issues", help="open/close GitHub issues for failing controls")
    i.add_argument("--locker", default="evidence-locker")
    i.add_argument("--repo", required=True)
    d = sub.add_parser("dashboard", help="build the evidence dashboard (HTML) inside the locker")
    d.add_argument("--locker", default="evidence-locker")
    d.add_argument("--out")
    d.add_argument("--days", type=int, default=90)
    lg = sub.add_parser("login", help="sign in once in a real browser and save the session for screenshots")
    lg.add_argument("--url", required=True)
    lg.add_argument("--state", default=".auditlens-session.json")
    a = ap.parse_args(argv)
    return {"login": cmd_login, "run": cmd_run, "verify": cmd_verify, "ask": cmd_ask, "issues": cmd_issues,
            "dashboard": cmd_dashboard}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())

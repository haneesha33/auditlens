"""GitHub evidence: change management, secure development and repository access (CF-01..CF-06).

Credential: a fine-grained personal access token limited to the in-scope repositories with
READ-ONLY permissions: Administration, Dependabot alerts, Secret scanning alerts, Metadata.
(Admin *read* is needed because GitHub only shows security settings to administrators.)
"""
from __future__ import annotations

from datetime import datetime

from .core import EvidenceRecord, HttpError, Snapshots, days_since, error_record, http, paginate

API = "https://api.github.com"
CONTROLS = ["CF-01", "CF-02", "CF-03", "CF-04", "CF-05", "CF-06"]
DEFAULT_SLA = {"critical": 15, "high": 30, "medium": 90, "low": 180}


class GitHubClient:
    def __init__(self, token: str):
        self.h = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                  "X-GitHub-Api-Version": "2022-11-28"}

    def get(self, path: str):
        data, _, status = http(API + path, self.h)
        return data, status

    def get_all(self, path: str):
        return paginate(API + path + ("&" if "?" in path else "?") + "per_page=100", self.h)

    def exists(self, path: str) -> bool:
        """Endpoints that answer 204 (enabled) or 404 (disabled)."""
        try:
            _, status = self.get(path)
            return status == 204 or status == 200
        except HttpError as e:
            if e.status == 404:
                return False
            raise


def snapshot_repo(client: GitHubClient, repo: str, snaps: Snapshots) -> dict:
    """Read everything the tests need, saving each raw response."""
    meta, _ = client.get(f"/repos/{repo}")
    # Data minimisation: keep only the fields the controls need.
    keep = {k: meta.get(k) for k in ("full_name", "default_branch", "visibility", "archived", "security_and_analysis")}
    snaps.save("repository", keep, f"GET {API}/repos/{repo}")
    branch = keep["default_branch"]

    rules, _ = client.get(f"/repos/{repo}/rules/branches/{branch}")
    snaps.save("branch_rules", rules or [], f"GET {API}/repos/{repo}/rules/branches/{branch}")
    try:
        classic, _ = client.get(f"/repos/{repo}/branches/{branch}/protection")
    except HttpError as e:
        if e.status != 404:
            raise
        classic = None
    snaps.save("classic_protection", classic, f"GET {API}/repos/{repo}/branches/{branch}/protection")

    vuln_alerts = client.exists(f"/repos/{repo}/vulnerability-alerts")
    snaps.save("vulnerability_alerts", {"enabled": vuln_alerts}, f"GET {API}/repos/{repo}/vulnerability-alerts (204 = enabled)")

    try:
        alerts = client.get_all(f"/repos/{repo}/dependabot/alerts?state=open")
    except HttpError as e:
        if e.status not in (403, 404):
            raise
        alerts = None                     # alerts disabled, or token lacks the permission
    slim = None if alerts is None else [{
        "number": a.get("number"), "created_at": a.get("created_at"), "html_url": a.get("html_url"),
        "severity": (a.get("security_advisory") or {}).get("severity"),
        "package": ((a.get("dependency") or {}).get("package") or {}).get("name"),
        "ghsa": (a.get("security_advisory") or {}).get("ghsa_id"),
        "cve": (a.get("security_advisory") or {}).get("cve_id"),
    } for a in alerts]
    snaps.save("dependabot_open_alerts", slim, f"GET {API}/repos/{repo}/dependabot/alerts?state=open")

    collabs = client.get_all(f"/repos/{repo}/collaborators?affiliation=all")
    slim_c = [{"login": c.get("login"), "role_name": c.get("role_name"),
               "admin": bool((c.get("permissions") or {}).get("admin"))} for c in collabs]
    snaps.save("collaborators", slim_c, f"GET {API}/repos/{repo}/collaborators?affiliation=all")
    return {"repository": keep, "branch_rules": rules or [], "classic_protection": classic,
            "vulnerability_alerts": {"enabled": vuln_alerts}, "dependabot_open_alerts": slim,
            "collaborators": slim_c}


# ---------------- control tests (pure functions: snapshot in, record out) ----------------

def _rule(rules: list, kind: str) -> dict | None:
    return next((r for r in rules if r.get("type") == kind), None)


def branch_settings(s: dict) -> dict:
    """Merge rulesets and classic branch protection into one effective view."""
    rules, classic = s["branch_rules"], s.get("classic_protection") or {}
    pr = _rule(rules, "pull_request")
    checks = _rule(rules, "required_status_checks")
    contexts = [c.get("context") for c in ((checks or {}).get("parameters") or {}).get("required_status_checks", [])]
    if classic.get("required_status_checks"):
        contexts += classic["required_status_checks"].get("contexts", [])
    reviews = ((pr or {}).get("parameters") or {}).get("required_approving_review_count")
    if classic.get("required_pull_request_reviews"):
        reviews = max(reviews or 0, classic["required_pull_request_reviews"].get("required_approving_review_count", 0))
    return {
        "pull_request_required": bool(pr) or bool(classic.get("required_pull_request_reviews")),
        "required_approvals": reviews or 0,
        "force_push_blocked": bool(_rule(rules, "non_fast_forward")) or (classic and not (classic.get("allow_force_pushes") or {}).get("enabled", True)),
        "deletion_blocked": bool(_rule(rules, "deletion")) or (classic and not (classic.get("allow_deletions") or {}).get("enabled", True)),
        "required_checks": sorted(set(c for c in contexts if c)),
    }


def test_cf01(repo, s, srefs, now, cfg) -> EvidenceRecord:
    b = branch_settings(s)
    rows = [
        {"setting": "Pull request required before merge", "value": b["pull_request_required"], "_ok": b["pull_request_required"]},
        {"setting": "Force pushes blocked", "value": bool(b["force_push_blocked"]), "_ok": bool(b["force_push_blocked"])},
        {"setting": "Branch deletion blocked", "value": bool(b["deletion_blocked"]), "_ok": bool(b["deletion_blocked"])},
        {"setting": "Required approvals (informational)", "value": b["required_approvals"]},
    ]
    ok = all(r.get("_ok", True) for r in rows)
    branch = s["repository"]["default_branch"]
    return EvidenceRecord("CF-01", "github", repo, "pass" if ok else "fail",
                          f"`{branch}` is fully protected (pull request required, force-push and deletion blocked)." if ok else
                          f"`{branch}` is NOT fully protected; missing: " + ", ".join(r["setting"].lower() for r in rows if r.get("_ok") is False) + ".",
                          ["setting", "value"], rows, {"branch": branch}, srefs("repository", "branch_rules", "classic_protection"),
                          now.isoformat(timespec="seconds"))


def test_cf02(repo, s, srefs, now, cfg) -> EvidenceRecord:
    want = cfg.get("required_check", "auditlens")
    checks = branch_settings(s)["required_checks"]
    rows = [{"required_check": c, "is_security_review": c == want, "_ok": True} for c in checks] or \
           [{"required_check": "(none)", "is_security_review": False, "_ok": False}]
    ok = want in checks
    if not ok:
        rows.append({"required_check": f"{want} (expected)", "is_security_review": True, "_ok": False})
    return EvidenceRecord("CF-02", "github", repo, "pass" if ok else "fail",
                          f"Security check `{want}` {'is' if ok else 'is NOT'} required before merge "
                          f"({len(checks)} required check{'s' if len(checks) != 1 else ''} in total).",
                          ["required_check", "is_security_review"], rows, {"expected_check": want},
                          srefs("branch_rules", "classic_protection"), now.isoformat(timespec="seconds"))


def test_cf03(repo, s, srefs, now, cfg) -> EvidenceRecord:
    sa = s["repository"].get("security_and_analysis")
    if sa is None:
        return EvidenceRecord("CF-03", "github", repo, "error",
                              "GitHub did not return security settings: the token needs read access to Administration.",
                              sources=srefs("repository"), collected_at=now.isoformat(timespec="seconds"))
    rows = [{"feature": name, "status": (sa.get(key) or {}).get("status", "disabled"),
             "_ok": (sa.get(key) or {}).get("status") == "enabled"}
            for name, key in (("Secret scanning", "secret_scanning"), ("Push protection", "secret_scanning_push_protection"))]
    ok = all(r["_ok"] for r in rows)
    return EvidenceRecord("CF-03", "github", repo, "pass" if ok else "fail",
                          "Secret scanning and push protection are enabled." if ok else
                          "Not enabled: " + ", ".join(r["feature"] for r in rows if not r["_ok"]) + ".",
                          ["feature", "status"], rows, {}, srefs("repository"), now.isoformat(timespec="seconds"))


def test_cf04(repo, s, srefs, now, cfg) -> EvidenceRecord:
    sa = s["repository"].get("security_and_analysis") or {}
    updates = (sa.get("dependabot_security_updates") or {}).get("status") == "enabled"
    alerts = bool(s["vulnerability_alerts"]["enabled"])
    rows = [{"feature": "Dependabot alerts", "status": "enabled" if alerts else "disabled", "_ok": alerts},
            {"feature": "Dependabot security updates", "status": "enabled" if updates else "disabled", "_ok": updates}]
    ok = alerts and updates
    return EvidenceRecord("CF-04", "github", repo, "pass" if ok else "fail",
                          "Dependabot alerts and security updates are enabled." if ok else
                          "Not enabled: " + ", ".join(r["feature"] for r in rows if not r["_ok"]) + ".",
                          ["feature", "status"], rows, {}, srefs("repository", "vulnerability_alerts"),
                          now.isoformat(timespec="seconds"))


def test_cf05(repo, s, srefs, now, cfg) -> EvidenceRecord:
    sla = {**DEFAULT_SLA, **(cfg.get("sla_days") or {})}
    alerts = s["dependabot_open_alerts"]
    if alerts is None:
        return EvidenceRecord("CF-05", "github", repo, "error",
                              "Could not read Dependabot alerts (alerts disabled or token lacks 'Dependabot alerts: read').",
                              sources=srefs("dependabot_open_alerts"), parameters={"sla_days": sla},
                              collected_at=now.isoformat(timespec="seconds"))
    rows = []
    for a in alerts:
        age = days_since(a["created_at"], now) or 0
        limit = sla.get(a.get("severity") or "low", 180)
        rows.append({"alert": f"#{a['number']}", "package": a["package"], "severity": a["severity"],
                     "advisory": a.get("cve") or a.get("ghsa"), "age_days": age, "sla_days": limit, "_ok": age <= limit})
    late = [r for r in rows if not r["_ok"]]
    return EvidenceRecord("CF-05", "github", repo, "fail" if late else "pass",
                          f"{len(rows)} open alert{'s' if len(rows) != 1 else ''}; {len(late)} past SLA." if rows else
                          "No open Dependabot alerts.",
                          ["alert", "package", "severity", "advisory", "age_days", "sla_days"], rows, {"sla_days": sla},
                          srefs("dependabot_open_alerts"), now.isoformat(timespec="seconds"))


def test_cf06(repo, s, srefs, now, cfg) -> EvidenceRecord:
    limit = int(cfg.get("max_admins", 2))
    if not s["collaborators"]:
        return EvidenceRecord("CF-06", "github", repo, "error",
                              "No collaborators were visible, but every repository has at least its owner: the token "
                              "can't see the population, so this proves nothing.",
                              sources=srefs("collaborators"), collected_at=now.isoformat(timespec="seconds"))
    rows = [{"login": c["login"], "role": c.get("role_name"), "admin": c["admin"]} for c in s["collaborators"]]
    admins = [r for r in rows if r["admin"]]
    over = len(admins) > limit
    for r in rows:
        r["_ok"] = not (over and r["admin"])
    return EvidenceRecord("CF-06", "github", repo, "fail" if over else "pass",
                          f"{len(admins)} admin{'s' if len(admins) != 1 else ''} out of {len(rows)} collaborator"
                          f"{'s' if len(rows) != 1 else ''} (limit {limit}).",
                          ["login", "role", "admin"], rows, {"max_admins": limit}, srefs("collaborators"),
                          now.isoformat(timespec="seconds"))


TESTS = [test_cf01, test_cf02, test_cf03, test_cf04, test_cf05, test_cf06]


def collect(cfg: dict, root, now: datetime, env: dict, client: GitHubClient | None = None) -> list[EvidenceRecord]:
    token = env.get("EVIDENCE_GITHUB_TOKEN") or env.get("GITHUB_TOKEN")
    if client is None:
        if not token:
            return [error_record(c, "github", "github", RuntimeError("EVIDENCE_GITHUB_TOKEN is not set"), now) for c in CONTROLS]
        client = GitHubClient(token)
    records = []
    for repo in cfg.get("repos", []):
        snaps = Snapshots(root, "github", repo)
        try:
            s = snapshot_repo(client, repo, snaps)
        except Exception as e:  # noqa: BLE001
            records += [error_record(c, "github", repo, e, now) for c in CONTROLS]
            continue
        for t in TESTS:
            try:
                records.append(t(repo, s, snaps.refs, now, cfg))
            except Exception as e:  # noqa: BLE001
                records.append(error_record(t.__name__.replace("test_cf", "CF-"), "github", repo, e, now))
    return records

"""New web endpoints and whether they require authentication (control AL-02).

Covers Flask (@app.route/get/post, blueprints), FastAPI (@app.get, @router.post) and
Express (app.post('/x', handler)). An endpoint counts as protected when an auth decorator,
an auth dependency or an auth middleware is attached, or when the handler checks the user
in its first lines. Public-by-design paths (health checks, login, docs) are skipped.
"""
from __future__ import annotations

import re
from pathlib import Path

from .models import Finding

PY_ROUTE = re.compile(r"""^\s*@(\w+)\.(route|get|post|put|patch|delete)\(\s*["']([^"']+)["']([^\n]*)""")
JS_ROUTE = re.compile(r"""^\s*(?:app|router|\w+Router)\.(get|post|put|patch|delete)\(\s*["'`]([^"'`]+)["'`]\s*,\s*([^\n]*)""")
AUTH_MARKERS = re.compile(
    r"(?i)(login_required|auth_required|requires_auth|jwt_required|token_required|permission_required|"
    r"roles_required|authenticated|Depends\(\s*\w*(auth|user|token|current)\w*|Security\(|"
    r"current_user|verify_token|check_auth|require_user|get_current_user|authorize|ensureAuth|isAuthenticated|"
    r"passport\.authenticate|requireAuth|protect\b|verifyJWT)")
PUBLIC_PATHS = re.compile(r"(?i)^/?(health|healthz|ready|readiness|live|liveness|status|ping|version|login|logout|"
                          r"signup|register|auth|oauth|callback|docs|openapi|redoc|static|favicon|robots)")
WRITE_METHODS = {"post", "put", "patch", "delete"}


def find_routes(repo: Path, added: dict[str, list[tuple[int, str]]]) -> list[dict]:
    routes = []
    for path, lines in added.items():
        suffix = Path(path).suffix
        if suffix not in (".py", ".js", ".ts") or not (repo / path).exists():
            continue
        new_lines = {ln for ln, _ in lines}
        src = (repo / path).read_text(errors="ignore").splitlines()
        for i, text in enumerate(src, 1):
            if i not in new_lines:
                continue
            if suffix == ".py":
                m = PY_ROUTE.match(text)
                if not m:
                    continue
                method = m.group(2)
                if method == "route":
                    mm = re.search(r"methods\s*=\s*\[([^\]]*)\]", m.group(4))
                    method = "post" if mm and re.search(r"(?i)post|put|patch|delete", mm.group(1)) else "get"
                # Decorators above + the def line + first body lines.
                start = i - 1
                while start > 0 and src[start - 1].strip().startswith("@"):
                    start -= 1
                end = i
                while end < len(src) and not src[end - 1].lstrip().startswith(("def ", "async def ")):
                    end += 1
                context = "\n".join(src[start - 1:min(len(src), end + 6)])
                func = re.search(r"def\s+(\w+)", "\n".join(src[i - 1:end + 1]))
                routes.append({"file": path, "line": i, "method": method.upper(), "path": m.group(3),
                               "handler": func.group(1) if func else "", "protected": bool(AUTH_MARKERS.search(context))})
            else:
                m = JS_ROUTE.match(text)
                if m:
                    context = "\n".join(src[i - 1:i + 6])
                    routes.append({"file": path, "line": i, "method": m.group(1).upper(), "path": m.group(2),
                                   "handler": "", "protected": bool(AUTH_MARKERS.search(context))})
    return routes


def scan(repo: Path, added) -> tuple[list[dict], list[Finding]]:
    routes = find_routes(repo, added)
    findings = []
    for r in routes:
        if r["protected"] or PUBLIC_PATHS.match(r["path"].lstrip("/")):
            continue
        write = r["method"].lower() in WRITE_METHODS
        findings.append(Finding(
            title=f"New endpoint `{r['method']} {r['path']}` has no authentication check",
            severity="high" if write else "medium", source="routes", control_ids=["AL-02"],
            file=r["file"], line=r["line"],
            detail=("Anyone who can reach the service can call it" + (" and change data." if write else ".")
                    + " No auth decorator, dependency or middleware was found."),
            fix="Require an authenticated user (e.g. @login_required or Depends(get_current_user)) and check the user "
                "may access the requested record.",
        ))
    return routes, findings

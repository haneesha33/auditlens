"""One-click fixes: GitHub "suggested changes" for issues with a safe, mechanical fix.

AuditLens posts these as inline review comments. The developer reviews each one and clicks
"Commit suggestion" to apply it. Nothing is changed automatically and nothing is auto-merged:
the human stays in the loop, and the fix commit is reviewed by AuditLens like any other change.

Only deterministic, well-understood rewrites are offered. Fixes that need judgement (narrowing an
IAM policy, redesigning a prompt) stay as written guidance in the main comment.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass


@dataclass
class Suggestion:
    file: str
    line: int
    original: str
    replacement: str          # may contain several lines
    title: str
    note: str = ""

    def key(self) -> str:
        return f"{self.file}:{self.line}:" + hashlib.sha1(self.replacement.encode()).hexdigest()[:10]

    def to_dict(self) -> dict:
        return {"file": self.file, "line": self.line, "original": self.original,
                "replacement": self.replacement, "title": self.title, "note": self.note}


def _indent(text: str) -> str:
    return text[: len(text) - len(text.lstrip())]


def _sql_param(text: str) -> tuple[str, str] | None:
    """Rewrite an f-string query into placeholders plus a tuple of bound values."""
    m = re.search(r"""\.execute\(\s*f(["'])(.*?)\1\s*\)""", text)
    if not m:
        return None
    exprs = re.findall(r"\{([^{}]+)\}", m.group(2))
    if not exprs:
        return None
    query = re.sub(r"\{[^{}]+\}", "?", m.group(2))
    q = m.group(1)
    args = ", ".join(e.strip() for e in exprs) + ("," if len(exprs) == 1 else "")
    new = text[: m.start()] + f".execute({q}{query}{q}, ({args}))" + text[m.end():]
    return new, "Uses `?` placeholders (sqlite3 style). For psycopg/MySQL drivers use `%s` instead."


LINE_FIXERS = [
    # (file suffixes or None, pattern, title, function(text) -> (new_text, note) | None)
    ({".tf"}, r"(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false",
     "Block public access",
     lambda t: (re.sub(r"=\s*false", "= true", t), "")),
    ({".tf"}, r"""acl\s*=\s*"public-read(-write)?\"""", "Make the bucket private",
     lambda t: (re.sub(r'"public-read(-write)?"', '"private"', t), "")),
    (None, r"verify\s*=\s*False", "Turn TLS certificate verification back on",
     lambda t: (re.sub(r"verify\s*=\s*False", "verify=True", t), "")),
    (None, r"rejectUnauthorized:\s*false", "Turn TLS certificate verification back on",
     lambda t: (re.sub(r"rejectUnauthorized:\s*false", "rejectUnauthorized: true", t), "")),
    ({".py"}, r"""\.execute\(\s*f["']""", "Use a parameterized query", _sql_param),
    ({".py"}, r"""^\s*([A-Z][A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD)[A-Z0-9_]*)\s*=\s*["'][^"']{8,}["']""",
     "Load the secret from the environment",
     lambda t: (re.sub(r"""^(\s*)([A-Z][A-Z0-9_]*)\s*=\s*["'][^"']+["']""", r'\1\2 = os.environ["\2"]', t),
                "Requires `import os`. Committing this does NOT remove the old value from git history: rotate the credential.")),
]

LLM_MODEL_LINE = re.compile(r"""^(\s*)model\s*=\s*["'][^"']+["']\s*,\s*$""")


def _suffix(path: str) -> str:
    return "." + path.rsplit(".", 1)[-1] if "." in path else ""


def line_fixes(added: dict[str, list[tuple[int, str]]], ai_files: set[str]) -> list[Suggestion]:
    out: list[Suggestion] = []
    for path, lines in added.items():
        suf = _suffix(path)
        for ln, text in lines:
            for exts, pat, title, fn in LINE_FIXERS:
                if (exts is None or suf in exts) and re.search(pat, text):
                    res = fn(text)
                    if res and res[0] != text:
                        out.append(Suggestion(path, ln, text, res[0], title, res[1]))
                    break
        # LLM call without a token limit: add max_tokens right after the model= line.
        if path in ai_files and not any("max_tokens" in t for _, t in lines):
            for ln, text in lines:
                m = LLM_MODEL_LINE.match(text)
                if m:
                    out.append(Suggestion(path, ln, text, f"{text}\n{m.group(1)}max_tokens=1024,",
                                          "Bound the model's output", "Pick a limit that fits the feature; also set a timeout."))
                    break
    return out


def upgrade_fixes(upgrades: list[dict], added: dict[str, list[tuple[int, str]]]) -> list[Suggestion]:
    """Turn each recommended upgrade into a one-line version bump on the line that added it."""
    out: list[Suggestion] = []
    for u in upgrades:
        if not u.get("upgrade_to"):
            continue
        lines = added.get(u.get("file") or "", [])
        name, cur, new = u["package"], u["current"], u["upgrade_to"]
        short = name.split(":")[-1]
        hit = None
        if u.get("ecosystem") == "Maven":
            seen_artifact = False
            for ln, text in lines:
                if f"<artifactId>{short}</artifactId>" in text:
                    seen_artifact = True
                elif seen_artifact and f"<version>{cur}</version>" in text:
                    hit = (ln, text, text.replace(cur, new))
                    break
        else:
            for ln, text in lines:
                if short.lower() in text.lower() and cur in text:
                    hit = (ln, text, text.replace(cur, new))
                    break
        if hit:
            note = "Major version jump: check the release notes and run tests before merging." if u.get("major_jump") else ""
            out.append(Suggestion(u["file"], hit[0], hit[1], hit[2],
                                  f"Upgrade {short} {cur} → {new} (fixes {u['fixes']} CVE{'s' if u['fixes'] != 1 else ''})", note))
    return out


def build(added, ai_files, upgrades, extra: list[Suggestion] | None = None) -> list[Suggestion]:
    seen, out = set(), []
    for s in upgrade_fixes(upgrades, added) + (extra or []) + line_fixes(added, ai_files):
        if (s.file, s.line) not in seen:
            seen.add((s.file, s.line))
            out.append(s)
    return out


def comment_body(s: Suggestion) -> str:
    note = f"\n\n<sub>{s.note}</sub>" if s.note else ""
    return (f"<!-- auditlens-suggestion:{s.key()} -->\n**AuditLens fix: {s.title}**\n\n"
            f"```suggestion\n{s.replacement}\n```{note}\n\n<sub>Review the change, then click **Commit suggestion**.</sub>")


"""Excessive agency (OWASP LLM06): what can this AI agent actually do if it is manipulated?

Finds the tools a change hands to an LLM (Anthropic/OpenAI tool definitions, @tool decorators,
LangChain Tool(...), MCP @mcp.tool), classifies what each tool can do, and checks for the
safeguards that limit the damage: human approval, allow-lists and a cap on agent loops.

The result is a "blast radius" table: if a prompt injection takes over the model, these are the
actions an attacker gets for free.
"""
from __future__ import annotations

import re
from pathlib import Path

from .models import Finding

CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx"}

# Capability -> (impact, keywords matched against tool name + description + function body, plain-language effect)
CAPABILITIES = [
    ("code execution", "critical", r"(shell|exec|command|subprocess|eval\b|run_code|python_repl|terminal|bash)",
     "run arbitrary commands on the server"),
    ("money movement", "critical", r"(refund|payment|pay\b|payout|transfer|charge|invoice|credit_account|stripe)",
     "move money (refunds, payments, transfers)"),
    ("identity & access", "critical", r"(create_user|delete_user|grant|role|permission|reset_password|add_admin|api_key)",
     "change who has access to what"),
    ("data deletion", "high", r"(delete|remove|drop|truncate|purge|unlink|rmtree|destroy)",
     "delete data"),
    ("data modification", "high", r"(update|insert|write|modify|edit|upsert|save|\.execute\()",
     "change records or files"),
    ("outbound messages", "high", r"(send_email|send_message|email|slack|sms|notify|post_message|tweet|webhook)",
     "send messages to customers or other systems in the company's name"),
    ("web / network access", "medium", r"(fetch|http|url|requests\.|browse|web_search|download|curl)",
     "reach external URLs (a common way to exfiltrate data)"),
    ("read data", "low", r"(lookup|get_|read|search|list|find|query|fetch_order|status)",
     "read data"),
]
IMPACT_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

APPROVAL = re.compile(r"(?i)(human_in_the_loop|require[sd]?_approval|requires_confirmation|approve|approval|confirm\(|"
                      r"interrupt\(|ask_human|manual_review|pending_review)")
ALLOWLIST = re.compile(r"(?i)(allow_?list|ALLOWED_\w+|whitelist|permitted_\w+)")
LOOP_CAP = re.compile(r"(?i)(max_iterations|max_steps|max_turns|max_tool_calls|recursion_limit)")
AGENT_LOOP = re.compile(r"(stop_reason\s*==\s*[\"']tool_use|tool_calls|AgentExecutor|create_react_agent|while\s+True)")
TOOL_FILE = re.compile(r"(input_schema|tool_choice|\btools\s*=|[\"']tools[\"']\s*:|function_call|@(?:\w+\.)?tool\b|\bTool\(|StructuredTool|tool_calls|tool_use)")
DYNAMIC_DISPATCH = re.compile(r"(globals\(\)\s*\[|getattr\([^)]*(tool|name)|eval\(\s*\w*(tool|name))")

# Tool definitions
DICT_TOOL = re.compile(r"""["']?name["']?\s*:\s*["']([A-Za-z_][\w\-]{1,60})["']\s*,\s*["']?description["']?\s*:\s*["']([^"']{0,200})["']""")
DECORATED = re.compile(r"""@(?:\w+\.)?tool\b[^\n]*\n(?:\s*@[^\n]*\n)*\s*(?:async\s+)?def\s+(\w+)\s*\(""")
LC_TOOL = re.compile(r"""\b(?:Tool|StructuredTool\.from_function)\(\s*[^)]*?name\s*=\s*["'](\w+)["'][^)]*?(?:description\s*=\s*["']([^"']{0,200})["'])?""", re.S)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _func_body(text: str, name: str) -> str:
    m = re.search(rf"def\s+{re.escape(name)}\s*\([^)]*\)[^:]*:\n((?:[ \t]+[^\n]*\n|\n)+)", text)
    return m.group(1)[:2000] if m else ""


def _classify(blob: str) -> list[tuple[str, str, str]]:
    caps = []
    low = blob.lower()
    for name, impact, pat, effect in CAPABILITIES:
        if re.search(pat, low):
            caps.append((name, impact, effect))
    # A tool that does something stronger doesn't also need "read data" listed.
    if len(caps) > 1:
        caps = [c for c in caps if c[0] != "read data"]
    return caps or [("unknown", "medium", "unclear; review the tool's code")]


def find_tools(repo: Path, files: list[str]) -> list[dict]:
    tools = []
    for f in files:
        if Path(f).suffix not in CODE_EXT or not (repo / f).exists():
            continue
        text = (repo / f).read_text(errors="ignore")
        if not TOOL_FILE.search(text):
            continue
        found: list[tuple[str, str, int]] = []
        for m in DICT_TOOL.finditer(text):
            found.append((m.group(1), m.group(2), m.start()))
        for m in DECORATED.finditer(text):
            found.append((m.group(1), "", m.start()))
        for m in LC_TOOL.finditer(text):
            found.append((m.group(1), m.group(2) or "", m.start()))
        if not found:
            continue
        file_has_approval = bool(APPROVAL.search(text))
        file_has_allowlist = bool(ALLOWLIST.search(text))
        seen = set()
        for name, desc, pos in found:
            if name in seen:
                continue
            seen.add(name)
            caps = _classify(f"{name} {desc} {_func_body(text, name)}")
            impact = min((c[1] for c in caps), key=lambda x: IMPACT_ORDER[x])
            tools.append({
                "file": f, "line": _line_of(text, pos), "tool": name, "description": desc,
                "capabilities": [c[0] for c in caps], "effects": [c[2] for c in caps], "impact": impact,
                "human_approval": file_has_approval, "allowlist": file_has_allowlist,
            })
    return tools


def scan(repo: Path, files: list[str], added: dict[str, list[tuple[int, str]]]) -> tuple[list[dict], list[Finding]]:
    """Inventory every tool in the changed files; raise findings only for tools added or changed in this PR."""
    tools = find_tools(repo, files)
    for t in tools:
        t["changed"] = t["line"] in {ln for ln, _ in added.get(t["file"], [])}
    findings: list[Finding] = []
    for t in tools:
        if t["changed"] and t["impact"] in ("critical", "high") and not t["human_approval"]:
            findings.append(Finding(
                title=f"AI agent tool `{t['tool']}` can {t['effects'][0]} with no human approval",
                severity=t["impact"], source="agent-tools", control_ids=["AL-25"],
                file=t["file"], line=t["line"], category="ai-security",
                detail=(f"Capabilities: {', '.join(t['capabilities'])}. If the model is prompt-injected, an attacker can "
                        f"trigger this tool directly (OWASP LLM06 Excessive Agency)."),
                fix=("Remove the tool if it isn't essential; otherwise narrow it to specific allowed actions and require "
                     "a human to approve each call before it runs."),
            ))
    by_file: dict[str, str] = {}
    for t in tools:
        by_file.setdefault(t["file"], (repo / t["file"]).read_text(errors="ignore"))
    for f, text in by_file.items():
        if not added.get(f):
            continue
        if AGENT_LOOP.search(text) and not LOOP_CAP.search(text):
            m = AGENT_LOOP.search(text)
            findings.append(Finding(
                title="Agent loop has no limit on tool calls", severity="medium", source="agent-tools",
                control_ids=["AL-26", "AL-25"], file=f, line=_line_of(text, m.start()), category="ai-security",
                detail="An agent that keeps calling tools until the model stops can be driven into runaway cost or repeated actions.",
                fix="Cap iterations (e.g. max 5 tool calls per request) and stop with an error when the cap is reached.",
            ))
        m = DYNAMIC_DISPATCH.search(text)
        if m:
            findings.append(Finding(
                title="Model chooses which function to run by name, without an allow-list", severity="high",
                source="agent-tools", control_ids=["AL-25", "AL-24"], file=f, line=_line_of(text, m.start()),
                category="ai-security",
                detail=f"`{m.group(0)[:80]}` lets model output pick any function in scope.",
                fix="Map tool names to functions through an explicit dictionary of allowed tools and reject anything else.",
            ))
    return tools, findings


def blast_radius(tools: list[dict]) -> list[str]:
    """Plain-language list of what an attacker who controls the model could do."""
    effects: list[str] = []
    for t in sorted(tools, key=lambda t: IMPACT_ORDER[t["impact"]]):
        if t["human_approval"]:
            continue
        for e in t["effects"]:
            if e not in effects and e != "read data":
                effects.append(e)
    return effects

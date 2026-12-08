"""Attack-path chaining: combine individual findings into the attack an adversary would actually run.

Scanners rate each weakness on its own. Attackers don't: they chain a modest entry point with a
credential, an over-privileged role or an exposed data store. This module tags each finding with the
role it can play in an attack, then matches the tagged findings against a small library of chain
templates. A chain can be more severe than any single link ("escalated"), and fixing any one link
breaks it.

Deterministic on purpose: the same findings always give the same paths, and every step points at a
real finding. Paths are plausible chains built from this change, not confirmed exploits.

Technique IDs: MITRE ATT&CK (T####) for classic steps, MITRE ATLAS (AML.T####) for AI steps.
ATLAS is updated often, so check IDs against the current release before relying on them.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .models import SEVERITY_ORDER, Finding

# ---------- 1. What role can each finding play in an attack? ----------

def roles(f: Finding) -> set[str]:
    t = f"{f.title} {f.detail}".lower()
    ids = set(f.control_ids)
    r: set[str] = set()
    if "AL-01" in ids:
        r.add("credential")
    if "AL-02" in ids:
        r.add("missing_auth")
    if "AL-03" in ids:
        r.add("wildcard_iam")
    if "AL-05" in ids:
        if "0.0.0.0" in t or "network" in t or "ingress" in t:
            r.add("open_network")
        else:
            r.add("public_storage")
    if "AL-07" in ids:
        if "sql" in t:
            r.add("sqli")
        if "shell" in t or "command" in t or "os.system" in t:
            r.add("cmd_exec")
    if "AL-10" in ids and f.source == "dependency":
        r.add("kev_dependency")
    if "AL-22" in ids:
        r.add("prompt_injection")
    if "AL-23" in ids:
        r.add("pii_to_model")
    if "AL-24" in ids:
        r.add("output_to_sink")
    if "AL-25" in ids:
        r.add("agent_tool")
    if "AL-28" in ids:
        r.add("prompt_secret")
    return r


# ---------- 2. Chain templates ----------
# Each step: (roles that can fill it, what the attacker does, technique id, technique name).
# All steps are required unless marked optional.

@dataclass
class Step:
    roles: tuple[str, ...]     # in order of preference
    action: str
    technique: str
    technique_name: str
    optional: bool = False


@dataclass
class Template:
    id: str
    name: str
    severity: str
    impact: str
    steps: list[Step]


TEMPLATES = [
    Template(
        "AP-01", "Injection → customer data → public bucket", "critical",
        "Customer data can be pulled out through the injectable query and ends up somewhere anyone on the internet can read.",
        [Step(("sqli",), "Send crafted input to the endpoint to run arbitrary SQL", "T1190", "Exploit Public-Facing Application"),
         Step(("public_storage",), "Read the exported data from the publicly accessible bucket", "T1530", "Data from Cloud Storage")]),
    Template(
        "AP-02", "Leaked cloud key → over-privileged role → cloud account takeover", "critical",
        "Anyone who can read the repository (or its history) gets admin-level access to the cloud account.",
        [Step(("credential",), "Harvest the access key committed to the repository", "T1552.001", "Unsecured Credentials: Credentials In Files"),
         Step(("wildcard_iam",), "Use the key with a policy that allows every action on every resource", "T1078.004", "Valid Accounts: Cloud Accounts"),
         Step(("public_storage",), "Read or change data in the exposed storage", "T1530", "Data from Cloud Storage", optional=True)]),
    Template(
        "AP-03", "Leaked key → exposed data store", "critical",
        "The committed credential and the publicly exposed storage together give direct access to company data.",
        [Step(("credential",), "Harvest the credential committed to the repository", "T1552.001", "Unsecured Credentials: Credentials In Files"),
         Step(("public_storage",), "Access the data store, which is already open to the internet", "T1530", "Data from Cloud Storage")]),
    Template(
        "AP-04", "Prompt injection → agent tool / unsafe output → code execution", "critical",
        "A customer message can make the model run commands on the server: full compromise from a chat box.",
        [Step(("prompt_injection",), "Hide instructions in the user's message to take over the model", "AML.T0051", "LLM Prompt Injection"),
         Step(("agent_tool", "output_to_sink"), "Make the model call a high-impact tool or emit a command the app executes", "AML.T0053", "AI Agent Tool Invocation"),
         Step(("output_to_sink", "cmd_exec"), "The command runs on the server", "T1059", "Command and Scripting Interpreter", optional=True)]),
    Template(
        "AP-05", "Prompt injection → personal data leaked", "critical",
        "An attacker can instruct the model to reveal other customers' personal data that the app put in the prompt.",
        [Step(("prompt_injection",), "Inject instructions into the user-controlled part of the prompt", "AML.T0051", "LLM Prompt Injection"),
         Step(("pii_to_model",), "Ask the model to repeat the personal data placed in its context", "AML.T0057", "LLM Data Leakage")]),
    Template(
        "AP-06", "Prompt injection → system prompt extraction → secret disclosed", "high",
        "The 'internal only' content in the system prompt (codes, rules, keys) can be extracted and abused.",
        [Step(("prompt_injection",), "Inject instructions that override the system prompt", "AML.T0051", "LLM Prompt Injection"),
         Step(("prompt_secret",), "Make the model print its system prompt, including the sensitive content", "AML.T0056", "Extract LLM System Prompt")]),
    Template(
        "AP-07", "Unauthenticated endpoint → injection", "critical",
        "No login is needed to reach the injectable code, so anyone on the internet can exploit it.",
        [Step(("missing_auth",), "Call the new endpoint without credentials", "T1190", "Exploit Public-Facing Application"),
         Step(("sqli", "cmd_exec"), "Use the injection flaw behind it", "T1059", "Command and Scripting Interpreter")]),
    Template(
        "AP-08", "Internet-exposed service → actively exploited dependency", "critical",
        "A known-exploited vulnerability sits behind a network rule open to the whole internet.",
        [Step(("open_network",), "Reach the service through the 0.0.0.0/0 rule", "T1133", "External Remote Services"),
         Step(("kev_dependency",), "Exploit the CISA KEV-listed vulnerability", "T1190", "Exploit Public-Facing Application")]),
]


# ---------- 3. Matching ----------

@dataclass
class AttackPath:
    id: str
    name: str
    severity: str
    impact: str
    escalated: bool
    steps: list[dict] = field(default_factory=list)
    break_with: str = ""

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "severity": self.severity, "impact": self.impact,
                "escalated": self.escalated, "steps": self.steps, "break_with": self.break_with}


def _loc(f: Finding) -> str:
    return f"{f.file}:{f.line}" if f.file and f.line else (f.file or "")


def find_paths(findings: list[Finding]) -> list[AttackPath]:
    tagged = [(f, roles(f)) for f in findings]
    paths: list[AttackPath] = []
    for t in TEMPLATES:
        chosen: list[tuple[Step, Finding]] = []
        used: set[int] = set()
        ok = True
        for step in t.steps:
            # Pick the most severe unused finding that can play this role.
            cands = [(f, i) for i, (f, r) in enumerate(tagged) if r & set(step.roles) and i not in used]
            # Prefer the first-listed role, then the most severe finding.
            cands.sort(key=lambda x: (min(step.roles.index(r) for r in tagged[x[1]][1] if r in step.roles),
                                      SEVERITY_ORDER.get(x[0].severity, 9)))
            if not cands:
                if step.optional:
                    continue
                ok = False
                break
            f, i = cands[0]
            used.add(i)
            chosen.append((step, f))
        if not ok or len(chosen) < 2:
            continue
        worst_link = min(SEVERITY_ORDER.get(f.severity, 9) for _, f in chosen)
        escalated = SEVERITY_ORDER[t.severity] < worst_link
        severity = t.severity if SEVERITY_ORDER[t.severity] <= worst_link else \
            next(s for s, o in SEVERITY_ORDER.items() if o == worst_link)
        steps = [{"action": s.action, "technique": s.technique, "technique_name": s.technique_name,
                  "finding": f.title, "severity": f.severity, "location": _loc(f), "fix": f.fix}
                 for s, f in chosen]
        first = chosen[0][1]
        paths.append(AttackPath(t.id, t.name, severity, t.impact, escalated, steps,
                                break_with=f"Fix `{_loc(first)}` ({first.title}): {first.fix}"))
    # A shorter path that is fully contained in a longer one adds nothing.
    keep = []
    for p in paths:
        locs = {s["location"] + s["finding"] for s in p.steps}
        if any(q is not p and locs < {s["location"] + s["finding"] for s in q.steps} for q in paths):
            continue
        keep.append(p)
    keep.sort(key=lambda p: (SEVERITY_ORDER[p.severity], not p.escalated, -len(p.steps)))
    return keep

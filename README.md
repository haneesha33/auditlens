# 🔍 AuditLens

**Compliance-aware, AI-security-aware code review on every pull request, plus audit evidence collected automatically every day.**

AuditLens reviews code changes against a company's own security policies and maps every issue to **SOC 2, ISO 27001, ISO 42001, NIST AI RMF and the OWASP Top 10 for LLM Applications**. It flags exploited vulnerabilities using **CISA KEV** and **EPSS**, chains findings into **attack paths**, measures the **blast radius** of AI agents, detects new AI features and drafts the **AI inventory entry and impact assessment** they need, and saves an **audit evidence record** for every PR.

It also replaces audit screenshots: every day it collects configuration evidence from **GitHub, Okta and AWS** through read-only access, tests it against policy, and stores it **hashed, hash-chained and signed**.

> GRC platforms check whether your *infrastructure* is configured correctly. Nothing checks whether the *code your developers write* follows *your written policies*, or whether a new AI feature just created an ISO 42001 obligation. AuditLens closes that gap and translates security requirements into fixes developers can act on.

**[Live readiness dashboard](https://haneesha33.github.io/acme-support-app/)** · [Demo PRs](https://github.com/haneesha33/acme-support-app/pulls)

## See it in action

**AuditLens blocks the merge.** The AuditLens check is required on `main`, so a pull request with critical findings can't be merged:

![Merge blocked by required AuditLens check](docs/images/merge-blocked.png)

**Every PR gets an AI security review** mapped to ISO 42001, NIST AI RMF and the OWASP LLM Top 10, alongside SOC 2 and ISO 27001:

![AuditLens AI security findings](docs/images/ai-findings.png)

**A live dashboard rolls up readiness** across all reviewed changes ([open it](https://haneesha33.github.io/acme-support-app/)):

![AuditLens readiness dashboard](docs/images/dashboard.png)

---

## Automated compliance evidence

Instead of logging in and taking screenshots before an audit, AuditLens collects configuration evidence
from **GitHub, Okta and AWS** every day through **read-only** access, tests it against policy, and stores it
**hashed, hash-chained and signed**. It tests the full population, not a sample, so auditors can reproduce it.

**A real evidence record:** a live Okta org, every user tested, exceptions named, source requests and SHA-256 hashes included.

![Okta MFA evidence record](docs/images/okta-mfa-evidence.png)

**Detect → fix → prove:** the password policy was fixed in Okta, the next run reported it **fixed**, and
`verify` confirmed every file and every link in the hash chain is intact.

![Drift detected as fixed, locker verified](docs/images/okta-drift-fixed.png)

| | Manual screenshot | AuditLens evidence |
|---|---|---|
| Coverage | One page, one moment | Full population, collected daily |
| Integrity | Editable | SHA-256 manifest, hash chain, Sigstore signature |
| Reproducible | No | Exact API request recorded |
| Failures | Someone has to notice | GitHub issue opens and closes itself |

**18 controls** (SOC 2 / ISO 27001) · Okta through a private-key service app with DPoP and read-only roles ·
AWS through GitHub OIDC (no access keys) · empty populations are reported as *not verified*, never as a pass.
Details: [evidence/README.md](evidence/README.md) · Dashboard preview (demo data): [docs/images/evidence-dashboard.png](docs/images/evidence-dashboard.png)

### Live results

The pipeline runs daily on real (personal, non-production) accounts: **18 controls, 24 evidence records a day** (the GitHub controls run on two repositories). The private evidence locker verifies across every run, with every file hash and chain link intact.

| System | Controls | Access | Latest result |
|---|---|---|---|
| GitHub | CF-01 – CF-06 | Fine-grained token, 2 repos, read-only | ✅ 12 of 12 pass |
| Okta | CF-10 – CF-14 | Service app, private-key JWT + DPoP, read-only scopes | ✅ 3 pass · ❌ 2 fail (MFA gaps, left open for demos) |
| AWS | CF-20 – CF-26 | OIDC role with `SecurityAudit`, no stored keys | ✅ 6 pass · ➖ 1 N/A |

**On its first live day it found five real gaps** in this project's own setup. Each was fixed with the narrowest change, recorded as **fixed** by the next run, and its GitHub issue closed itself:

| Control | Found | Fix |
|---|---|---|
| CF-01, CF-02 | `main` of this repo unprotected; the security check not required | Branch ruleset: pull request + AuditLens check required |
| CF-04, CF-05 | Dependabot alerts off on both repos | Dependabot alerts and security updates on |
| CF-24 | No CloudTrail trail | Multi-region trail with log file validation |
| CF-25 | S3 Block Public Access off at account level | All four settings on |
| CF-26 | New EBS volumes not encrypted by default | Encryption by default on |

**Lessons from going live**

- **Missing data is never a pass.** An Okta app that lost its admin role saw an empty user list, and the first version reported "0 of 0 users without MFA: pass". Every collector now checks completeness.
- **One denied call stays contained.** Each API read is its own section, so a permission error affects only the controls that need that data, and the error names the cause, including AWS service control policies.
- **Pin cloud trust to immutable identity.** The AWS trust policy matches GitHub's immutable OIDC subject (owner and repo IDs), so a deleted repo recreated under the same name can't assume the role.
- **N/A needs evidence.** CF-21 reports N/A only when the credential report shows no IAM user has a console password, and fails again if one appears. CF-20 passes when the root user has no password and no access keys.

## What a developer sees

On every PR, AuditLens posts one comment containing:

- **Verdict:** ❌ Blocking / ⚠️ Needs attention / ✅ Pass
- **Framework impact:** which SOC 2, ISO 27001, ISO 42001 and NIST AI RMF requirements the change affects
- **Security & policy findings:** each with the exact policy section, control mapping and a concrete fix
- **Attack paths:** findings chained into realistic attacks with MITRE ATT&CK and ATLAS technique IDs; a chain worse than its worst link is **escalated**, and the one fix that breaks it is named
- **AI security findings:** prompt injection, PII sent to models, unsafe output handling, excessive agency, unbounded consumption, system prompt leakage (OWASP LLM01–LLM10)
- **Agent blast radius:** every tool an AI agent can call and what it could do if a prompt injection took over the model (run commands, move money, send email)
- **Dependency risk:** new packages checked against OSV, ranked by **CISA KEV** (actively exploited, with CISA's due date) and **EPSS** (exploit likelihood), plus major-version and **end-of-life** warnings
- **Missing authentication:** new Flask, FastAPI and Express routes with no auth check
- **AI governance actions:** register in AI inventory, complete impact assessment, confirm vendor approval, plus a **drafted impact assessment**

Alongside the comment:

- **One-click fixes:** inline GitHub suggestions on the exact lines (for example parameterised SQL or a safe version), posted once per fix
- **Abuse cases:** concrete abuse tests for the change and a `pytest` skeleton for QA
- **Code scanning:** findings uploaded as **SARIF** to the repository's Security tab
- **SIEM events:** one JSONL event per finding, ready for Sentinel, Wazuh or any SIEM

A JSON **evidence record** is uploaded as a workflow artifact: controls evaluated, pass/fail, findings and timestamp. That's direct audit evidence for change management (SOC 2 CC8.1 / ISO 27001 A.8.32).

## Architecture

```mermaid
flowchart LR
    PR[Pull request] --> D[Diff parser]
    D --> S[Deterministic layer]
    S --> S1[Secrets + built-in rules]
    S --> S2[Semgrep]
    S --> S3[Checkov IaC]
    S --> S4[OSV → CISA KEV → EPSS · end-of-life]
    S --> S5[AI detection + OWASP LLM checks · agent tools · route auth]
    S --> A[Agent layer · Claude]
    P[(Company policies)] --> A
    C[(Common control framework)] --> A
    A --> A1[Policy agent]
    A --> A2[AI governance agent]
    A1 --> V[Validator<br/>drops unknown controls<br/>and out-of-scope files]
    A2 --> V
    V --> AP[Attack-path chaining]
    AP --> R[PR comment + inline fixes]
    AP --> E[Evidence JSON artifact]
    AP --> X[SARIF + SIEM events]
```

The daily evidence pipeline:

```mermaid
flowchart LR
    G[GitHub<br/>fine-grained token] --> W[Evidence workflow<br/>daily, read-only]
    O[Okta<br/>private-key JWT + DPoP] --> W
    AW[AWS<br/>OIDC role, no keys] --> W
    W --> T[Control tests<br/>pass · fail · not verified · N/A]
    T --> L[(Evidence locker<br/>raw data · records · SHA-256 hash chain · Sigstore)]
    T --> I[GitHub issue per failing control<br/>closed automatically when fixed]
    L --> DB[Evidence dashboard]
```

### Design principles

1. **Deterministic first, LLM second.** Scanners and rules produce the facts. The LLM agents add context, policy reasoning and drafts. The core findings, and every evidence pass or fail, are reproducible without any AI.
2. **Grounded and validated LLM output.** Agents answer through a fixed JSON schema (forced tool use), must quote the policy sentence they rely on, and can only cite control IDs from the catalog. A validator drops anything that references unknown controls or files outside the change.
3. **Common control framework.** Each internal control (`AL-xx`) is written once and mapped to multiple frameworks, the same approach GRC platforms use to avoid testing overlapping requirements twice.
4. **Policies as input, not hardcoded rules.** Drop your own Markdown policies into `.auditlens/policies/` and the agents review against them.
5. **Least privilege and no long-lived keys.** Every evidence credential is read-only; AWS access is a one-hour OIDC token per run.
6. **Transparent AI.** LLM-generated items are marked 🤖. The tool documents its own AI use (see [Self-assessment](#self-assessment)).

## Quick start

### 1. In the repo you want reviewed

Copy [`examples/auditlens-workflow.yml`](examples/auditlens-workflow.yml) to `.github/workflows/auditlens.yml` and add `ANTHROPIC_API_KEY` as a repository secret.

```yaml
permissions:
  contents: read
  pull-requests: write
  security-events: write     # for sarif-upload

steps:
  - uses: actions/checkout@v6
    with:
      fetch-depth: 0
  - uses: haneesha33/auditlens@main
    with:
      anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
      fail-on: critical
      sarif-upload: "true"     # findings in the Security tab
      suggestions: "true"      # inline one-click fixes
```

Without an API key AuditLens still runs every deterministic check. Only the two agents are skipped.

### 2. Run locally

```bash
pip install -r requirements.txt
python -m auditlens --repo-path ../my-app --base main --dry-run          # full run, prints report
python -m auditlens --repo-path ../my-app --base main --offline          # no network at all
```

| Flag | Purpose |
|---|---|
| `--base` / `--head` | Refs to compare (defaults: `origin/$GITHUB_BASE_REF`, `HEAD`) |
| `--policies` / `--controls` | Custom policy folder / control catalog |
| `--no-llm` | Deterministic checks only |
| `--offline` | No OSV/KEV/EPSS/LLM/GitHub calls |
| `--no-suggestions` | Don't post inline fix suggestions |
| `--fail-on` | `critical` (default), `high`, `medium`, `low`, `never` |

### 3. Try the evidence pipeline without any accounts

```bash
python -m auditlens.collect run --demo broken --locker /tmp/demo-locker
python -m auditlens.collect verify --locker /tmp/demo-locker
```

To run it on your own GitHub, Okta and AWS, see [evidence/README.md](evidence/README.md).

## Demo

`demo/setup_demo.sh` builds a fictional **Acme Support App** with three PR branches, and `demo/upgrade_demo_v2.sh` adds the v2 scenarios:

| PR | What it adds | What AuditLens catches |
|---|---|---|
| 1. S3 exports | Ticket export feature, an unauthenticated `POST /exports/<customer_id>` endpoint, Terraform | Hardcoded AWS key, SQL injection, public S3 bucket, wildcard IAM, missing route auth, and an **escalated attack path** from the unauthenticated endpoint to customer data |
| 2. Reporting service | Legacy Java service + Python deps | `log4j-core 2.14.1` → CVE-2021-44228 **in CISA KEV** with its due date, plus other vulnerable packages ranked by EPSS |
| 3. AI support bot | LLM chatbot with tools, including `issue_refund` and `send_email` | Prompt injection, PII sent to model, model output → shell, `run_shell` tool, prompt secrets, no token limit, no logging, the agent's **blast radius**, prompt-injection attack paths with MITRE ATLAS IDs, plus ISO 42001 inventory/impact assessment/vendor review actions and a drafted impact assessment |

```bash
bash demo/setup_demo.sh haneesha33
# then push the branches and open three PRs
```

## Readiness dashboard

`python -m auditlens.dashboard` turns the per-PR evidence records into one self-contained HTML page:

- **Framework readiness** for SOC 2, ISO 27001, ISO 42001, NIST AI RMF and OWASP LLM: the share of in-scope controls with no open findings across open PRs, and which requirements are open
- **Control-by-PR matrix** showing each control as *fail / no findings / performed / not applicable* on each change
- **Open critical and high findings**, CISA KEV count (and how many are past CISA's due date), attack paths, risky agent tools, and the **AI system inventory** with risk levels

Copy [`examples/dashboard-workflow.yml`](examples/dashboard-workflow.yml) into the reviewed repo and set **Settings → Pages → Source: GitHub Actions**. The page is rebuilt and published after every AuditLens run.

```bash
python -m auditlens.dashboard --evidence-dir ./evidence --prs prs.json --repo owner/name --out site/index.html
```

> Readiness here measures automated change review only. It is not an audit opinion, and "no findings" is never reported as "pass".

## Framework coverage

The catalog in [`controls/controls.yaml`](controls/controls.yaml) contains 24 controls:

| Area | Controls | Frameworks |
|---|---|---|
| Identity, secrets, access | AL-01 – AL-03 | SOC 2 CC6.x · ISO 27001 A.5.15–A.5.18, A.8.2–A.8.5 |
| Data protection | AL-04 – AL-06 | SOC 2 CC6.1/6.6/6.7, C1.1 · ISO 27001 A.8.11/8.12/8.24, A.5.34 |
| Secure development & change | AL-07 – AL-09 | SOC 2 CC7.2/CC8.1 · ISO 27001 A.8.15, A.8.25–A.8.28, A.8.32 |
| Vulnerability management | AL-10 – AL-12 | SOC 2 CC7.1 · ISO 27001 A.8.8/A.8.9 · OWASP LLM03 |
| Third parties | AL-13 | SOC 2 CC9.2 · ISO 27001 A.5.19/A.5.21 · ISO 42001 A.10.3 · AI RMF GOVERN 6.1 |
| AI governance & AI security | AL-20 – AL-30 | ISO 42001 Annex A · NIST AI RMF · OWASP LLM01–LLM10 |

The configuration-evidence controls (CF-01 – CF-26) live separately in [`controls/config_controls.yaml`](controls/config_controls.yaml).

> The mapping is a curated demonstration subset. Verify references against the licensed standard text before relying on them for an audit.

## Self-assessment

AuditLens is itself an AI system, so it follows its own rules:

- **Purpose:** assist (not replace) human security review of code changes
- **Autonomy:** informational / human-in-the-loop. It comments and can fail a check; humans decide
- **Data sent to model:** the PR diff and policy text. No secrets are intentionally sent, but a diff containing a committed secret will be included. The secret scanner flags these and the credential should be rotated
- **Key risks:** false negatives, hallucinated findings, prompt injection via code comments in the diff
- **Mitigations:** deterministic layer independent of the LLM, schema-forced output, control-ID and file validation, 🤖 labelling, policy quote required for every LLM finding. The LLM never decides an evidence pass or fail; AI-written evidence narratives must cite real record IDs or fall back to a template

Full details: **[AI System Card](SYSTEM_CARD.md)** (inventory entry, impact assessment, risks and mitigations). AuditLens also reviews its own pull requests, with documented exclusions in [`.auditlens/ignore`](.auditlens/ignore).

## Roadmap

- [x] MITRE ATT&CK and ATLAS attack paths per change
- [x] Inline one-click fix suggestions on specific lines
- [x] Daily configuration evidence from GitHub, Okta and AWS, signed and hash-chained
- [ ] STRIDE threat model per change
- [ ] OSCAL catalog import for full framework coverage
- [ ] GRC platform export (evidence push via API)
- [ ] Policy drift detection: flag when code patterns contradict a policy that changed
- [ ] Evidence locker copy to S3 Object Lock (WORM) storage
- [ ] SIEM and threat-intel lab: AuditLens events into Wazuh, enriched by OpenCTI

## Disclaimer

The policies, demo app and credentials in this repo are fictional. The live evidence runs on the author's personal, non-production accounts. AuditLens supports, but does not replace, a formal audit or a qualified assessor.

## License

MIT

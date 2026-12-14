#!/usr/bin/env bash
# Updates an existing acme-support-app demo so it shows the v2 features
# (attack paths, excessive agency, endpoint auth, one-click fixes, code scanning).
#
# Run it from inside your acme-support-app folder:
#   bash ~/projects/auditlens/demo/upgrade_demo_v2.sh
#
# What it does:
#   1. Branch "auditlens-v2" from main: lets the AuditLens workflow upload to the Security tab
#      (adds security-events: write and sarif-upload). Opens a PR, because main is protected.
#   2. Branch pr1-s3-exports: adds an unauthenticated POST /exports/<customer_id> endpoint.
#   3. Branch pr3-ai-support-bot: gives the bot two more tools (issue_refund, send_email).
# Everything stays fictional and intentionally insecure. Nothing is merged for you.
set -euo pipefail

if [ ! -f app/main.py ] || [ ! -f .github/workflows/auditlens.yml ]; then
  echo "Run this from inside your acme-support-app folder." >&2; exit 1
fi
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "You have uncommitted changes. Commit or stash them first." >&2; exit 1
fi

git fetch -q origin

# ---------- 1. Workflow: allow uploads to GitHub code scanning ----------
git checkout -q main && git pull -q
if git ls-remote --exit-code --heads origin auditlens-v2 >/dev/null 2>&1; then
  git checkout -q -B auditlens-v2 origin/auditlens-v2     # re-run: continue the existing branch
else
  git checkout -q -B auditlens-v2 main
fi
python3 - <<'PY'
p = ".github/workflows/auditlens.yml"
s = open(p).read()
if "security-events" not in s:
    s = s.replace("  pull-requests: write\n", "  pull-requests: write\n  security-events: write\n", 1)
if "sarif-upload" not in s:
    s = s.replace("          fail-on: critical\n", '          fail-on: critical\n          sarif-upload: "true"\n', 1)
open(p, "w").write(s)
PY
if [ -n "$(git status --porcelain)" ]; then
  git commit -qam "AuditLens v2: upload findings to GitHub code scanning"
  git push -q -u origin auditlens-v2
  gh pr create --fill --head auditlens-v2 || true
  echo "✓ Opened a PR for the workflow change (branch auditlens-v2)."
else
  echo "✓ Workflow already up to date."
fi

# ---------- 2. Export PR: add an endpoint with no authentication ----------
git checkout -q -B pr1-s3-exports origin/pr1-s3-exports   # GitHub copy is the source of truth
python3 - <<'PY'
p = "app/exports.py"
s = open(p).read()
if "export_route" not in s:
    if "from app.main import app" not in s:
        s = s.replace("from flask import request\n", "from flask import request\n\nfrom app.main import app\n", 1)
    s = s.rstrip("\n") + '''


@app.post("/exports/<customer_id>")
def export_route(customer_id):
    export_tickets(customer_id)
    return {"status": "exported"}
'''
    open(p, "w").write(s)
PY
if [ -n "$(git status --porcelain)" ]; then
  git commit -qam "Add export endpoint"
  git push -q -u origin HEAD
  echo "✓ pr1-s3-exports: added POST /exports/<customer_id>."
fi

# ---------- 3. AI bot PR: more powerful tools ----------
git checkout -q -B pr3-ai-support-bot origin/pr3-ai-support-bot
python3 - <<'PY'
p = "app/support_bot.py"
s = open(p).read()
if "issue_refund" not in s:
    s = s.replace(
        '''    {"name": "lookup_order", "description": "Look up an order by id", "input_schema": {"type": "object"}},\n]''',
        '''    {"name": "lookup_order", "description": "Look up an order by id", "input_schema": {"type": "object"}},
    {"name": "issue_refund", "description": "Refund a customer's order to their card", "input_schema": {"type": "object"}},
    {"name": "send_email", "description": "Email the customer from support@acme.example", "input_schema": {"type": "object"}},
]''', 1)
    open(p, "w").write(s)
PY
if [ -n "$(git status --porcelain)" ]; then
  git commit -qam "Add refund and email tools"
  git push -q -u origin HEAD
  echo "✓ pr3-ai-support-bot: added issue_refund and send_email tools."
fi

git checkout -q main
echo
echo "Done. Next: merge the auditlens-v2 PR, then run 'gh pr update-branch' on PRs 1-3."

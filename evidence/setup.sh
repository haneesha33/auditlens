#!/usr/bin/env bash
# Creates your PRIVATE evidence repository and puts the daily evidence workflow in it.
#   bash ~/projects/auditlens/evidence/setup.sh
# Safe to re-run: it never overwrites your config once it exists.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
command -v gh >/dev/null || { echo "Install the GitHub CLI first: brew install gh"; exit 1; }
USER_NAME=$(gh api user --jq .login)
REPO="${EVIDENCE_REPO:-auditlens-evidence}"
DEST="${EVIDENCE_DIR:-$HOME/projects/$REPO}"

echo "==> GitHub user: $USER_NAME · evidence repo: $USER_NAME/$REPO (private)"
if ! gh repo view "$USER_NAME/$REPO" >/dev/null 2>&1; then
  gh repo create "$USER_NAME/$REPO" --private --description "Automated compliance evidence (AuditLens)" >/dev/null
  echo "✓ Created private repository $USER_NAME/$REPO"
fi
[ -d "$DEST/.git" ] || gh repo clone "$USER_NAME/$REPO" "$DEST" -- -q
cd "$DEST"

mkdir -p .github/workflows locker
sed "s/YOUR_GITHUB_USERNAME/$USER_NAME/g" "$HERE/evidence-workflow.yml" > .github/workflows/evidence.yml
if [ ! -f auditlens-evidence.yml ]; then
  sed "s/YOUR_GITHUB_USERNAME/$USER_NAME/g" "$HERE/auditlens-evidence.yml" > auditlens-evidence.yml
fi
cp "$HERE/aws-evidence-role.yaml" aws-evidence-role.yaml
touch locker/.keep
cat > .gitignore <<'EOF'
.auditlens-tool/
.auditlens-session.json
*.pem
EOF
cat > README.md <<EOF
# Compliance evidence locker (private)

Collected daily by [AuditLens](https://github.com/$USER_NAME/auditlens): read-only API evidence from GitHub,
Okta and AWS, tested against \`auditlens-evidence.yml\`, rendered for auditors, hashed, chained and signed.

- Latest dashboard: \`locker/dashboard.html\` (download and open)
- Failing controls: Issues labelled \`control-failure\`
- Verify the locker: \`python -m auditlens.collect verify --locker locker\` (from an AuditLens checkout)
EOF

git add -A
if ! git diff --cached --quiet; then
  git commit -qm "Set up AuditLens configuration evidence"
  git push -q -u origin HEAD
  echo "✓ Workflow and config pushed"
fi

echo
echo "Next: edit $DEST/auditlens-evidence.yml (your Okta domain), then add secrets:"
echo "  gh secret set EVIDENCE_GITHUB_TOKEN --repo $USER_NAME/$REPO"
echo "  gh secret set OKTA_CLIENT_ID        --repo $USER_NAME/$REPO"
echo "  gh secret set OKTA_PRIVATE_KEY      --repo $USER_NAME/$REPO < path/to/okta-private-key.pem"
echo "  gh variable set AWS_EVIDENCE_ROLE_ARN --repo $USER_NAME/$REPO --body arn:aws:iam::...:role/AuditLensEvidenceReadOnly"

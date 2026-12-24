#!/usr/bin/env bash
# Refresh data/ from the public sources, then show what changed.
#
#   scripts/update.sh
#
# 1. Downloads MITRE ATT&CK Enterprise data and rewrites the technique fields.
# 2. Downloads Microsoft's threat actor naming map and reports what changed.
#    It only reports: vendor names are never edited automatically.
# 3. Validates the data.
#
# Nothing is committed or pushed. Review `git diff`, edit names by hand if
# needed, then commit and push when you are happy.
set -euo pipefail
cd "$(dirname "$0")/.."

ATTACK_URL=https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
MS_URL=https://raw.githubusercontent.com/microsoft/mstic/master/PublicFeeds/ThreatActorNaming/MicrosoftMapping.json

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "Downloading ATT&CK data (about 50 MB)..."
curl -fsSL -o "$tmp/enterprise-attack.json" "$ATTACK_URL"
echo "Downloading Microsoft's naming map..."
curl -fsSL -o "$tmp/ms.json" "$MS_URL"

echo
python3 - "$tmp/enterprise-attack.json" <<'EOF'
import json, sys
mods = [o['modified'] for o in json.load(open(sys.argv[1]))['objects'] if o.get('modified')]
print(f"ATT&CK data last modified: {max(mods)[:10]}")
EOF

echo
echo "== Refreshing ATT&CK techniques =="
python3 scripts/refresh_attack.py "$tmp/enterprise-attack.json" data

echo
echo "== Checking Microsoft's map =="
python3 scripts/check_microsoft.py "$tmp/ms.json" data --update-snapshot

echo
echo "== Validating =="
python3 scripts/validate.py data

echo
echo "== Changed files =="
git status --short data
echo
echo "Next: review with 'git diff data', fix any names by hand, then commit and push."

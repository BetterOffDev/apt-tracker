#!/usr/bin/env bash
# Assemble the publishable site in _site/: the page plus a copy of data/.
#
# Preview locally:
#   scripts/build_site.sh
#   python3 -m http.server --directory _site
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf _site
mkdir _site
cp -R site/. _site/
cp -R data _site/data
echo "Built _site/"

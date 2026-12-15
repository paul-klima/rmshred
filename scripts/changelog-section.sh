#!/usr/bin/env bash
# Print the CHANGELOG.md section for a version (used as GitHub release notes).
# Usage: scripts/changelog-section.sh 1.2.3
set -euo pipefail
ver="${1#v}"
awk -v v="$ver" '
  /^## / { if (found) exit; if (index($0, "[" v "]") || $2 == v) { found = 1; next } }
  found { print }
' CHANGELOG.md

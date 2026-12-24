#!/usr/bin/env bash
set -euo pipefail
# Build source-only staging archives. Full runtime qualification is separate.
python3 scripts/build-staging-release.py "${1:-HEAD}" "${2:-dist}"

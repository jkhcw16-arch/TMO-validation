#!/usr/bin/env bash
set -euo pipefail
python3 scripts/build-staging-release.py HEAD "${2:-dist}"

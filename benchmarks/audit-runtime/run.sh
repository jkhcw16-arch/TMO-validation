#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ "$#" -ne 1 ]; then echo "Usage: $0 /path/to/TMO-validation" >&2; exit 2; fi
export TMO_REPO="$(cd "$1" && pwd)"
if [ -n "$(git -C "$TMO_REPO" status --porcelain --untracked-files=all -- src/validation)" ]; then
  echo "Validation sources modified; refusing to benchmark" >&2
  exit 1
fi
if [ -z "${TMO_RESULTS:-}" ]; then
  OUT="$(mktemp -d "${TMPDIR:-/tmp}/tmo-benchmark-results.XXXXXXXX")"
  export TMO_RESULTS="$OUT/results.json"
fi
LOG="${TMO_LOG:-${TMO_RESULTS%.json}.log}"
printf 'Raw results: %s
Log: %s
' "$TMO_RESULTS" "$LOG"
# Node v24.24.0 was used; no npm install, source rewrite, or GitHub write.
node --disable-warning=ExperimentalWarning --experimental-transform-types --expose-gc \
  --import "$HERE/load.mjs" "$HERE/benchmark.mjs" 2>&1 | tee "$LOG"

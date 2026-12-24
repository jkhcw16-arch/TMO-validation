#!/usr/bin/env bash
set -euo pipefail
ref=${1:-HEAD}
out=$(realpath -m "${2:-staging-qualification}")
[[ "$(node -v)" == v24.24.0 && "$(npm -v)" == 11.21.3 ]] || { echo 'Unexpected Node/npm toolchain'; exit 1; }
test ! -e "$out"
mkdir -p "$out"
for n in a b; do
  python3 scripts/build-staging-release.py "$ref" "$out/$n"
  mkdir "$out/$n/src"
  tar -xzf "$out/$n/"*.tar.gz -C "$out/$n/src"
  (cd "$out/$n/src"; npm ci --no-audit --no-fund; npm run build; npm pack --ignore-scripts --pack-destination "$out/$n")
  python3 scripts/build-staging-release.py --finalize "$out/$n"
  (cd "$out/$n"; sha256sum -c SHA256SUMS.txt)
done
for f in "$out/a/"*.tar.gz "$out/a/"*.zip "$out/a/"*.tgz "$out/a/provenance.json" "$out/a/SHA256SUMS.txt"; do cmp "$f" "$out/b/${f##*/}"; done
echo 'Independent source and runtime builds identical'
# All tests operate on source extracted from the release archive, never the checkout.
(
  cd "$out/a/src"
  npm run ci
  npm run test:property
)
# The runtime smoke and strict TS contract use the identical npm artifact in a clean
# consumer outside the source extraction. Only synthetic public-key fixtures and
# locked development toolchain type declarations are copied into that consumer.
src="$out/a/src"
consumer="$out/consumer"
mkdir "$consumer"
cp "$src/scripts/staging-installed-smoke.mjs" "$consumer/smoke.mjs"
cp "$src/scripts/staging-installed-contract.mts" "$consumer/contract.mts"
cp "$src/scripts/staging-le-context-proof-smoke.mjs" "$consumer/le-context-proof-smoke.mjs"
cp "$src/scripts/core-package-smoke.mjs" "$consumer/core-package-smoke.mjs"
cp "$src/scripts/core-package-contract.mts" "$consumer/core-package-contract.mts"
cp -r "$src/test/ed/fixtures/retained-production" "$consumer/fixtures"
(
  cd "$consumer"
  printf '{"private":true,"type":"module"}\n' > package.json
  npm install --offline --ignore-scripts --no-audit --no-fund "$out/a/"*.tgz
  mkdir -p node_modules/@types
  cp -r "$src/node_modules/@types/node" node_modules/@types/node
  cp -r "$src/node_modules/undici-types" node_modules/undici-types
  pkg=node_modules/@jamiekinney/tmo-validation
  test "$(node -p "require('./$pkg/package.json').version")" = 1.0.1-rc.1
  test "$(node -p "require('./$pkg/package.json').private")" = true
  cmp "$pkg/LICENSE" "$src/LICENSE"
  cmp "$pkg/src/profiles/ca/LICENSE" "$src/src/profiles/ca/LICENSE"
  cmp "$pkg/src/profiles/ed/LICENSE" "$src/src/profiles/ed/LICENSE"
  node smoke.mjs
  node core-package-smoke.mjs
  node le-context-proof-smoke.mjs
  "$src/node_modules/.bin/tsc" --types node --noEmit --strict --target ES2022 --module NodeNext --moduleResolution NodeNext contract.mts core-package-contract.mts
)
echo 'Clean installed package, profile notices, strict TS and authenticated replay verified'

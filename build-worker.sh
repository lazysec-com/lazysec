#!/bin/bash
# Builds the worker: bash build-worker.sh [linux-x64 linux-arm64]. The options matter: without them, files in the
# current folder (.env, bunfig.toml) and the variable BUN_BE_BUN could make the program run other code.
set -euo pipefail
cd "$(dirname "$0")"; mkdir -p dist
[ $# -gt 0 ] || set -- linux-x64 linux-arm64
for target in "$@"; do
  bun build --compile --minify --trim --no-compile-autoload-dotenv --no-compile-autoload-bunfig \
    --target="bun-$target" packages/worker/src/main.ts --outfile "dist/lazysec-worker-$target" >dist/build.log 2>&1 || { tail -20 dist/build.log; exit 1; }
  echo "dist/lazysec-worker-$target $(($(wc -c <"dist/lazysec-worker-$target") / 1000000)) MB"
done

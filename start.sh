#!/bin/bash
# Starts the interface from this folder. Everything after it goes to lazysec: ./start.sh --help
set -euo pipefail
cd "$(dirname "$0")"
for d in "$HOME/.bun/bin" "$PWD"/../experiments/.tools/bun-darwin-*; do command -v bun >/dev/null || [ ! -x "$d/bun" ] || PATH="$d:$PATH"; done
command -v bun >/dev/null || { echo "Bun is missing. Install it: https://bun.com/docs/installation" >&2; exit 1; }
[ -d node_modules ] || bun install --frozen-lockfile --ignore-scripts
if [ ! -f dist/web/browser/index.html ] || [ -n "$(find web/src web/libs web/public web/package.json web/angular.json packages/api/src packages/app/src/messages.ts -newer dist/web/browser/index.html -print | head -1)" ]; then
  # Angular needs a recent Node to build the page.
  recent() { node -e 'const [a, b] = process.versions.node.split(".").map(Number); process.exit(a >= 26 || (a === 24 && b >= 15) || (a === 22 && b >= 23) ? 0 : 1)' 2>/dev/null; }
  recent || { d="$PWD/../experiments/.tools/node-darwin-arm64/bin"; [ ! -x "$d/node" ] || PATH="$d:$PATH"; }
  recent || { echo "Building the page needs Node 24.15 or newer" >&2; exit 1; }
  echo "Building the page..."
  (cd web; bun install --frozen-lockfile --ignore-scripts >/dev/null; npx ng build >../dist/web.log 2>&1) || { tail -30 dist/web.log; exit 1; }
fi
exec bun packages/app/src/main.ts "$@"

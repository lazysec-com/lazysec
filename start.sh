#!/bin/bash
# Starts the interface from this folder. Everything after it goes to lazysec: ./start.sh --help
# ./start.sh --dev   while changing the code: builds again after every change, and the open page reloads itself
set -euo pipefail
cd "$(dirname "$0")"
. ./find-bun.sh; find_bun || { echo "Bun 1.5 or newer is missing. Install it: https://bun.com/docs/installation" >&2; exit 1; }
[ -d node_modules ] || bun install --frozen-lockfile --ignore-scripts
dev=no; for a in "$@"; do [ "$a" != --dev ] || dev=yes; done
if [ $dev = yes ] || [ ! -f dist/web/browser/index.html ] || [ -n "$(find web/src web/libs web/public web/package.json web/angular.json packages/api/src packages/app/src/messages.ts -newer dist/web/browser/index.html -print | head -1)" ]; then
  # Angular needs a recent Node to build the page.
  recent() { node -e 'const [a, b] = process.versions.node.split(".").map(Number); process.exit(a >= 26 || (a === 24 && b >= 15) || (a === 22 && b >= 23) ? 0 : 1)' 2>/dev/null; }
  recent || { d="$PWD/../experiments/.tools/node-darwin-arm64/bin"; [ ! -x "$d/node" ] || PATH="$d:$PATH"; }
  recent || { echo "Building the page needs Node 24.15 or newer" >&2; exit 1; }
  echo "Building the page..."; mkdir -p dist
  (cd web; bun install --frozen-lockfile --ignore-scripts >/dev/null; npx ng build >../dist/web.log 2>&1) || { tail -30 dist/web.log; exit 1; }
fi
[ $dev = yes ] || exec bun packages/app/src/main.ts "$@"

# Two programs: one builds the page, one runs lazysec and starts again when its own code changes.
(cd web; exec node node_modules/@angular/cli/bin/ng.js build --watch 2>&1 </dev/null) | sed -l 's/^/page: /' | grep --line-buffered -iE 'complete|error|\.ts:' &
children() { pgrep -P $$ 2>/dev/null || true; }
stop() { trap - EXIT INT TERM; for p in $(children); do for c in $(pgrep -P "$p" 2>/dev/null); do kill "$c" 2>/dev/null || true; done; kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap stop EXIT; trap 'exit 0' INT TERM
open=yes; port=9120; last=; for a in "$@"; do [ "$a" != --no-open ] || open=no; [ "$last" != --port ] || port=$a; last=$a; done
[ $open = no ] || (sleep 2; open "http://localhost:$port" 2>/dev/null || xdg-open "http://localhost:$port" 2>/dev/null || true) &
echo "It follows changes in the code. After a change in lazysec itself (packages/), it asks for the password again."
bun --watch --no-clear-screen packages/app/src/main.ts --no-open "$@" &
wait $!

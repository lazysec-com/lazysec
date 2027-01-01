#!/bin/bash
# Builds the worker and its packages: bash build-worker.sh [linux-x64 linux-arm64]. The options matter: without them, files in the
# current folder (.env, bunfig.toml) and the variable BUN_BE_BUN could make the program run other code.
# Only for tests: LAZYSEC_OUT, LAZYSEC_VERSION, LAZYSEC_SIGNERS, LAZYSEC_URL, LAZYSEC_MODULES_URL and LAZYSEC_ABUSE_URL.
set -euo pipefail
cd "$(dirname "$0")"; out=${LAZYSEC_OUT:-dist}; modules=${LAZYSEC_MODULES:-../lazysec-modules}; mkdir -p "$out"
[ $# -gt 0 ] || set -- linux-x64 linux-arm64
if [ "$1" = --script ]; then out=$2; mkdir -p "$out"; set --; fi  # only the install script, for release.sh
signers=${LAZYSEC_SIGNERS:-install/release-signers}; url=${LAZYSEC_URL:-https://github.com/lazysec-com/lazysec/releases/latest/download}; modules_url=${LAZYSEC_MODULES_URL:-https://github.com/lazysec-com/lazysec-modules/releases/latest/download}
abuse_url=${LAZYSEC_ABUSE_URL:-https://api.abuseipdb.com/api/v2}; export signers url modules_url abuse_url
build=$(bun -e 'const f = Bun.file(process.env.signers), pkg = await Bun.file("packages/worker/package.json").json(); console.log(JSON.stringify({ version: process.env.LAZYSEC_VERSION || pkg.version, signers: await f.exists() ? await f.text() : "", url: process.env.url, modules: process.env.modules_url, abuse: process.env.abuse_url }))')
for target in "$@"; do
  name="lazysec-worker-$target"; folder="$out/$target/lazysec-worker"; rm -rf "${out:?}/$target"; mkdir -p "$folder/modules"
  bun build --compile --minify --trim --no-compile-autoload-dotenv --no-compile-autoload-bunfig --define "LAZYSEC_BUILD=$build" \
    --target="bun-$target" packages/worker/src/main.ts --outfile "$folder/lazysec-worker" >"$out/build.log" 2>&1 || { tail -20 "$out/build.log"; exit 1; }
  cp install/lazysec-*.service install/lazysec-update.timer install/lazysec-update.path LICENSE "$folder/"
  for m in "$modules"/*/module.toml; do m=$(dirname "$m"); mkdir "$folder/modules/$(basename "$m")"; cp "$m"/*.toml "$folder/modules/$(basename "$m")/"; done
  mkdir "$folder/modules/package"; cp "$modules/package/package.toml" "$folder/modules/package/"
  COPYFILE_DISABLE=1 tar --no-xattrs -C "$out/$target" -cf - lazysec-worker | gzip -6 >"$out/$name.tar.gz"
  echo "$out/$name.tar.gz $(($(wc -c <"$out/$name.tar.gz") / 1000000)) MB"
done
# The install script, with the same key as the program.
bun -e 'const f = Bun.file(process.env.signers), keys = await f.exists() ? (await f.text()).trim() : ""; if (/\x27/.test(keys + process.env.url)) throw new Error("not possible"); await Bun.write(process.argv[1], (await Bun.file("install/install-worker.sh").text()).replace("@SIGNERS@", () => keys).replace("@URL@", () => process.env.url))' "$out/install-worker.sh"

#!/bin/bash
# release.sh from beginning to end, with a stand-in for GitHub: bash tests/release.sh
set -euo pipefail
cd "$(dirname "$0")/.."; src=$PWD; W=$(mktemp -d); trap 'rm -rf "${W:?}"' EXIT
ok() { echo "ok $*"; }
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com GIT_CONFIG_GLOBAL=/dev/null HOME="$W" GH="$W/gh" LAZYSEC_KEY_FILE="$W/key" LAZYSEC_TRIES=1
mkdir -p "$W/bin" "$GH/draft" "$W/r"; git init -q --bare "$W/origin.git"
git ls-files -co --exclude-standard | while read -r f; do [ ! -e "$f" ] || { mkdir -p "$W/r/$(dirname "$f")"; cp "$f" "$W/r/$f"; }; done
cat >"$W/bin/gh" <<'G'
#!/bin/bash
echo "$*" >>"$GH/calls"
case "$1 $2" in
  'auth status') exit 1;; # as with a second, expired account
  'api repos/lazysec-com/lazysec') [ ! -e "$GH/noaccess" ] || { echo 'HTTP 401' >&2; exit 1; }; echo true;;
  'run list') case "$*" in *check.yml*) cat "$GH/check";; *) echo 7;; esac;;
  'run watch') ;;
  'release view') cat "$GH/isdraft";;
  'release download') while [ $# -gt 0 ]; do case $1 in -p) f=$2;; -D) d=$2;; esac; shift; done; cp "$GH/draft/$f" "$d/";;
  'attestation verify') if [ "$3" = --help ]; then [ -e "$GH/old" ] || echo '--source-digest --signer-workflow'; exit; fi; [ ! -e "$GH/forged" ] && [[ "$*" == *"--source-digest $(cat "$GH/commit")"* ]];;
  'release upload') shift 2; for f in "$@"; do [ ! -f "$f" ] || cp "$f" "$GH/draft/"; done;;
  'release edit') [[ "$*" == *--draft=false* ]] && echo false >"$GH/isdraft";;
  *) echo "unexpected: $*" >&2; exit 1;;
esac
G
chmod +x "$W/bin/gh"; export PATH="$W/bin:$PATH"; cd "$W/r"; rm -f install/release-signers
V=$(grep -oE '"version": "[0-9.]+"' packages/worker/package.json | cut -d'"' -f4); echo success >"$GH/check"; echo true >"$GH/isdraft"
git init -q -b main; git remote add origin "$W/origin.git"; git add -A; git commit -qm one; git push -q origin main
refuses() { local want=$1; shift; if "$@" >"$W/out" 2>&1; then echo "should have stopped: $want"; exit 1; fi; grep -q "$want" "$W/out" || { echo "expected: $want"; cat "$W/out"; exit 1; }; }
refuses 'no signing key' ./release.sh "$V"
ssh-keygen -q -t ed25519 -N '' -f "$W/key"; echo "lazysec namespaces=\"lazysec-release\" $(cut -d' ' -f1,2 "$W/key.pub")" >install/release-signers
refuses 'not committed' ./release.sh "$V"; git add -A; git commit -qm key; refuses 'Push first' ./release.sh "$V"; git push -q origin main; git rev-parse HEAD >"$GH/commit"
bun=$(command -v bun); plain="$W/bin:/usr/bin:/bin:/usr/sbin:/sbin"; refuses 'newer is missing' env PATH="$plain" ./release.sh "$V"
mkdir -p "$W/.bun/bin"; printf '#!/bin/bash\necho 1.1.22\n' >"$W/.bun/bin/bun"; chmod +x "$W/.bun/bin/bun"; refuses 'newer is missing' env PATH="$plain" ./release.sh "$V"; rm "$W/.bun/bin/bun"
ln -s "$bun" "$W/.bun/bin/bun"; refuses 'another version' env PATH="$plain" ./release.sh 99.0.0; rm "$W/.bun/bin/bun"
touch "$GH/noaccess"; refuses 'cannot publish to' ./release.sh "$V"; rm "$GH/noaccess"
touch "$GH/old"; refuses 'brew upgrade gh' ./release.sh "$V"; rm "$GH/old"; refuses 'another version' ./release.sh 99.0.0; echo failure >"$GH/check"; refuses 'not green' ./release.sh "$V"; echo success >"$GH/check"
refuses 'New in' bash -c "echo n | ./release.sh $V"; [ -z "$(git tag)" ]
ok "stops without a key, a push, the right version, green checks or a yes"

for a in x64 arm64; do echo "package $a" >"$GH/draft/lazysec-worker-linux-$a.tar.gz"; done; bash build-worker.sh --script "$GH/draft"
touch "$GH/forged"; refuses 'not built by GitHub' bash -c "echo y | ./release.sh $V"; rm "$GH/forged"
echo '# x' >>"$GH/draft/install-worker.sh"; refuses 'not the one of this commit' ./release.sh "$V"; bash build-worker.sh --script "$GH/draft"
refuses 'Nothing was published' bash -c "echo n | ./release.sh $V"; [ ! -e "$GH/draft/release.txt" ]; [ "$(cat "$GH/isdraft")" = true ]
mv "$W/key" "$W/mine"; mv "$W/key.pub" "$W/mine.pub"; ssh-keygen -q -t ed25519 -N '' -f "$W/key"; refuses 'not the one in install' bash -c "echo y | ./release.sh $V"; mv "$W/mine" "$W/key"; mv "$W/mine.pub" "$W/key.pub"; [ "$(cat "$GH/isdraft")" = true ]
ok "a forged build, another install script, a no or a wrong key publishes nothing"

echo y | ./release.sh "$V" --urgent >"$W/out" 2>&1 || { cat "$W/out"; exit 1; }; grep -q "Published $V" "$W/out"; [ "$(cat "$GH/isdraft")" = false ]; [ "$(git ls-remote origin "refs/tags/v$V" | wc -l | tr -d ' ')" = 1 ]
cd "$GH/draft"; ssh-keygen -Y verify -f "$W/r/install/release-signers" -I lazysec -n lazysec-release -s release.txt.sig <release.txt >/dev/null; tail -n +5 release.txt | shasum -a 256 -c --quiet -
cat >"$W/read.ts" <<'T'
const { readRelease } = await import(`${process.argv[2]}/packages/worker/src/release.ts`); const r = readRelease(await Bun.file(process.argv[3]!).text()); if (!r.urgent || r.files.size !== 3) process.exit(1)
T
bun "$W/read.ts" "$src" "$PWD/release.txt"
cd "$W/r"; refuses 'published already' ./release.sh "$V"; git commit -q --allow-empty -m next; git push -q origin main; refuses 'for another commit' ./release.sh "$V"
ok "signs what was built, the worker understands it, and a version is never published twice"

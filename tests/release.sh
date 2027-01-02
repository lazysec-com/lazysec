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
  'run list') case "$*" in *check.yml*databaseId*) echo 5;; *check.yml*) cat "$GH/check";; *) echo 7;; esac;;
  'run watch') [ "$3" != 7 ] || touch "$GH/made";;
  'release view') [ -e "$GH/made" ] || exit 1; cat "$GH/isdraft";;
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
refuses 'not committed' ./release.sh "$V"; git add -A; git commit -qm 'chore: key'
bun=$(command -v bun); plain="$W/bin:/usr/bin:/bin:/usr/sbin:/sbin"; refuses 'newer is missing' env PATH="$plain" ./release.sh "$V"
mkdir -p "$W/.bun/bin"; printf '#!/bin/bash\necho 1.1.22\n' >"$W/.bun/bin/bun"; chmod +x "$W/.bun/bin/bun"; refuses 'newer is missing' env PATH="$plain" ./release.sh "$V"; rm "$W/.bun/bin/bun"
ln -s "$bun" "$W/.bun/bin/bun"; refuses 'not a version' env PATH="$plain" ./release.sh 99; refuses 'Nothing was changed' env PATH="$plain" ./release.sh "$V" </dev/null; rm "$W/.bun/bin/bun"
touch "$GH/noaccess"; refuses 'cannot publish to' ./release.sh "$V"; rm "$GH/noaccess"
touch "$GH/old"; refuses 'brew upgrade gh' ./release.sh "$V"; rm "$GH/old"; refuses 'Nothing was changed' bash -c "echo n | ./release.sh $V"; [ "$(git rev-parse origin/main)" != "$(git rev-parse HEAD)" ]
echo failure >"$GH/check"; refuses 'not green' bash -c "echo y | ./release.sh $V"; echo success >"$GH/check"; git rev-parse HEAD >"$GH/commit"; [ "$(git rev-parse origin/main)" = "$(git rev-parse HEAD)" ]; [ -z "$(git tag)" ]
ok "stops without a key, a push, a real version, green checks or a yes"

for a in x64 arm64; do echo "package $a" >"$GH/draft/lazysec-worker-linux-$a.tar.gz"; echo "add-on $a" >"$GH/draft/lazysec-addon-nginx-linux-$a.tar.gz"; done; bash build-worker.sh --script "$GH/draft"
touch "$GH/forged"; refuses 'not built by GitHub' bash -c "echo y | ./release.sh $V"; rm "$GH/forged"
echo '# x' >>"$GH/draft/install-worker.sh"; refuses 'not the one of this commit' ./release.sh "$V"; bash build-worker.sh --script "$GH/draft"
refuses 'Nothing was published' bash -c "echo n | ./release.sh $V"; [ ! -e "$GH/draft/release.txt" ]; [ "$(cat "$GH/isdraft")" = true ]
mv "$W/key" "$W/mine"; mv "$W/key.pub" "$W/mine.pub"; ssh-keygen -q -t ed25519 -N '' -f "$W/key"; refuses 'not the one in install' bash -c "echo y | ./release.sh $V"; mv "$W/mine" "$W/key"; mv "$W/mine.pub" "$W/key.pub"; [ "$(cat "$GH/isdraft")" = true ]
ok "a forged build, another install script, a no or a wrong key publishes nothing"

echo y | ./release.sh "$V" --urgent >"$W/out" 2>&1 || { cat "$W/out"; exit 1; }; grep -q "Published $V" "$W/out"; [ "$(cat "$GH/isdraft")" = false ]; [ "$(git ls-remote origin "refs/tags/v$V" | wc -l | tr -d ' ')" = 1 ]
cd "$GH/draft"; ssh-keygen -Y verify -f "$W/r/install/release-signers" -I lazysec -n lazysec-release -s release.txt.sig <release.txt >/dev/null; tail -n +5 release.txt | shasum -a 256 -c --quiet -
cat >"$W/read.ts" <<'T'
const { readRelease } = await import(`${process.argv[2]}/packages/worker/src/release.ts`); const r = readRelease(await Bun.file(process.argv[3]!).text()); if (!r.urgent || r.files.size !== 5) process.exit(1)
T
bun "$W/read.ts" "$src" "$PWD/release.txt"
cd "$W/r"; refuses 'published already' ./release.sh "$V"; refuses 'nothing new since' ./release.sh; git commit -q --allow-empty -m 'fix: x'; refuses 'is not newer than' ./release.sh "$V"
ok "signs what was built, the worker understands it, and a version is never published twice"

# The proposal. Each case starts from the published version, in a copy. TEXT is what is typed.
IFS=. read -r a b c <<<"$V"; minor="$a.$((b + 1)).0"; patch="$a.$b.$((c + 1))"; git reset -q --hard "v$V"; git push -qf origin main
proposes() { # VERSION COMMIT...
  local want=$1 m; shift; git reset -q --hard "v$V"; for m in "$@"; do git commit -q --allow-empty -m "$m"; done
  (echo n | ./release.sh >"$W/out" 2>&1) && exit 1; grep -q "Nothing was changed" "$W/out" || { cat "$W/out"; exit 1; }; [ -z "$(git status --porcelain)" ]; git rev-parse -q --verify "v$want" >/dev/null && exit 1
  printf '%s\n' "$(echo | bash -c '. ./next-version.sh; count_up "$1" "v$1..HEAD" >/dev/null; echo "$next"' _ "$V")" | grep -qx "$want" || { echo "expected $want for: $*"; cat "$W/out"; exit 1; }
}
proposes "$patch" 'fix: one' 'docs: two'; proposes "$patch" 'chore(ci): one'; proposes "$minor" 'fix: one' 'feat: two' 'fix: three'; proposes "$minor" 'feat(web): one'; proposes "$minor" 'Nginx: no label'
if [ "$a" = 0 ]; then big=$minor; else big="$((a + 1)).0.0"; fi; proposes "$big" 'fix!: one'; proposes "$big" $'fix: one\n\nBREAKING CHANGE: two'
[ "$(bash -c '. ./next-version.sh; git tag v1.9.9; count_up 1.9.9 v1.9.9..HEAD >/dev/null; echo $next; git tag -d v1.9.9 >/dev/null')" = 1.9.9 ]; [ "$(bash -c '. ./next-version.sh; count_up 1.9.9 HEAD~1..HEAD >/dev/null; echo $next')" = 2.0.0 ]
ok "proposes the version that fits the commits, and a no changes nothing"

git reset -q --hard "v$V"; git commit -q --allow-empty -m 'feat: y'; rm "$GH/made"; echo true >"$GH/isdraft"; bash build-worker.sh --script "$GH/draft"; rm -f "$GH/draft"/release.txt*
cat >"$W/hook" <<'H'
#!/bin/bash
while read -r _ new ref; do [ "$ref" != refs/heads/main ] || echo "$new" >"$GH/commit"; done
H
cp "$W/hook" "$W/origin.git/hooks/post-receive"; chmod +x "$W/origin.git/hooks/post-receive"
printf 'x\n%s\n\ny\n' "$V" | ./release.sh >"$W/out" 2>&1 || { cat "$W/out"; exit 1; }
grep -q 'not a version' "$W/out"; grep -q "newer than $V" "$W/out"; grep -q "Published $minor" "$W/out"; grep -q "^version $minor$" "$GH/draft/release.txt"; [ "$(git log -1 --format=%s "v$minor")" = "chore: release $minor" ]
[ "$(cat packages/*/package.json web/package.json bun.lock | grep -c "\"version\": \"$minor\"")" = 7 ]; bun install --frozen-lockfile --ignore-scripts >/dev/null 2>&1; [ -z "$(git status --porcelain)" ]
ok "Enter accepts it: the version files are changed, committed, pushed, checked, built, signed and published"

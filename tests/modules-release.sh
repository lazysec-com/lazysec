#!/bin/bash
# release.sh of lazysec-modules, with a stand-in for GitHub: bash tests/modules-release.sh
set -euo pipefail
cd "$(dirname "$0")/.."; src=$PWD; from=${LAZYSEC_MODULES:-$src/../lazysec-modules}; W=$(mktemp -d); trap 'rm -rf "${W:?}"' EXIT
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com GIT_CONFIG_GLOBAL=/dev/null HOME="$W" GH="$W/gh" LAZYSEC_KEY_FILE="$W/key" LAZYSEC_MAIN="$W/lazysec"
mkdir -p "$W/bin" "$GH" "$W/r" "$W/lazysec/install"; ln -s "$src/packages" "$src/node_modules" "$src/find-bun.sh" "$src/next-version.sh" "$W/lazysec/"; (cd "$from"; tar -cf - --exclude .git .) | tar -C "$W/r" -xf -
cat >"$W/bin/gh" <<'G'
#!/bin/bash
case "$1 $2" in
  'api repos/lazysec-com/lazysec-modules') echo true;;
  'run list') case "$*" in *databaseId*) echo 5;; *) cat "$GH/check";; esac;;
  'run watch') ;;
  'release view') cat "$GH/draft" 2>/dev/null || exit 1;;
  'release create') echo true >"$GH/draft"; for f in "$@"; do [ ! -f "$f" ] || cp "$f" "$GH/"; done;;
  'release edit') echo false >"$GH/draft";;
  *) echo "unexpected: $*" >&2; exit 1;;
esac
G
chmod +x "$W/bin/gh"; export PATH="$W/bin:$PATH"; cd "$W/r"; V=$(sed -n 's/^version = "\(.*\)"/\1/p' package/package.toml); echo success >"$GH/check"
ssh-keygen -q -t ed25519 -N '' -f "$W/key"; signer() { echo "lazysec namespaces=\"$1\" $(cut -d' ' -f1,2 "$W/key.pub")" >"$W/lazysec/install/release-signers"; }; signer lazysec-release,lazysec-modules
git init -q --bare "$W/origin.git"; git init -q -b main; git remote add origin "$W/origin.git"; git add -A; git commit -qm one; git push -q origin main
refuses() { local want=$1; shift; if "$@" >"$W/out" 2>&1; then echo "should have stopped: $want"; exit 1; fi; grep -q "$want" "$W/out" || { echo "expected: $want"; cat "$W/out"; exit 1; }; }
refuses 'not a version' ./release.sh 99; refuses 'must be newer than' ./release.sh 0.0.1; refuses 'Nothing was changed' bash -c "echo n | ./release.sh"; echo failure >"$GH/check"; refuses 'not green' bash -c "echo y | ./release.sh $V"; echo success >"$GH/check"
touch x; refuses 'Commit everything' ./release.sh "$V"; rm x; refuses 'Nothing was published' bash -c "printf 'y\nn\n' | ./release.sh $V"; signer lazysec-release; refuses 'not allowed to sign modules' bash -c "printf 'y\ny\n' | ./release.sh $V"; [ ! -e "$GH/draft" ]; signer lazysec-release,lazysec-modules
printf '\ny\n' | ./release.sh >"$W/out" 2>&1 || { cat "$W/out"; exit 1; }; [ "$(cat "$GH/draft")" = false ]; cd "$GH"
ssh-keygen -Y verify -f "$W/lazysec/install/release-signers" -I lazysec -n lazysec-modules -s modules.txt.sig <modules.txt >/dev/null; tail -n +5 modules.txt | shasum -a 256 -c --quiet -
tar -tzf lazysec-modules.tar.gz | grep -v '/$' | grep -vqE '^lazysec-modules/[a-z0-9-]+/[a-z]+\.toml$' && { echo "something else is in the package"; exit 1; }
cd "$W/r"; refuses 'published already' ./release.sh "$V"; git commit -q --allow-empty -m 'feat: only a script'; refuses 'nothing new since' ./release.sh
echo "ok modules: stops when anything is wrong, and publishes only what is committed and signed"

IFS=. read -r a b c <<<"$V"; rm "$GH/draft"; echo '# x' >>nginx/rules.toml; git commit -qam 'fix: a rule'
next() { bash -c '. "$1/next-version.sh"; count_up "$2" "$(git log -1 --format=%H -G"^version = " -- package/package.toml)..HEAD" "*.toml" ":!package" >/dev/null; echo "$next"' _ "$W/lazysec" "$V"; }
[ "$(next)" = "$a.$b.$((c + 1))" ]; echo '# y' >>nginx/rules.toml; git commit -qam 'feat: another rule'; N="$a.$((b + 1)).0"; [ "$(next)" = "$N" ]
printf '\ny\n' | ./release.sh >"$W/out" 2>&1 || { cat "$W/out"; exit 1; }; grep -q "Published modules $N" "$W/out"; grep -q "^version $N$" "$GH/modules.txt"; tar -xzOf "$GH/lazysec-modules.tar.gz" lazysec-modules/package/package.toml | grep -q "^version = \"$N\"$"
[ "$(git log -1 --format=%s)" = "chore: release $N" ]; [ -z "$(git status --porcelain)" ]; [ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ]
echo "ok modules: proposes the next version from the commits, and Enter publishes it"

#!/bin/bash
# release.sh of lazysec-modules, with a stand-in for GitHub: bash tests/modules-release.sh
set -euo pipefail
cd "$(dirname "$0")/.."; src=$PWD; from=${LAZYSEC_MODULES:-$src/../lazysec-modules}; W=$(mktemp -d); trap 'rm -rf "${W:?}"' EXIT
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com GIT_CONFIG_GLOBAL=/dev/null HOME="$W" GH="$W/gh" LAZYSEC_KEY_FILE="$W/key" LAZYSEC_MAIN="$W/lazysec"
mkdir -p "$W/bin" "$GH" "$W/r" "$W/lazysec/install"; ln -s "$src/packages" "$src/node_modules" "$src/find-bun.sh" "$W/lazysec/"; (cd "$from"; tar -cf - --exclude .git .) | tar -C "$W/r" -xf -
cat >"$W/bin/gh" <<'G'
#!/bin/bash
case "$1 $2" in
  'api repos/lazysec-com/lazysec-modules') echo true;;
  'run list') cat "$GH/check";;
  'release view') cat "$GH/draft" 2>/dev/null || exit 1;;
  'release create') echo true >"$GH/draft"; for f in "$@"; do [ ! -f "$f" ] || cp "$f" "$GH/"; done;;
  'release edit') echo false >"$GH/draft";;
  *) echo "unexpected: $*" >&2; exit 1;;
esac
G
chmod +x "$W/bin/gh"; export PATH="$W/bin:$PATH"; cd "$W/r"; V=$(sed -n 's/^version = "\(.*\)"/\1/p' package/package.toml); echo success >"$GH/check"
ssh-keygen -q -t ed25519 -N '' -f "$W/key"; signer() { echo "lazysec namespaces=\"$1\" $(cut -d' ' -f1,2 "$W/key.pub")" >"$W/lazysec/install/release-signers"; }; signer lazysec-release,lazysec-modules
git init -q --bare "$W/origin.git"; git init -q -b main; git remote add origin "$W/origin.git"; git add -A; git commit -qm one
refuses() { local want=$1; shift; if "$@" >"$W/out" 2>&1; then echo "should have stopped: $want"; exit 1; fi; grep -q "$want" "$W/out" || { echo "expected: $want"; cat "$W/out"; exit 1; }; }
refuses 'Push first' ./release.sh "$V"; git push -q origin main; refuses 'another version' ./release.sh 99.0.0; echo failure >"$GH/check"; refuses 'not green' ./release.sh "$V"; echo success >"$GH/check"
touch x; refuses 'Commit everything' ./release.sh "$V"; rm x; refuses 'Nothing was published' bash -c "echo n | ./release.sh $V"; signer lazysec-release; refuses 'not allowed to sign modules' bash -c "echo y | ./release.sh $V"; [ ! -e "$GH/draft" ]; signer lazysec-release,lazysec-modules
echo y | ./release.sh "$V" >"$W/out" 2>&1 || { cat "$W/out"; exit 1; }; [ "$(cat "$GH/draft")" = false ]; cd "$GH"
ssh-keygen -Y verify -f "$W/lazysec/install/release-signers" -I lazysec -n lazysec-modules -s modules.txt.sig <modules.txt >/dev/null; tail -n +5 modules.txt | shasum -a 256 -c --quiet -
tar -tzf lazysec-modules.tar.gz | grep -v '/$' | grep -vqE '^lazysec-modules/[a-z0-9-]+/[a-z]+\.toml$' && { echo "something else is in the package"; exit 1; }
cd "$W/r"; refuses 'published already' ./release.sh "$V"
echo "ok modules: stops when anything is wrong, and publishes only what is committed and signed"

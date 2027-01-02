#!/bin/bash
# Publishes a version. GitHub builds it, this computer signs it: neither can publish an update alone.
#   ./release.sh key              once: makes the signing key
#   ./release.sh                  proposes the next version from the commits, and publishes it if you accept
#   ./release.sh 0.7.0            publishes this version
#   ./release.sh --urgent         servers do not wait a day before they install it; also after a version
# If it stops halfway, run the same command again.
set -euo pipefail
cd "$(dirname "$0")"; repo=lazysec-com/lazysec; key=${LAZYSEC_KEY_FILE:-$HOME/.config/lazysec/release-key}; . ./next-version.sh
fail() { echo "STOP: $*" >&2; exit 1; }
yes() { local a; read -r -p "$1 [y/N] " a; [ "$a" = y ] || [ "$a" = yes ]; }

if [ "${1:-}" = key ]; then
  [ ! -e "$key" ] || fail "There is already a key: $key"
  mkdir -p "$(dirname "$key")"; chmod 700 "$(dirname "$key")"
  echo "Choose a long password. It is needed for every release, and cannot be recovered."
  ssh-keygen -q -t ed25519 -C lazysec-release -f "$key"
  if ssh-keygen -y -P '' -f "$key" >/dev/null 2>&1; then rm -f "$key" "$key.pub"; fail "The key needs a password. Nothing was made."; fi
  echo "lazysec namespaces=\"lazysec-release,lazysec-modules\" $(cut -d' ' -f1,2 "$key.pub")" >>install/release-signers
  echo; echo "Made $key. Keep a copy in your password manager: without it, installed servers can never be updated again."
  echo "The public half is in install/release-signers. Commit that file."; exit 0
fi

version=; urgent=no
for a in "$@"; do case "$a" in --urgent) urgent=yes;; -*) fail "Unknown option $a";; *) [ -z "$version" ] && is_version "$a" || fail "$a is not a version, such as 0.7.0"; version=$a;; esac; done
[ -f "$key" ] && [ -s install/release-signers ] || fail "There is no signing key yet: ./release.sh key"
# Bun is needed near the end: look for it before anything is built. It does not have to be in the PATH.
. ./find-bun.sh; find_bun || fail "Bun 1.5 or newer is missing. Install it: https://bun.com/docs/installation"
help=$(gh attestation verify --help 2>&1 || true); [[ "$help" == *--source-digest* && "$help" == *--signer-workflow* ]] || fail "Your GitHub tool is too old or missing: brew upgrade gh"
# Not "gh auth status": that also fails when another saved account has expired.
[ "$(gh api "repos/$repo" --jq .permissions.push 2>/dev/null)" = true ] || fail "Your GitHub account cannot publish to $repo. Log in with one that can: gh auth login"
[ "$(git branch --show-current)" = main ] || fail "You are not on the branch main."
[ -z "$(git status --porcelain)" ] || fail "There are changes that are not committed."
git fetch -q --tags origin
git merge-base --is-ancestor origin/main HEAD || fail "GitHub has commits that are not here: git pull"
has=$(sed -n 's/^.*"version": "\([0-9.]*\)".*$/\1/p' packages/worker/package.json); last=$(git describe --tags --abbrev=0 --match 'v*' 2>/dev/null || echo v0.0.0); last=${last#v}; tagged=no
if [ "$(git rev-parse -q --verify "refs/tags/v$last^{commit}" || true)" = "$(git rev-parse HEAD)" ]; then
  tagged=yes
  [ "${version:-$last}" = "$last" ] || fail "This commit is version $last already."
  [ "$(gh release view "v$last" -R $repo --json isDraft --jq .isDraft 2>/dev/null || true)" != false ] || fail "$last is published already, and there is nothing new since."
  version=$last; echo "Continuing with $version."
else
  range=HEAD; [ "$last" = 0.0.0 ] || range="v$last..HEAD"
  count_up "$last" "$range"
  if newer "$has" "$next"; then next=$has; fi  # raised before, for example by a release that stopped halfway
  echo; echo "Then: save it in the version files, push to main, and let GitHub check and build it. Nothing is published before you sign it."
  if [ -z "$version" ]; then choose "$last" || { echo "Nothing was changed."; exit 1; }
  else newer "$version" "$last" || fail "$version is not newer than $last."; yes "Do this for $version?" || { echo "Nothing was changed."; exit 1; }; fi
fi
tag="v$version"
! git rev-parse -q --verify "refs/tags/$tag" >/dev/null || [ $tagged = yes ] || fail "$tag exists already, for another commit. Choose a new version."
if [ "$has" != "$version" ]; then
  files="packages/api/package.json packages/app/package.json packages/worker/package.json web/package.json bun.lock"
  HAS=$has NOW=$version perl -pi -e 's/"version": "\Q$ENV{HAS}\E"/"version": "$ENV{NOW}"/' $files
  [ "$(git diff --name-only | wc -l | tr -d ' ')" = 5 ] && [ "$(git diff --numstat bun.lock | cut -f1)" = 3 ] || { git checkout -q -- $files; fail "The version files do not all say $has."; }
  git commit -qm "chore: release $version" -- $files
fi
commit=$(git rev-parse HEAD)
[ "$commit" = "$(git rev-parse origin/main)" ] || git push -q origin HEAD:main || fail "It could not be pushed. Run the same command again."
checked $repo "$commit" || exit 1
[ $tagged = yes ] || git tag -a "$tag" -m "$version"
git push -q origin "$tag"
echo "Waiting for GitHub to build it (a few minutes)..."
run=; for _ in $(seq "${LAZYSEC_TRIES:-60}"); do run=$(gh run list -R $repo --workflow release.yml --commit "$commit" --event push --json databaseId --jq '.[0].databaseId // empty'); [ -z "$run" ] || break; sleep 5; done
[ -n "$run" ] || fail "GitHub did not start the build."
gh run watch "$run" -R $repo --exit-status >/dev/null || fail "The build failed: gh run view $run -R $repo --log-failed"
draft=$(gh release view "$tag" -R $repo --json isDraft --jq .isDraft)
[ "$draft" = true ] || fail "$version is published already."

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
files="install-worker.sh lazysec-worker-linux-arm64.tar.gz lazysec-worker-linux-x64.tar.gz"
for a in addons/*/addon.json; do a=$(basename "$(dirname "$a")"); files="$files lazysec-addon-$a-linux-arm64.tar.gz lazysec-addon-$a-linux-x64.tar.gz"; done
for f in $files; do
  gh release download "$tag" -R $repo -p "$f" -D "$work"
  gh attestation verify "$work/$f" -R $repo --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag" --source-digest "$commit" --deny-self-hosted-runners >/dev/null || fail "$f was not built by GitHub from this commit."
done
# What GitHub built must trust the key of this repository, and contain the modules it names.
LAZYSEC_SIGNERS=install/release-signers bash build-worker.sh --script "$work/expected" >/dev/null; cmp -s "$work/expected/install-worker.sh" "$work/install-worker.sh" || fail "The install script is not the one of this commit."
( printf 'lazysec-release 1\nversion %s\ndate %s\nurgent %s\n' "$version" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$urgent"; cd "$work"; for f in $files; do shasum -a 256 "$f"; done ) >"$work/release.txt"
echo; cat "$work/release.txt"; echo
yes "Sign and publish this? Servers will install it $([ $urgent = yes ] && echo 'at once' || echo 'after a day')." || { echo "Nothing was published. Run the same command again to continue."; exit 1; }
ssh-keygen -q -Y sign -f "$key" -n lazysec-release "$work/release.txt"
ssh-keygen -Y verify -f install/release-signers -I lazysec -n lazysec-release -s "$work/release.txt.sig" <"$work/release.txt" >/dev/null || fail "This key is not the one in install/release-signers."
gh release upload "$tag" -R $repo --clobber "$work/release.txt" "$work/release.txt.sig"
gh release edit "$tag" -R $repo --draft=false --latest >/dev/null
echo "Published $version: https://github.com/$repo/releases/tag/$tag"

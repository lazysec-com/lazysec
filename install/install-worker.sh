#!/bin/bash
# Installs the lazysec worker on this server:
#   sudo /bin/bash -c "$(curl -fsSL https://github.com/lazysec-com/lazysec/releases/latest/download/install-worker.sh)"
# It checks the signature, shows what it will do and asks first. Without questions: add  -- --yes
set -euo pipefail
main() {
  local url='@URL@' signers='@SIGNERS@' arch name want
  fail() { echo "$*" >&2; exit 1; }
  [ "$(uname -s)" = Linux ] || fail "The worker runs on Linux servers only."
  [ "$(id -u)" = 0 ] || fail "Run this with sudo."
  case "$(uname -m)" in x86_64) arch=x64;; aarch64) arch=arm64;; *) fail "There is no version for $(uname -m).";; esac
  for name in curl tar gzip sha256sum ssh-keygen; do command -v "$name" >/dev/null || fail "This needs $name (sudo apt install curl tar gzip coreutils openssh-client)."; done
  mkdir -p /usr/local/lib/lazysec; folder=$(mktemp -d /usr/local/lib/lazysec/download-XXXXXX)  # not /tmp: some servers do not run programs from there
  trap 'cd /; rm -rf "$folder"; rmdir /usr/local/lib/lazysec 2>/dev/null || true' EXIT; cd "$folder"
  name="lazysec-worker-linux-$arch.tar.gz"
  get() { curl -fsSL --retry 2 --max-time 600 --max-filesize "$2" -o "$1" "$url/$1" || fail "$1 could not be downloaded."; }
  get release.txt 20000; get release.txt.sig 20000
  printf '%s\n' "$signers" >signers
  ssh-keygen -Y verify -f signers -I lazysec -n lazysec-release -s release.txt.sig <release.txt >/dev/null 2>&1 || fail "The signature is not valid. Nothing was installed."
  want=$(grep -E "^[0-9a-f]{64}  $name\$" release.txt) || fail "There is no $name in this release."
  echo "Downloading lazysec-worker $(sed -n 's/^version //p' release.txt)..."
  get "$name" 300000000
  echo "$want" | sha256sum -c --quiet - >/dev/null 2>&1 || fail "The download is damaged or was changed. Nothing was installed."
  tar --no-same-owner -xzf "$name"
  ./lazysec-worker/lazysec-worker install "$@"
}
main "$@"

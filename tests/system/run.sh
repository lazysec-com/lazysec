#!/bin/bash
# The built worker in disposable containers: bash tests/system/run.sh [ubuntu:22.04 [inside blocking others logger updating modules docker addon]]
set -euo pipefail
cd "$(dirname "$0")/../.."; base=${1:-ubuntu:22.04}; shift || true; [ $# -gt 0 ] || set -- inside blocking others logger updating modules docker addon; tag="lazysec-test-${base//[:.]/-}"; name="$tag-$$"; out="$PWD/dist/test-$$"
case "$(docker version --format '{{.Server.Arch}}')" in arm64) arch=arm64;; *) arch=x64;; esac
trap 'docker rm -fv "$name-inside" "$name-blocking" "$name-others" "$name-logger" "$name-updating" "$name-modules" "$name-docker" "$name-addon" >/dev/null 2>&1 || true; rm -rf "${out:?}"' EXIT
# Two versions with a key made for this test. They get updates from the container itself.
mkdir -p "$out"; ssh-keygen -q -t ed25519 -N '' -C test -f "$out/key"; ssh-keygen -q -t ed25519 -N '' -C other -f "$out/other"
echo "lazysec namespaces=\"lazysec-release,lazysec-modules\" $(cut -d' ' -f1,2 "$out/key.pub")" >"$out/signers"
export LAZYSEC_SIGNERS="$out/signers" LAZYSEC_URL=http://127.0.0.1:8099 LAZYSEC_MODULES_URL=http://127.0.0.1:8099/modules LAZYSEC_ABUSE_URL=http://127.0.0.1:8098
LAZYSEC_OUT="$out" bash build-worker.sh "linux-$arch" >/dev/null; LAZYSEC_OUT="$out/next" LAZYSEC_VERSION=9.0.1 bash build-worker.sh "linux-$arch" >/dev/null
for try in 1 2 3; do docker build -q --build-arg "BASE=$base" -t "$tag" tests/system >/dev/null && break; [ $try -lt 3 ] || exit 1; sleep 5; done  # the download can fail
case " $* " in *' docker '*) for try in 1 2 3; do docker pull -q nginx:1.29-alpine >/dev/null && break; [ $try -lt 3 ] || exit 1; sleep 5; done; docker save nginx:1.29-alpine -o "$out/nginx.tar";; esac
part() {
  docker run -d --name "$name-$1" --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp:noexec -v /var/lib/docker -v /var/lib/containerd -v "$PWD:/src:ro" -v "$out:/packages:ro" "$tag" >/dev/null
  docker exec "$name-$1" touch /etc/disposable
  for _ in $(seq 150); do docker exec "$name-$1" systemctl show-environment >/dev/null 2>&1 && break; sleep .2; done  # systemd answers
  docker exec -e ARCH=$arch "$name-$1" bash "/src/tests/system/$1.sh"
}
all=(); for p in "$@"; do part "$p" & all+=($!); done  # each in its own container
bad=0; for p in "${all[@]}"; do wait "$p" || bad=1; done; exit $bad

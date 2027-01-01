#!/bin/bash
# The built worker in a disposable container: bash tests/system/run.sh [ubuntu:22.04]
set -euo pipefail
cd "$(dirname "$0")/../.."; base=${1:-ubuntu:22.04}; tag="lazysec-test-${base//[:.]/-}"; name="$tag-$$"
modules=$(cd "${LAZYSEC_MODULES:-../lazysec-modules}" && pwd); case "$(docker version --format '{{.Server.Arch}}')" in arm64) arch=arm64;; *) arch=x64;; esac
docker build -q --build-arg "BASE=$base" -t "$tag" tests/system >/dev/null
trap 'docker rm -f "$name-inside" "$name-blocking" >/dev/null 2>&1 || true' EXIT
part() {
  docker run -d --name "$name-$1" --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp -v "$PWD:/src:ro" -v "$modules:/modules:ro" "$tag" >/dev/null
  docker exec "$name-$1" touch /etc/disposable
  docker exec -e ARCH=$arch "$name-$1" bash "/src/tests/system/$1.sh"
}
part inside & one=$!; part blocking & two=$!  # each in its own container
bad=0; wait $one || bad=1; wait $two || bad=1; exit $bad

#!/bin/bash
# The built worker in a disposable container: bash tests/system/run.sh [ubuntu:22.04]
set -euo pipefail
cd "$(dirname "$0")/../.."; base=${1:-ubuntu:22.04}; tag="lazysec-test-${base//[:.]/-}"; name="$tag-$$"
modules=$(cd "${LAZYSEC_MODULES:-../lazysec-modules}" && pwd); case "$(docker version --format '{{.Server.Arch}}')" in arm64) arch=arm64;; *) arch=x64;; esac
docker build -q --build-arg "BASE=$base" -t "$tag" tests/system >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp -e ARCH=$arch -v "$PWD:/src:ro" -v "$modules:/modules:ro" "$tag" >/dev/null
docker exec "$name" touch /etc/disposable
docker exec -e ARCH=$arch "$name" bash /src/tests/system/inside.sh

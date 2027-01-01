#!/bin/bash
# Installs or updates the worker from files on this server, for testing before there are releases:
#   sudo bash from-files.sh lazysec-worker-linux-x64 MODULES-FOLDER
# It only adds its own files; nothing that exists is changed. Remove everything again with: sudo bash from-files.sh remove
set -euo pipefail
main() {
  [ "$(id -u)" = 0 ] || { echo "Run this with sudo." >&2; exit 1; }
  if [ "${1:-}" = remove ]; then
    systemctl disable --now lazysec-worker 2>/dev/null || true
    nft delete table inet lazysec 2>/dev/null || true
    rm -rf /usr/local/bin/lazysec-worker /usr/local/share/lazysec /etc/systemd/system/lazysec-worker.service /etc/lazysec /var/lib/lazysec
    systemctl daemon-reload; userdel lazysec 2>/dev/null || true
    echo "lazysec-worker is removed, with its keys and history."; exit 0
  fi
  local program=${1:?Which program file?} modules=${2:?Which modules folder?} here; here=$(cd "$(dirname "$0")" && pwd)
  "$program" test "$modules"
  getent group adm >/dev/null && getent group systemd-journal >/dev/null || { echo "This system has no adm or systemd-journal group." >&2; exit 1; }
  id lazysec >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin lazysec
  install -d -o root -g lazysec -m 750 /etc/lazysec
  install -o root -g root -m 755 "$program" /usr/local/bin/lazysec-worker.new; mv /usr/local/bin/lazysec-worker.new /usr/local/bin/lazysec-worker
  install -d -m 755 /usr/local/share/lazysec; rm -rf /usr/local/share/lazysec/modules.new; install -d -m 755 /usr/local/share/lazysec/modules.new
  local m; for m in "$modules"/*/module.toml; do
    m=$(dirname "$m"); install -d -m 755 "/usr/local/share/lazysec/modules.new/$(basename "$m")"
    install -m 644 "$m"/*.toml "/usr/local/share/lazysec/modules.new/$(basename "$m")/"
  done
  rm -rf /usr/local/share/lazysec/modules; mv /usr/local/share/lazysec/modules.new /usr/local/share/lazysec/modules
  install -m 644 "$here/lazysec-worker.service" /etc/systemd/system/lazysec-worker.service
  systemctl daemon-reload; systemctl enable --quiet lazysec-worker; systemctl restart lazysec-worker
  sleep 2; systemctl is-active --quiet lazysec-worker || { journalctl -u lazysec-worker -n 20 --no-pager; exit 1; }
  lazysec-worker sources
  command -v nft >/dev/null || echo "Blocking needs the package nftables: sudo apt install nftables"
  echo; echo "It runs. It blocks only if /etc/lazysec/config.toml says: blocking = true"; echo "Make a key with: sudo lazysec-worker key add laptop --write"
}
main "$@"

# Shared by updating.sh, modules.sh and addon.sh: a local "release page" with real signatures.
set -Eeuo pipefail; trap 'echo "FAILED $0 line $LINENO: $BASH_COMMAND"; cat /tmp/out 2>/dev/null | tail -20; cat /var/lib/lazysec-update/state.json; journalctl -u lazysec-update -u lazysec-worker -n 60 --no-pager -o short-precise | cut -c1-300; systemctl status lazysec-update.path lazysec-update.service --no-pager | head -40; ls -la /var/lib/lazysec; date' ERR
ok() { echo "ok $*"; }
not() { if "$@" >/dev/null 2>&1; then echo "should have failed: $*"; return 1; fi; }
[ -e /etc/disposable ] || { echo "only in the test container"; exit 1; }
until systemctl is-active -q nginx ssh; do systemctl start nginx ssh || true; sleep .3; done
W=/srv/release; mkdir -p $W /srv/pack; cp /packages/key /packages/other /srv/; chmod 600 /srv/key /srv/other
(cd $W; exec python3 -m http.server 8099 --bind 127.0.0.1 >/srv/requests 2>&1) & disown
for _ in $(seq 100); do if curl -s -m 1 -o /dev/null http://127.0.0.1:8099/; then break; fi; sleep .2; done
P="lazysec-worker-linux-$ARCH.tar.gz"; cp /packages/install-worker.sh $W/; HAVE=$(tar -xzOf "/packages/$P" lazysec-worker/lazysec-worker >/srv/w; chmod +x /srv/w; /srv/w version)
ago() { date -u -d "$1 ago" +%Y-%m-%dT%H:%M:%SZ; }
release() { # VERSION PACKAGE AGE URGENT [KEY] [PURPOSE]
  cp "$2" $W/$P; printf 'lazysec-release 1\nversion %s\ndate %s\nurgent %s\n%s  %s\n' "$1" "$(ago "$3")" "$4" "$(sha256sum <"$W/$P" | cut -d' ' -f1)" $P >$W/release.txt
  A="lazysec-addon-nginx-linux-$ARCH.tar.gz"; [ -z "${ADDON:-}" ] || { cp "$ADDON" $W/$A; echo "$(sha256sum <"$W/$A" | cut -d' ' -f1)  $A" >>$W/release.txt; }
  rm -f $W/release.txt.sig; ssh-keygen -q -Y sign -f "/srv/${5:-key}" -n "${6:-lazysec-release}" $W/release.txt 2>/dev/null
}
install_it() { curl -fsSL http://127.0.0.1:8099/install-worker.sh >/srv/i; bash -c "$(cat /srv/i)" -- "$@" >/tmp/out 2>&1; }
runs() { [ "$(lazysec-worker version)" = "$1" ] && readlink "/proc/$(systemctl show -p MainPID --value lazysec-worker)/exe" | grep -q "/$1/"; }
state() { grep -q "$1" /var/lib/lazysec-update/state.json; }
timer() { systemctl start lazysec-update.service; }
api() { curl -sS -m 8 -H "Authorization: Bearer $KEY" "http://127.0.0.1:9119$1" "${@:2}"; }

#!/bin/bash
# Runs inside the disposable container: installing, updating and going back, with real signatures from a local "release page".
set -Eeuo pipefail; trap 'echo "FAILED updating.sh line $LINENO: $BASH_COMMAND"; cat /tmp/out 2>/dev/null | tail -20; cat /var/lib/lazysec-update/state.json; journalctl -u lazysec-update -u lazysec-worker -n 60 --no-pager -o short-precise | cut -c1-300; systemctl status lazysec-update.path lazysec-update.service --no-pager | head -40; ls -la /var/lib/lazysec; date' ERR
ok() { echo "ok $*"; }
not() { if "$@" >/dev/null 2>&1; then echo "should have failed: $*"; return 1; fi; }
[ -e /etc/disposable ] || { echo "only in the test container"; exit 1; }
until systemctl is-active -q nginx ssh; do systemctl start nginx ssh || true; sleep .3; done
W=/srv/release; mkdir -p $W /srv/pack; cp /packages/key /packages/other /srv/; chmod 600 /srv/key /srv/other
(cd $W; exec python3 -m http.server 8099 --bind 127.0.0.1 >/srv/requests 2>&1) & disown
P="lazysec-worker-linux-$ARCH.tar.gz"; cp /packages/install-worker.sh $W/; HAVE=$(tar -xzOf "/packages/$P" lazysec-worker/lazysec-worker >/srv/w; chmod +x /srv/w; /srv/w version)
ago() { date -u -d "$1 ago" +%Y-%m-%dT%H:%M:%SZ; }
release() { # VERSION PACKAGE AGE URGENT [KEY] [PURPOSE]
  cp "$2" $W/$P; printf 'lazysec-release 1\nversion %s\ndate %s\nurgent %s\n%s  %s\n' "$1" "$(ago "$3")" "$4" "$(sha256sum <"$W/$P" | cut -d' ' -f1)" $P >$W/release.txt
  rm -f $W/release.txt.sig; ssh-keygen -q -Y sign -f "/srv/${5:-key}" -n "${6:-lazysec-release}" $W/release.txt 2>/dev/null
}
install_it() { curl -fsSL http://127.0.0.1:8099/install-worker.sh >/srv/i; bash -c "$(cat /srv/i)" -- "$@" >/tmp/out 2>&1; }
runs() { [ "$(lazysec-worker version)" = "$1" ] && readlink "/proc/$(systemctl show -p MainPID --value lazysec-worker)/exe" | grep -q "/$1/"; }
state() { grep -q "$1" /var/lib/lazysec-update/state.json; }
timer() { systemctl start lazysec-update.service; }

release "$HAVE" "/packages/$P" '1 minute' no other; not install_it --yes; release "$HAVE" "/packages/$P" '1 minute' no key file; not install_it --yes
release "$HAVE" "/packages/$P" '1 minute' no; echo x >>$W/$P; not install_it --yes; release "$HAVE" "/packages/$P" '1 minute' no; sed -i 's/urgent no/urgent yes/' $W/release.txt; not install_it --yes
release "$HAVE" "/packages/$P" '1 minute' no; not install_it </dev/null
[ ! -e /etc/lazysec ] && [ ! -e /usr/local/lib/lazysec ] && not id lazysec
ok "a wrong key, another purpose, a changed list or a changed download installs nothing"

cat >/srv/answer.py <<'Y'
import os, pty, sys, time, select
pid, fd = pty.fork()
if pid == 0: os.execvp('bash', ['bash', '-c', open('/srv/i').read()])
out, answers = '', [('Install it?', 'y'), ('Block attackers', 'n'), ('Install updates', ''), ('A name for', 'my-laptop')]; end = time.time() + 60
while time.time() < end:
    if select.select([fd], [], [], 1)[0]:
        try: d = os.read(fd, 9999).decode(errors='replace')
        except OSError: break
        if not d: break
        out += d
    if answers and answers[0][0] in out: os.write(fd, (answers.pop(0)[1] + '\n').encode())
print(out); sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) or len(answers))
Y
curl -fsS http://127.0.0.1:8099/install-worker.sh >/srv/i; python3 /srv/answer.py >/tmp/out; KEY=$(grep -o 'lzs_[A-Za-z0-9_-]*' /tmp/out); grep -q 'Key "my-laptop"' /tmp/out; grep -q 'only watches' /tmp/out
grep -q '^blocking = false' /etc/lazysec/config.toml; grep -q '^updates = "on"' /etc/lazysec/config.toml; runs "$HAVE"; systemctl is-enabled -q lazysec-worker lazysec-update.timer lazysec-update.path; not ls -d /usr/local/lib/lazysec/download-*
ok "the install command asks its questions, and follows the answers"

api() { curl -sS -m 8 -H "Authorization: Bearer $KEY" "http://127.0.0.1:9119$1" "${@:2}"; }
sleep 1.5; api /v1/hello | grep -q "\"worker\":\"$HAVE\""; echo '# my note' >>/etc/lazysec/config.toml
N="/packages/next/$P"; release 9.0.1 "$N" '23 hours' no; timer; runs "$HAVE"; state '"state":"waiting"'; api /v1/status | grep -q '"available":"9.0.1"'
lazysec-worker update --auto off >/dev/null; release 9.0.1 "$N" '25 hours' yes; : >/srv/requests; timer; runs "$HAVE"; not grep -q GET /srv/requests
lazysec-worker update --auto on >/dev/null; release 9.0.1 "$N" '25 hours' no other; not timer; runs "$HAVE"; state 'signature is not valid'
release 9.0.1 "$N" '25 hours' no; echo x >>$W/$P; not timer; runs "$HAVE"; state 'damaged or was changed'
release 0.0.1 "$N" '25 hours' yes; timer; runs "$HAVE"; release 9.9.9 "$N" '25 hours' yes; not timer; runs "$HAVE"; state 'is not version 9.9.9'
ok "an update waits a day, is never older, and is refused if anything about it is wrong; off means off"

release 9.0.1 "$N" '25 hours' no; timer; runs 9.0.1; state 'Updated from'; grep -q '# my note' /etc/lazysec/config.toml; api /v1/hello | grep -q '"worker":"9.0.1"'
ok "after a day it updates by itself, and keeps settings and keys"

lazysec-worker update --auto early >/dev/null; sed -i 's/^blocking.*/blocking = true/' /etc/lazysec/config.toml; systemctl restart lazysec-worker; sleep 2
api /v1/blocks -H 'Content-Type: application/json' -d '{"ip":"203.0.113.9"}' | grep -q '"ok":true'
tar -C /srv/pack -xzf "$N"; printf '#!/bin/sh\n[ "$1" = version ] && echo 9.0.2 && exit 0\nexit 1\n' >/srv/pack/lazysec-worker/lazysec-worker; echo '# broken' >>/srv/pack/lazysec-worker/lazysec-worker.service; tar -C /srv/pack -czf /srv/broken.tar.gz lazysec-worker
release 9.0.2 /srv/broken.tar.gz '1 minute' no; not timer; runs 9.0.1; state '"state":"failed"'; state '9.0.1 is back'; api /v1/hello | grep -q 9.0.1; not grep -q broken /etc/systemd/system/lazysec-worker.service
[[ "$(nft list table inet lazysec)" == *203.0.113.9* ]]; not ls -d /usr/local/lib/lazysec/9.0.2*; : >/srv/requests; timer; not grep -q tar.gz /srv/requests; runs 9.0.1
ok "a version that does not run is undone, blocks stay, and it is not tried again by itself"

tar -C /srv/pack -xzf "$N"; printf '#!/bin/sh\n[ "$1" = version ] && echo 9.0.3 && exit 0\nexec /usr/local/lib/lazysec/9.0.1/lazysec-worker "$@"\n' >/srv/pack/lazysec-worker/lazysec-worker; tar -C /srv/pack -czf /srv/wrong.tar.gz lazysec-worker
release 9.0.3 /srv/wrong.tar.gz '1 minute' no; not lazysec-worker update; runs 9.0.1; state '"failed":"9.0.3"'
lazysec-worker update --auto off >/dev/null; /srv/w version >/dev/null; rm -rf /opt/lazysec-worker; tar -C /opt -xzf "/packages/$P"; /opt/lazysec-worker/lazysec-worker install --yes >/tmp/out 2>&1; runs "$HAVE"; grep -q '^blocking = true' /etc/lazysec/config.toml; grep -q '^updates = "off"' /etc/lazysec/config.toml
release 9.0.1 "$N" '1 minute' no; READ=$(lazysec-worker key add r --read | head -1); sleep 1.5; KEY=$READ api /v1/update -X POST | grep -q 'may only read'; runs "$HAVE"
systemctl stop lazysec-update.path; timer; systemctl is-active -q lazysec-update.path  # the hourly check repairs it
api /v1/update -X POST | grep -q '"ok":true'; api /v1/update -X POST | grep -q 'less than a minute'; for _ in $(seq 60); do sleep 1; if runs 9.0.1 2>/dev/null && state '"updated"'; then break; fi; done; runs 9.0.1; api /v1/changes | grep -q 'my-laptop","what":"asked for an update'; [ ! -e /var/lib/lazysec/update-requested ]
ok "installing again keeps the settings; a write key can ask for an update, a read key cannot"

rm /etc/lazysec/config.toml; /opt/lazysec-worker/lazysec-worker install --yes >/tmp/out 2>&1; grep -q 'It runs, and only watches' /tmp/out; not grep -q lzs_ /tmp/out; runs "$HAVE"; [ ! -e /etc/lazysec/config.toml ]
ok "an installation without a settings file is updated too, and goes on only watching"

not su -s /bin/bash lazysec -c 'touch /usr/local/lib/lazysec/current/x /var/lib/lazysec-update/state.json'; not su -s /bin/bash deploy -c 'lazysec-worker update'; [ -z "$(find /usr/local/lib/lazysec /var/lib/lazysec-update /usr/local/bin/lazysec-worker ! -user root -o ! -type l -perm /022)" ]
systemd-analyze security lazysec-update --no-pager 2>/dev/null | tail -1 | tr -s ' '
lazysec-worker remove --yes | grep -q removed; for f in /etc/lazysec /usr/local/lib/lazysec /var/lib/lazysec /var/lib/lazysec-update /usr/local/bin/lazysec-worker; do [ ! -e $f ]; done; [ ! -L /usr/local/bin/lazysec-worker ]; not nft list table inet lazysec; not systemctl cat lazysec-update.timer
ok "the worker cannot change its own program; removing leaves nothing behind"

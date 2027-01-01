#!/bin/bash
# Runs inside the disposable container: real systemd, Nginx, SSH and journal.
set -Eeuo pipefail; trap 'echo "FAILED at line $LINENO"; journalctl -u lazysec-worker -n 30 --no-pager | cut -c1-300' ERR
ok() { echo "ok $*"; }
not() { if "$@" >/dev/null 2>&1; then echo "should have failed: $*"; return 1; fi; }  # a plain ! never stops the script
[ -e /etc/disposable ] || { echo "only in the test container"; exit 1; }
until systemctl is-active -q nginx ssh; do systemctl start nginx ssh || true; sleep .3; done
cat >/etc/nginx/conf.d/test.conf <<'N'
server { listen 80 default_server; access_log /var/log/nginx/access.log; root /var/www/html; set_real_ip_from 127.0.0.1; real_ip_header X-Test-IP; location / { try_files $uri =404; } location = / { return 200 "hi\n"; } }
N
systemctl reload nginx; until [ "$(curl -s localhost)" = hi ]; do sleep .2; done
tar -C /opt -xzf "/packages/lazysec-worker-linux-$ARCH.tar.gz"; /opt/lazysec-worker/lazysec-worker install --yes --blocking off >/tmp/install; grep -q 'nginx/access.log' /tmp/install; grep -q 'journal of ssh.service' /tmp/install
KEY=$(grep -o "lzs_[A-Za-z0-9_-]*" /tmp/install); READ=$(lazysec-worker key add dashboard --read | head -1); sleep 1.2
api() { curl -sS -m 5 -H "Authorization: Bearer ${K:-$KEY}" -H 'Content-Type: application/json' "http://${H:-127.0.0.1}:9119$1" "${@:2}"; }
until_has() { for _ in $(seq 60); do api "$1" | grep -Eq "$2" && return; sleep .2; done; echo "no $2 in $1:"; api "$1" | tail -c 1500; return 1; }
web() { curl -s -o /dev/null -H "X-Test-IP: $1" --path-as-is "${@:3}" "http://127.0.0.1$2"; }
not nft list table inet lazysec; ok "installs as a service that only watches, and does not touch the firewall"

ps -o user= -p "$(systemctl show -p MainPID --value lazysec-worker)" | grep -qx lazysec
[ "$(stat -c '%a %U %G' /etc/lazysec/keys.json)" = '640 root lazysec' ]; not grep -aq "${KEY#lzs_}" -r /etc/lazysec /var/lib/lazysec
not su -s /bin/bash deploy -c 'cat /etc/lazysec/keys.json'; not su -s /bin/bash deploy -c 'ls /var/lib/lazysec'
[ "$(grep CapEff "/proc/$(systemctl show -p MainPID --value lazysec-worker)/status" | awk '{print $2}')" = 0000000000001000 ]  # only CAP_NET_ADMIN, for the firewall
ok "runs without root and may only change the network, and other users cannot read its keys or history"

for p in /.env '/.git/config?token=VERYSECRET' /wp-login.php /%2eaws/credentials; do web 198.51.100.7 "$p"; done
web 198.51.100.7 /redfish/v1/; web 198.51.100.8 /; web 198.51.100.8 /missing.js
web 198.51.100.7 /x -u '203.0.113.9 - - [01/Jan/2027:00:00:00 +0000] \"GET /.env HTTP/1.1\" 404 1:y'
until_has /v1/decisions '"ip":"198.51.100.7".*would-block'
[ "$(api /v1/decisions | grep -o '"ip"' | wc -l)" = 1 ]; [ "$(api '/v1/events?ip=198.51.100.8')" = '[]' ]; [ "$(api '/v1/events?ip=203.0.113.9')" = '[]' ]
api '/v1/events?limit=1000' >/tmp/all; grep -q web-git /tmp/all; not grep -q VERYSECRET /tmp/all; not grep -aq VERYSECRET -r /var/lib/lazysec
ok "real Nginx: attacks are found, normal visits are not, a forged IP does not work, secrets are not kept"

S='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o PreferredAuthentications=password -o PubkeyAuthentication=no'
sshpass -p right-password ssh $S deploy@127.0.0.1 true; until_has '/v1/events?rule=ssh-new-login' 'deploy logged in with password'
for i in 1 2 3 4; do sshpass -p wrong ssh $S "admin$i@127.0.0.1" true 2>/dev/null & sshpass -p wrong ssh $S deploy@127.0.0.1 true 2>/dev/null & done; wait
sshpass -p wrong ssh $S "a from 203.0.113.9 port 1@127.0.0.1" true 2>/dev/null || true
until_has '/v1/events?rule=ssh-unknown-user&limit=1000' 'unknown user admin4'; until_has '/v1/events?rule=ssh-failed-login' 'deploy'
until_has '/v1/events?rule=ssh-unknown-user&limit=1000' 'a from 203.0.113.9 port 1'; [ "$(api '/v1/events?ip=203.0.113.9')" = '[]' ]
ssh $S -o BatchMode=yes deploy@127.0.0.1 true 2>/dev/null || true
su -s /bin/bash deploy -c "logger -t sshd 'Invalid user forged from 203.0.113.77 port 1'"; sleep 1; [ "$(api '/v1/events?ip=203.0.113.77')" = '[]' ]
ok "real SSH: logins and failures from the journal; a user name or another program cannot forge them"

before=$(api '/v1/events?limit=1' | grep -o '"id":[0-9]*'); systemctl stop lazysec-worker
web 198.51.100.20 /.env; mv /var/log/nginx/access.log /var/log/nginx/access.log.1; systemctl kill -s USR1 nginx; sleep .5; web 198.51.100.21 /.env
sshpass -p wrong ssh $S "while-away@127.0.0.1" true 2>/dev/null || true; systemctl start lazysec-worker; sleep 1
until_has '/v1/events?ip=198.51.100.20' web-env; until_has '/v1/events?ip=198.51.100.21' web-env; until_has '/v1/events?rule=ssh-unknown-user' while-away
[ "$(api '/v1/events?ip=198.51.100.20' | grep -o '"id"' | wc -l)" = 1 ]; [ "$(api '/v1/events?ip=198.51.100.7&limit=1000' | grep -o 'web-env' | wc -l)" = 1 ]
ok "nothing is missed or counted twice after a restart, also when the log was renamed meanwhile"

[ "$(ss -Hltn 'sport = :9119' | awk '{print $4}')" = 127.0.0.1:9119 ]
ip link add tailscale0 type dummy; ip addr add 100.64.77.5/24 dev tailscale0; ip link set tailscale0 up; sleep 6.5
[ "$(ss -Hltn 'sport = :9119' | awk '{print $4}' | sort | tr '\n' ' ')" = '100.64.77.5:9119 127.0.0.1:9119 ' ]; H=100.64.77.5 api /v1/hello | grep -q '"worker"'
not curl -s -m 2 "http://$(hostname -I | awk '{print $1}'):9119/v1/hello"
ip netns add other; ip link add v0 type veth peer name v1 netns other; ip addr add 172.30.9.1/24 dev v0; ip link set v0 up
ip -n other addr add 172.30.9.2/24 dev v1; ip -n other link set v1 up; ip -n other route add default via 172.30.9.1
ip netns exec other curl -s -m 3 -H "Authorization: Bearer $KEY" http://100.64.77.5:9119/v1/hello | grep -q 'Only through Tailscale'
ip link del tailscale0; sleep 6; [ "$(ss -Hltn 'sport = :9119' | awk '{print $4}')" = 127.0.0.1:9119 ]
ok "listens on Tailscale when it appears, never on the public address; a container with the right key is refused"

lazysec-worker modules >/tmp/m; grep -Eq '^nginx +on .*nginx is running' /tmp/m; grep -Eq '^ssh +on ' /tmp/m; K=$READ api /v1/modules/nginx -X PATCH -d '{"on":false}' | grep -q 'may only read'
api /v1/modules/nginx -X PATCH -d '{"on":false}' | grep -q '"ok":true'; not grep -q web-env <(api /v1/rules); web 198.51.100.40 /.env; sleep .5; lazysec-worker module on nginx >/dev/null; sleep 2; web 198.51.100.41 /.env; until_has '/v1/events?ip=198.51.100.41' web-env; [ "$(api '/v1/events?ip=198.51.100.40')" = '[]' ]
mkdir -p /srv/shop; sed 's/^name = "nginx"/name = "shop"/' /opt/lazysec-worker/modules/nginx/module.toml >/srv/shop/module.toml; for f in rules samples; do sed 's/"web-/"shop-/g' /opt/lazysec-worker/modules/nginx/$f.toml >/srv/shop/$f.toml; done
not su -s /bin/bash deploy -c 'lazysec-worker module add /srv/shop'; lazysec-worker module add /srv/shop >/dev/null; lazysec-worker modules | grep -Eq '^shop +suggested .*your own'; lazysec-worker module on shop >/dev/null; sleep 2; api /v1/rules | grep -q '"id":"shop-env"[^}]*"action":"watch"'
web 198.51.100.42 /.env; until_has '/v1/events?ip=198.51.100.42' shop-env; sed -i 's/^format = 1/format = 7/' /srv/shop/module.toml; not lazysec-worker module add /srv/shop; api /v1/rules | grep -q shop-env
lazysec-worker module remove shop >/dev/null; sleep 2; not grep -q shop-env <(api /v1/rules); [ -z "$(ls -A /etc/lazysec/modules)" ]
ok "modules can be switched while it runs; one of your own can only be added here, and only watches"

K=$READ api /v1/rules/web-env -X PATCH -d '{"action":"off"}' | grep -q 'may only read'; api /v1/rules/web-env -X PATCH -d '{"action":"off"}' | grep -q '"ok":true'
systemctl restart lazysec-worker; sleep 1.5; api /v1/rules | grep -q '"id":"web-env"[^}]*"action":"off"'; api /v1/changes | grep -q '"by":"laptop","what":"rule web-env set to off"'
lazysec-worker key remove laptop >/dev/null; sleep 1.5; api /v1/status | grep -q 'valid key is needed'
ok "changes need a write key, survive a restart and are recorded; a removed key stops at once"

mkdir -p /evil; cd /evil; echo 'preload = ["./evil.ts"]' >bunfig.toml; echo 'FROM_DOTENV=1' >.env; echo 'require("fs").writeFileSync("/tmp/pwned","x")' >evil.ts
lazysec-worker version >/dev/null; BUN_BE_BUN=1 lazysec-worker run /evil/evil.ts >/dev/null 2>&1 || true; [ ! -e /tmp/pwned ]; cd /
mkdir -p /etc/systemd/system.conf.d; printf '[Manager]\nDefaultEnvironment=BUN_OPTIONS=--preload=/evil/evil.ts\n' >/etc/systemd/system.conf.d/x.conf; systemctl daemon-reexec; systemctl restart lazysec-worker; sleep 1
systemctl is-active -q lazysec-worker; not grep -aq BUN_ "/proc/$(systemctl show -p MainPID --value lazysec-worker)/environ"; systemctl show-environment | grep -q BUN_OPTIONS || systemctl show -p DefaultEnvironment 2>/dev/null | grep -q BUN_OPTIONS; [ ! -e /tmp/pwned ]
ok "files in the current folder and variables cannot make it run other code"

echo "memory: $(($(K=$READ api /v1/status | grep -o '"memory":[0-9]*' | cut -d: -f2) / 1000000)) MB; $(systemd-analyze security lazysec-worker --no-pager 2>/dev/null | tail -1 | tr -s ' ')"
lazysec-worker remove --yes | grep -q removed; not ls /usr/local/lib/lazysec; not ls /var/lib/lazysec; not ls -d /etc/systemd/system/lazysec*; [ ! -e /etc/lazysec ]; [ ! -e /usr/local/bin/lazysec-worker ]; not id lazysec
ok "can be removed completely"

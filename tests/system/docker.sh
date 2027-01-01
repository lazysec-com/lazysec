#!/bin/bash
# Runs inside the disposable container: a real Docker in it, with real Nginx containers, and visitors from another network.
set -Eeuo pipefail; trap 'echo "FAILED docker.sh line $LINENO: $BASH_COMMAND"; journalctl -u lazysec-docker -u lazysec-worker -n 30 --no-pager | cut -c1-300; docker ps -a; api /v1/status | tail -c 1500' ERR
ok() { echo "ok $*"; }
not() { if "$@" >/dev/null 2>&1; then echo "should have failed: $*"; return 1; fi; }
[ -e /etc/disposable ] || { echo "only in the test container"; exit 1; }
# Without Nginx on the server itself: everything must come from containers.
systemctl disable -q --now nginx; rm -f /usr/sbin/nginx; rm -rf /var/log/nginx
tar -C /opt -xzf "/packages/lazysec-worker-linux-$ARCH.tar.gz"; /opt/lazysec-worker/lazysec-worker install --yes --blocking on >/tmp/install
KEY=$(grep -o "lzs_[A-Za-z0-9_-]*" /tmp/install)
api() { curl -sS -m 8 -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' "http://127.0.0.1:9119$1" "${@:2}"; }
until_has() { for _ in $(seq 100); do api "$1" | grep -Eq "$2" && return; sleep .2; done; echo "no $2 in $1:"; api "$1" | tail -c 1500; return 1; }
until_has /v1/status '"docker":\{"state":"missing"'; (lazysec-worker docker on --yes 2>&1 || true) | grep -q 'Docker was not found'; [ ! -e /etc/systemd/system/lazysec-docker.service ]

systemctl unmask docker.service docker.socket containerd.service 2>/dev/null; systemctl start docker; docker load -qi /packages/nginx.tar >/dev/null
ip netns add out; ip link add v0 type veth peer name v1 netns out; ip addr add 203.0.113.1/24 dev v0; ip link set v0 up; ip -n out link set lo up; ip -n out link set v1 up
for a in 9 10 11; do ip -n out addr add 203.0.113.$a/24 dev v1; done; ip -n out route add default via 203.0.113.1
from() { ip netns exec out curl -gs -m 2 -o /dev/null -w '%{http_code}' --interface "$1" "http://203.0.113.1:${3:-8080}$2"; }
scan() { for p in .env .git/config .aws/credentials wp-login.php .env.local; do from "$1" "/$p" "${2:-8080}" >/dev/null || true; done; }
up() { for _ in $(seq 50); do [ "$(from 203.0.113.10 / "$1" || true)" = 200 ] && return; sleep .2; done; return 1; }
docker run -d --name web -p 8080:80 -e PASSWORD=container-secret nginx:1.29-alpine >/dev/null; up 8080; docker tag nginx:1.29-alpine me/shop:1; docker run -d --name other me/shop:1 >/dev/null
until_has /v1/status '"docker":\{"state":"off"'; from 203.0.113.10 /.env-before >/dev/null; not su -s /bin/bash deploy -c 'lazysec-worker docker on --yes'
lazysec-worker docker on --yes >/tmp/on; grep -Eq '^ +web +nginx' /tmp/on; grep -Eq '^ +other +no module' /tmp/on; until_has /v1/status '"docker":\{"state":"on","text":"","containers":2'
until_has /v1/modules '"name":"nginx"[^}]*"state":"suggested","found":"container web"'; lazysec-worker modules | grep -q 'suggested .*container web'; not grep -q '"module":"nginx"' <(api /v1/status)
lazysec-worker module on nginx >/dev/null; until_has /v1/status '"name":"container web","state":"reading"'; not grep -q 'container other' <(api /v1/status)
ok "containers are only read after the owner allowed it on the server; then their module is suggested"

from 203.0.113.10 /backup.zip >/dev/null; until_has '/v1/events?ip=203.0.113.10' 'backup.zip'; not grep -q env-before <(api '/v1/events?ip=203.0.113.10')
scan 203.0.113.9; until_has /v1/blocks '"ip":"203.0.113.9"'; sleep .5; not from 203.0.113.9 /; [ "$(from 203.0.113.10 /)" = 200 ]
ok "an attacker of a website in a container is blocked, others are not; what happened before is not counted"

# Behind a proxy on this server, every visitor has the address of the proxy.
for p in .env .git/config .aws/credentials wp-login.php .env.local; do curl -s "http://$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' web)/$p" >/dev/null; done
until_has /v1/decisions '"state":"spared"[^}]*(internal address|this server)'; [ "$(from 203.0.113.10 /)" = 200 ]
ok "a container behind a proxy never gets the proxy blocked"

systemctl stop lazysec-worker; not systemctl is-active -q lazysec-docker; from 203.0.113.10 /while-away.zip >/dev/null; systemctl start lazysec-worker; until_has '/v1/events?ip=203.0.113.10' while-away; systemctl is-active -q lazysec-docker
docker restart web >/dev/null; up 8080; from 203.0.113.10 /after-restart.zip >/dev/null; until_has '/v1/events?ip=203.0.113.10' after-restart
docker rm -f web >/dev/null; docker run -d --name web -p 8080:80 nginx:1.29-alpine >/dev/null; up 8080; from 203.0.113.10 /made-again.zip >/dev/null; until_has '/v1/events?ip=203.0.113.10' made-again
docker run -dt --name shop --label lazysec.module=nginx -p 8081:80 me/shop:1 >/dev/null; up 8081; from 203.0.113.10 /from-label.zip 8081 >/dev/null; until_has '/v1/events?ip=203.0.113.10' from-label
systemctl restart lazysec-worker; until_has /v1/status '"name":"container shop","state":"reading"'; sleep 1
for x in backup while-away after-restart made-again from-label; do [ "$(api '/v1/events?ip=203.0.113.10&limit=200' | grep -o "\"path\":\"/$x.zip\"" | wc -l)" = 1 ]; done
ok "nothing is missed or counted twice when the worker or a container restarts, or a container is made again; a label names the module"

as() { local pid; pid=$(systemctl show -p MainPID --value "$1"); shift; nsenter -t "$pid" -m setpriv --reuid "$(stat -c %u /proc/$pid)" --regid "$(awk '/^Gid/{print $2}' /proc/$pid/status)" --groups "$(awk '/^Groups/{$1="";print}' /proc/$pid/status | xargs | tr ' ' ,)" "$@"; }
not as lazysec-worker curl -s -m 3 --unix-socket /run/docker.sock http://d/info; as lazysec-worker curl -fs -m 3 --unix-socket /run/lazysec-docker/logs.sock http://h/containers >/tmp/list; grep -q '"name":"web"' /tmp/list; not grep -qi 'secret\|Labels' /tmp/list
id=$(docker inspect -f '{{.Id}}' web); for p in "/containers/$id/json" "/v1.43/containers/json" "/logs?id=$id/../x&since=0" "/info"; do not as lazysec-worker curl -fs -m 3 --unix-socket /run/lazysec-docker/logs.sock "http://h$p"; done
not as lazysec-worker curl -fs -m 3 -X POST --unix-socket /run/lazysec-docker/logs.sock "http://h/containers/$id/stop"; not su -s /bin/bash deploy -c 'curl -s -m 3 --unix-socket /run/lazysec-docker/logs.sock http://h/containers'
[ "$(stat -c %u "/proc/$(systemctl show -p MainPID --value lazysec-docker)")" != 0 ]; grep -q 'CapEff:.*0000000000000000' "/proc/$(systemctl show -p MainPID --value lazysec-docker)/status"; not as lazysec-docker cat /etc/lazysec/keys.json
ok "the worker cannot reach Docker itself; the helper lists and reads logs, nothing else, and is not root"

count() { ls -l "/proc/$(systemctl show -p MainPID --value lazysec-docker)/fd" | grep -c socket; }
before=$(count); lazysec-worker module off nginx >/dev/null; sleep 3; [ "$(count)" -lt "$before" ]; lazysec-worker module on nginx >/dev/null; until_has /v1/status '"name":"container web","state":"reading"'
systemctl stop docker.socket docker; until_has /v1/status '"docker":\{"state":"problem"'; systemctl start docker; docker start web >/dev/null; until_has /v1/status '"name":"container web","state":"reading"'
echo "# old" >>/etc/systemd/system/lazysec-docker.service; systemctl start lazysec-update.service || true; not grep -q '^# old' /etc/systemd/system/lazysec-docker.service; until_has /v1/status '"docker":\{"state":"on"'
systemd-analyze security lazysec-docker.service --no-pager 2>/dev/null | tail -1; grep VmRSS "/proc/$(systemctl show -p MainPID --value lazysec-docker)/status"
lazysec-worker docker off >/dev/null; until_has /v1/status '"docker":\{"state":"off"'; not grep -q 'container web' <(api /v1/status); [ ! -e /etc/systemd/system/lazysec-docker.service ]; [ ! -e /run/lazysec-docker ]
lazysec-worker docker on --yes >/dev/null; lazysec-worker remove --yes >/dev/null; ls /etc/systemd/system >/tmp/left; not grep lazysec /tmp/left; not systemctl is-active -q lazysec-docker; not id lazysec; [ "$(docker ps -q | wc -l)" -ge 1 ]
ok "it survives a restart of Docker, its service is renewed by updates, and turning it off or removing lazysec leaves nothing behind"

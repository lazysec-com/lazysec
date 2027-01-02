#!/bin/bash
# Runs inside the disposable container: real traffic from another network against the real firewall.
set -Eeuo pipefail; trap 'echo "FAILED blocking.sh line $LINENO: $BASH_COMMAND"; journalctl -u lazysec-worker -n 15 --no-pager | cut -c1-300; nft list ruleset | head -60' ERR
ok() { echo "ok $*"; }
not() { if "$@" >/dev/null 2>&1; then echo "should have failed: $*"; return 1; fi; }
[ -e /etc/disposable ] || { echo "only in the test container"; exit 1; }
until systemctl is-active -q nginx ssh; do systemctl start nginx ssh || true; sleep .3; done
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv4.ip_forward=1
cat >/etc/nginx/conf.d/test.conf <<'N'
server { listen 80 default_server; listen [::]:80 default_server; access_log /var/log/nginx/access.log; root /var/www/html; location / { try_files $uri =404; } location = / { return 200 "hi\n"; } }
N
systemctl restart nginx; until [ "$(curl -s localhost)" = hi ]; do sleep .2; done
# "out" is the internet with several visitors, "app" a container with a published port.
ip netns add out; ip link add v0 type veth peer name v1 netns out; ip addr add 203.0.113.1/24 dev v0; ip addr add 2001:db8:5::1/64 dev v0 nodad; ip link set v0 up
ip -n out link set lo up; ip -n out link set v1 up; for a in 9 10 11 50 51 60; do ip -n out addr add 203.0.113.$a/24 dev v1; done
ip -n out addr add 2001:db8:5::2/64 dev v1 nodad; for a in 9 77; do ip -n out addr add 2001:db8:66::$a/64 dev v1 nodad; done; ip route add 2001:db8:66::/64 via 2001:db8:5::2
ip -n out route add default via 203.0.113.1
ip netns add app; ip link add a0 type veth peer name a1 netns app; ip addr add 172.30.9.1/24 dev a0; ip link set a0 up; ip -n app addr add 172.30.9.2/24 dev a1; ip -n app link set a1 up; ip -n app route add default via 172.30.9.1
mkdir -p /tmp/app; echo app >/tmp/app/index.html; (cd /tmp/app; exec ip netns exec app python3 -m http.server 80 >/dev/null 2>&1) & disown
nft 'add table ip fakedocker; add chain ip fakedocker pre { type nat hook prerouting priority -100; }; add rule ip fakedocker pre ip daddr 203.0.113.1 tcp dport 8080 dnat to 172.30.9.2:80'
for _ in $(seq 100); do if curl -s -m 1 -o /dev/null http://172.30.9.2/; then break; fi; sleep .2; done; sleep 1
from() { ip netns exec out curl -gs -m 2 --interface "$1" "http://${3:-203.0.113.1}$2"; }
six() { ip netns exec out curl -gs -m 2 --interface "$1" "http://[2001:db8:5::1]$2"; }
scan() { for p in .env .git/config .aws/credentials wp-login.php .env.local; do from "$1" "/$p" >/dev/null || true; done; }
S='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o PreferredAuthentications=password -o PubkeyAuthentication=no -o ConnectTimeout=3 -o NumberOfPasswordPrompts=1'
login() { ip netns exec out sshpass -p "$2" ssh $S -b "$1" "$3@203.0.113.1" true; }
[ "$(from 203.0.113.9 /)" = hi ]; [ "$(from 203.0.113.9 / 203.0.113.1:8080)" = app ]; [ "$(six 2001:db8:66::9 /)" = hi ]
login 203.0.113.50 right-password deploy  # the owner, before lazysec is installed
others=$(nft list table ip fakedocker)
tar -C /opt -xzf "/packages/lazysec-worker-linux-$ARCH.tar.gz"; /opt/lazysec-worker/lazysec-worker install --yes --blocking off >/tmp/install; not nft list table inet lazysec
echo 'blocking = true' >/etc/lazysec/config.toml; systemctl restart lazysec-worker
KEY=$(grep -o "lzs_[A-Za-z0-9_-]*" /tmp/install); sleep 1.5
api() { curl -sS -m 8 -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' "http://127.0.0.1:9119$1" "${@:2}"; }
until_has() { for _ in $(seq 60); do api "$1" | grep -Eq "$2" && return; sleep .2; done; echo "no $2 in $1:"; api "$1" | tail -c 1500; return 1; }
in_firewall() { [[ "$(nft list table inet lazysec 2>/dev/null)" == *"$1"* ]]; }  # not grep -q: it may close the pipe too early
api /v1/status | grep -q '"mode":"block","firewall":{"state":"on"'; nft list table inet lazysec >/dev/null
[ "$(from 203.0.113.9 /)" = hi ]; ok "blocking is on, and visitors still get in"

scan 203.0.113.9; until_has /v1/blocks '"ip":"203.0.113.9"'; sleep .5
not from 203.0.113.9 /; not from 203.0.113.9 / 203.0.113.1:8080; not login 203.0.113.9 right-password deploy
[ "$(from 203.0.113.10 /)" = hi ]; [ "$(from 203.0.113.10 / 203.0.113.1:8080)" = app ]
ok "an attacker is blocked on every port, also those of containers; others are not"

for p in .env .git/config .aws/credentials wp-login.php .env.local; do six 2001:db8:66::9 "/$p" >/dev/null || true; done
until_has /v1/blocks '"ip":"2001:db8:66::/64"'; sleep .5; not six 2001:db8:66::9 /; not six 2001:db8:66::77 /; [ "$(six 2001:db8:5::2 /)" = hi ]
ok "IPv6: the whole /64 is blocked, another one is not"

scan 203.0.113.50; until_has /v1/decisions '"ip":"203.0.113.50"[^}]*"state":"spared"[^}]*logged in over SSH'; [ "$(from 203.0.113.50 /)" = hi ]; login 203.0.113.50 right-password deploy
for n in 1 2 3; do for i in 1 2 3 4; do (trap - ERR; login 203.0.113.11 wrong "guess$n$i" 2>/dev/null) & p[i]=$!; done; for i in 1 2 3 4; do wait "${p[i]}" || true; done; done
until_has /v1/blocks '"ip":"203.0.113.11"'; sleep .5; not login 203.0.113.11 right-password deploy
ok "who logged in over SSH, also before the installation, is not locked out; who guesses passwords is"

lazysec-worker module off ssh >/dev/null; sleep 2; login 203.0.113.51 right-password deploy; lazysec-worker module on ssh >/dev/null; sleep 3
scan 203.0.113.51; until_has /v1/decisions '"ip":"203.0.113.51"[^}]*"state":"spared"[^}]*logged in over SSH'; [ "$(from 203.0.113.51 /)" = hi ]
ok "who logged in while the ssh module was off is not locked out once it is on again"

api /v1/blocks -d '{"ip":"127.0.0.1"}' | grep -q 'Not blocked'; api /v1/blocks -d '{"ip":"203.0.113.1","force":true}' | grep -q 'address of this server'; api /v1/blocks -d '{"ip":"2001:db8:5::2","force":true}' | grep -q 'address of this server'
api /v1/blocks -d '{"ip":"203.0.113.50"}' | grep -q 'force'; api /v1/blocks -d '{"ip":"203.0.113.60","hours":1,"reason":"test"}' | grep -q '"ok":true'; not from 203.0.113.60 /
api /v1/blocks/203.0.113.60 -X DELETE | grep -q '"ok":true'; [ "$(from 203.0.113.60 /)" = hi ]
api /v1/allowed -d '{"ip":"203.0.113.9","name":"office"}' | grep -q '"ok":true'; [ "$(from 203.0.113.9 /)" = hi ]
scan 203.0.113.9; sleep 1; [ "$(from 203.0.113.9 /)" = hi ]
ok "blocks by hand work, never against the server itself; unblocking and allowing help at once"

systemctl stop lazysec-worker; not login 203.0.113.11 right-password deploy; nft delete table inet lazysec; systemctl start lazysec-worker; sleep 1.5
in_firewall 203.0.113.11; nft flush ruleset; for _ in $(seq 40); do if in_firewall 203.0.113.11; then break; fi; sleep .5; done; not login 203.0.113.11 right-password deploy
ok "blocks stay while it is stopped, and come back after a restart or when another program empties the firewall"

lazysec-worker blocks | grep -q 203.0.113.11; lazysec-worker unblock 203.0.113.11 | grep -q Unblocked; login 203.0.113.11 right-password deploy
scan 203.0.113.60; until_has /v1/blocks '"ip":"203.0.113.60"'; systemctl stop lazysec-worker; lazysec-worker unblock --all >/dev/null; [ "$(from 203.0.113.60 /)" = hi ]; [ "$(six 2001:db8:66::9 /)" = hi ]
lazysec-worker blocks | grep -q 'Nobody'; systemctl start lazysec-worker; sleep 1.5; [ "$(from 203.0.113.60 /)" = hi ]; lazysec-worker allow 203.0.113.0/24 test | grep -q 'never blocked'; sleep 1.5
scan 203.0.113.60; sleep 1; [ "$(from 203.0.113.60 /)" = hi ]; [ "$(stat -c %U /var/lib/lazysec/* | sort -u)" = lazysec ]
ok "the emergency commands on the server work, also when the service is stopped"

api /v1/blocks -d '{"ip":"198.51.100.7","forever":true}' | grep -q '"ok":true'; in_firewall "198.51.100.7 timeout 400d"; lazysec-worker blocks | grep -q '^198.51.100.7 *forever'
lazysec-worker check 198.51.100.7 >/tmp/check; grep -q 'Blocked until somebody unblocks it' /tmp/check; grep -q 'AbuseIPDB: There is no AbuseIPDB key' /tmp/check; lazysec-worker check 203.0.113.9 | grep -q 'x .*\.env'; systemctl stop lazysec-worker; lazysec-worker check 198.51.100.7 | grep -q 'Blocked until'; systemctl start lazysec-worker; sleep 1.5; in_firewall 198.51.100.7
[ "$(stat -c %U /var/lib/lazysec/* | sort -u)" = lazysec ]; api /v1/blocks/198.51.100.7 -X DELETE | grep -q '"ok":true'; not lazysec-worker check nonsense
ok "forever means until somebody unblocks it, also after a restart; an address can be checked on the server"

# The service itself reads what was put away, in the way logrotate does it, as the user it runs as.
from 203.0.113.10 '/?secret=hunter2' >/dev/null; from 203.0.113.10 /no-such-page >/dev/null; sleep .5; L=/var/log/nginx/access.log; mv $L $L.1; chown www-data:adm $L.1; chmod 640 $L.1; install -o www-data -g adm -m 640 /dev/null $L; nginx -s reopen; sleep .5; from 203.0.113.10 /no-such-page >/dev/null; sleep .5; [ -e /var/log/nginx/access.log.1 ]; api '/v1/history?which=missing&group=path' >/tmp/missing; grep -q '"unread":0' /tmp/missing; grep -q '{"key":"/no-such-page","count":2' /tmp/missing
gzip -k -c /var/log/nginx/access.log.1 >/var/log/nginx/access.log.2.gz; chown www-data:adm /var/log/nginx/access.log.2.gz; chmod 640 /var/log/nginx/access.log.2.gz; api '/v1/history?which=missing&group=path' | grep -q '{"key":"/no-such-page","count":3'; rm /var/log/nginx/access.log.2.gz
api '/v1/history?which=passed&ip=203.0.113.10' >/tmp/passed; grep -q '"path":"/"' /tmp/passed; not grep -q hunter2 /tmp/passed; curl -s -m 5 -H "Authorization: Bearer $KEY" '127.0.0.1:9119/v1/history?which=all&find=.env' | grep -q '"rules":\["web-env"'
ok "every request can be searched, also in logs that were put away, without what stands behind the question mark"

ip link add tailscale0 type dummy; ip addr add 100.64.77.5/24 dev tailscale0; ip link set tailscale0 up; sleep 6; curl -s -m 3 http://100.64.77.5:9119/v1/hello | grep -q key
not ip netns exec out curl -s -m 2 -H "Authorization: Bearer $KEY" http://100.64.77.5:9119/v1/hello
ok "the firewall keeps others away from the API"

# Private ports: 7001 is an IPv4 and IPv6 service, 8080 a container.
nft 'add table ip fakedocker; add chain ip fakedocker pre { type nat hook prerouting priority -100; }; add rule ip fakedocker pre ip daddr 203.0.113.1 tcp dport 8080 dnat to 172.30.9.2:80'; [ "$(from 203.0.113.10 / 203.0.113.1:8080)" = app ]
cat >/etc/systemd/system/demo.service <<'U'
[Service]
ExecStart=/usr/bin/python3 -c "import socket,threading as t;s=socket.create_server(('::',7001),family=socket.AF_INET6,dualstack_ipv6=True);u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.bind(('0.0.0.0',7001));t.Thread(target=lambda:[u.sendto(b'udp',u.recvfrom(9)[1]) for _ in iter(int,1)],daemon=True).start();[(c:=s.accept()[0],c.sendall(b'demo'),c.close()) for _ in iter(int,1)]"
U
systemctl daemon-reload; systemctl start demo; sleep .5
tcp() { ip netns exec out python3 -c "import socket,sys;s=socket.create_connection((sys.argv[2],int(sys.argv[3])),1.5,(sys.argv[1],0));sys.exit(s.recv(4)!=b'demo')" "$@" 2>/dev/null; }
udp() { ip netns exec out python3 -c "import socket,sys;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(1.5);s.bind((sys.argv[1],0));s.sendto(b'x',(sys.argv[2],int(sys.argv[3])));sys.exit(s.recv(9)!=b'udp')" "$@" 2>/dev/null; }
port() { api /v1/ports -X PATCH -d "{\"port\":$1,\"private\":$2}"; }; shut() { nft list set inet lazysec_ports closed 2>/dev/null | tr -d '\n' | grep -q "[ {,]$1[ ,}]"; }
tcp 203.0.113.10 203.0.113.1 7001; udp 203.0.113.10 203.0.113.1 7001; tcp 2001:db8:66::9 2001:db8:5::1 7001
api /v1/ports >/tmp/ports; grep -q '"links":\[[^]]*"v0"' /tmp/ports; grep -q '{"port":7001,"protocols":\["tcp","udp"\],"service":"demo"' /tmp/ports; grep -q '{"port":80,[^}]*"service":"nginx","what":"","fixed":"Websites' /tmp/ports; lazysec-worker ports | grep -Eq '^ +7001 +tcp\+udp +public +demo'
for p in 80 443 68 546 41641; do port $p true | grep -q 'must stay open'; done; not nft list table inet lazysec_ports
port 7001 true | grep -q '"ok":true'; port 8080 true | grep -q '"ok":true'
for a in 203.0.113.10 203.0.113.50 203.0.113.9; do not tcp $a 203.0.113.1 7001; not udp $a 203.0.113.1 7001; done; not tcp 2001:db8:66::9 2001:db8:5::1 7001; not from 203.0.113.10 / 203.0.113.1:8080; [ "$(from 203.0.113.10 /)" = hi ]; login 203.0.113.51 right-password deploy
python3 -c "import socket; assert socket.create_connection(('203.0.113.1',7001),2).recv(4)==b'demo'"; [ "$(curl -s -m 2 http://172.30.9.2/)" = app ]; ip netns exec app python3 -c "import socket; assert socket.create_connection(('172.30.9.1',7001),2).recv(4)==b'demo'"
ok "a private port is closed for strangers, also those that are never blocked, over IPv4, IPv6 and UDP, and for containers; the server itself and its inner networks still reach it"

nft list set inet lazysec_ports closed | grep -q '7001 timeout'; lazysec-worker allow 203.0.113.10 desk --private >/dev/null; sleep 1.5; tcp 203.0.113.10 203.0.113.1 7001; udp 203.0.113.10 203.0.113.1 7001; [ "$(from 203.0.113.10 / 203.0.113.1:8080)" = app ]; not tcp 203.0.113.50 203.0.113.1 7001
lazysec-worker allow 2001:db8:66::9 six --private >/dev/null; sleep 1.5; tcp 2001:db8:66::9 2001:db8:5::1 7001; not tcp 2001:db8:5::2 2001:db8:5::1 7001
nft 'add element inet lazysec_ports closed { 7009 }'; for _ in $(seq 40); do if not shut 7009 >/dev/null; then break; fi; sleep .5; done; not shut 7009; lazysec-worker ports public 8080 | grep -q 'no longer closes'; sleep 1; [ "$(from 203.0.113.50 / 203.0.113.1:8080)" = app ]
lazysec-worker ports | grep -q '7001.*on trial'; lazysec-worker ports confirm | grep -q 'Kept private: 7001'; sleep 1.5; nft list set inet lazysec_ports closed | grep -q 7001; not grep -q timeout <(nft list set inet lazysec_ports closed | grep elements); not tcp 203.0.113.50 203.0.113.1 7001
ok "addresses with the mark get in; on trial until it is confirmed; changes by others are undone"

systemctl stop lazysec-worker; not tcp 203.0.113.50 203.0.113.1 7001; nft flush ruleset; tcp 203.0.113.50 203.0.113.1 7001; systemctl start lazysec-worker; sleep 1.5; not tcp 203.0.113.50 203.0.113.1 7001; nft flush ruleset; for _ in $(seq 40); do if shut 7001; then break; fi; sleep .5; done; not tcp 203.0.113.50 203.0.113.1 7001
lazysec-worker ports private 7002 >/dev/null; sleep 1.5; shut 7002; systemctl stop lazysec-worker; nft 'delete element inet lazysec_ports closed { 7002 }; add element inet lazysec_ports closed { 7002 timeout 2s }'; sleep 3; not shut 7002; shut 7001
lazysec-worker ports public 7001 >/dev/null; tcp 203.0.113.50 203.0.113.1 7001; systemctl start lazysec-worker; sleep 1.5; tcp 203.0.113.50 203.0.113.1 7001; lazysec-worker ports public 7002 >/dev/null; sleep 1.5; not nft list table inet lazysec_ports
ok "they come back after a restart; the firewall itself ends a trial, and a port can be opened on the server, both while the worker is stopped"
lazysec-worker ports private 7001 >/dev/null; lazysec-worker ports confirm >/dev/null; sleep 1.5; shut 7001

api /v1/blocks -d '{"ip":"198.51.100.5"}' | grep -q '"ok":true'; : >/etc/lazysec/config.toml; systemctl restart lazysec-worker; sleep 1.5; not nft list table inet lazysec; [ "$(api /v1/blocks)" = '[]' ]; not tcp 203.0.113.50 203.0.113.1 7001
echo 'blocking = true' >/etc/lazysec/config.toml; systemctl restart lazysec-worker; sleep 1.5; nft list table inet lazysec >/dev/null
nft "add table ip fakedocker; add chain ip fakedocker pre { type nat hook prerouting priority -100; }; add rule ip fakedocker pre ip daddr 203.0.113.1 tcp dport 8080 dnat to 172.30.9.2:80"
lazysec-worker remove --yes >/tmp/removed; grep -q 'open to everybody again' /tmp/removed; grep -q 'is removed' /tmp/removed; not nft list table inet lazysec; not nft list table inet lazysec_ports; tcp 203.0.113.50 203.0.113.1 7001; [ "$(nft list table ip fakedocker)" = "$others" ]
ok "turning blocking off, or removing lazysec, takes its rules away and no others"

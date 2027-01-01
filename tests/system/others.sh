#!/bin/bash
# Runs inside the disposable container: what others say about an attacker, whole networks, names, suspects. AbuseIPDB is a stand-in here.
set -Eeuo pipefail; trap 'echo "FAILED others.sh line $LINENO: $BASH_COMMAND"; cat /tmp/asked; journalctl -u lazysec-worker -n 25 --no-pager | cut -c1-300; nft list ruleset | head -50' ERR
ok() { echo "ok $*"; }
not() { if "$@" >/dev/null 2>&1; then echo "should have failed: $*"; return 1; fi; }
[ -e /etc/disposable ] || { echo "only in the test container"; exit 1; }
until systemctl is-active -q nginx; do systemctl start nginx || true; sleep .3; done
cat >/etc/nginx/conf.d/test.conf <<'N'
server { listen 80 default_server; access_log /var/log/nginx/access.log; root /var/www/html; location / { try_files $uri =404; } location = / { return 200 "hi\n"; } location = /account { return 200 "welcome\n"; } }
N
systemctl restart nginx; until [ "$(curl -s localhost)" = hi ]; do sleep .2; done
cat >/tmp/abuseipdb.py <<'P'
import http.server, json, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    def do(self):
        u = urllib.parse.urlparse(self.path); body = self.rfile.read(int(self.headers.get('content-length') or 0)).decode(); q = dict(urllib.parse.parse_qsl(u.query or body))
        good = self.headers.get('key') == 'c3' * 40
        open('/tmp/asked', 'a').write(f"{self.command} {u.path} {json.dumps(q)}\n")
        ip = q.get('ipAddress', '')
        data = [{'ipAddress': i} for i in ('198.51.100.66', '100.64.77.9', '203.0.113.1', '10.0.0.1')] if 'blacklist' in u.path else {'abuseConfidenceScore': 90 if ip == '203.0.113.20' else 3}
        out = json.dumps({'data': data} if good else {'errors': []}).encode()
        self.send_response(200 if good else 401); self.send_header('content-length', str(len(out))); self.end_headers(); self.wfile.write(out)
    do_GET = do_POST = do_DELETE = do
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(('127.0.0.1', 8098), H).serve_forever()
P
cat >/tmp/dns.py <<'P'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 53))
while True:
    q, who = s.recvfrom(999); end = q.index(0, 12) + 5; yes = q[12:end - 4] == b'\x04home\x07example\x03com\x00' and q[end - 4:end - 2] == b'\0\1'
    s.sendto(q[:2] + (b'\x81\x80' if yes else b'\x81\x83') + b'\0\1' + (b'\0\1' if yes else b'\0\0') + b'\0\0\0\0' + q[12:end] + (b'\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4' + bytes([203, 0, 113, 21]) if yes else b''), who)
P
touch /tmp/asked; python3 /tmp/abuseipdb.py & disown; python3 /tmp/dns.py & disown; echo 'nameserver 127.0.0.1' >/etc/resolv.conf
sysctl -qw net.ipv4.ip_forward=1; ip netns add out; ip link add v0 type veth peer name v1 netns out; ip addr add 203.0.113.1/24 dev v0; ip link set v0 up; ip -n out link set lo up; ip -n out link set v1 up
for a in 203.0.113.10 203.0.113.20 203.0.113.21 198.51.100.66 198.51.100.67 192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4 192.0.2.5 192.0.2.6 192.0.2.7; do ip -n out addr add $a/24 dev v1; done
ip -n out route add default via 203.0.113.1; for n in 198.51.100 192.0.2; do ip route add $n.0/24 dev v0; done
from() { ip netns exec out curl -s -m 2 --interface "$1" "http://203.0.113.1$2" "${@:3}"; }
ip link add tailscale0 type dummy; ip addr add 100.64.77.5/24 dev tailscale0; ip link set tailscale0 up

tar -C /opt -xzf "/packages/lazysec-worker-linux-$ARCH.tar.gz"; /opt/lazysec-worker/lazysec-worker install --yes --blocking on >/tmp/install
KEY=$(grep -o "lzs_[A-Za-z0-9_-]*" /tmp/install | head -1); TEXT=$(grep -o 'lzc_[A-Za-z0-9_-]*' /tmp/install)
python3 - "$TEXT" "$KEY" <<'P'
import base64, sys
t = sys.argv[1][4:]; d = base64.urlsafe_b64decode(t + '=' * (-len(t) % 4)); assert b'100.64.77.5' in d and sys.argv[2].encode() in d, d
P
sleep 1.5; api() { curl -sS -m 8 -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' "http://127.0.0.1:9119$1" "${@:2}"; }
until_has() { for _ in $(seq 75); do api "$1" | grep -Eq "$2" && return; sleep .2; done; echo "no $2 in $1:"; api "$1" | tail -c 1500; return 1; }
ok "a fresh installation also prints the text with its address and key, for the interface"

[ "$(from 198.51.100.66 /)" = hi ]; from 203.0.113.20 /.env >/dev/null; sleep 1; [ "$(from 203.0.113.20 /)" = hi ]; [ ! -s /tmp/asked ]
cat >/tmp/type.py <<'P'
import os, pty, sys
pid, fd = pty.fork()
if pid == 0: os.execvp('lazysec-worker', ['lazysec-worker', 'abuseipdb', 'key'])
out = b''; sent = False
while True:
    try: d = os.read(fd, 9999)
    except OSError: break
    if not d: break
    out += d
    if b'API key' in out and b'shown): ' in out and not sent: sent = True; os.write(fd, sys.argv[1].encode() + b'\n')
print(out.decode(errors='replace')); sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
P
not python3 /tmp/type.py "$(printf 'd4%.0s' $(seq 40))"; python3 /tmp/type.py "$(printf 'c3%.0s' $(seq 40))" >/tmp/typed; grep -q 'The key works' /tmp/typed; not grep -q c3c3 /tmp/typed; not grep -q c3c3 <(api /v1/abuse); api /v1/abuse | grep -q '"key":true'
ok "nobody is asked without a key; a wrong key is refused, and a good one is never shown"

until_has /v1/abuse '"listed":1,'; for _ in $(seq 50); do if ! from 198.51.100.66 / >/dev/null; then break; fi; sleep .2; done
not from 198.51.100.66 /; [ "$(from 198.51.100.67 /)" = hi ]; [ "$(curl -s -m 2 http://203.0.113.1/)" = hi ]; api /v1/lookup/198.51.100.66 | grep -q '"state":"listed"'
mkdir -p /tmp/there; (cd /tmp/there; echo there >index.html; exec ip netns exec out python3 -m http.server 8000 --bind 198.51.100.66 >/dev/null 2>&1) & disown
for _ in $(seq 50); do if ip netns exec out curl -s -m 1 -o /dev/null http://198.51.100.66:8000/; then break; fi; sleep .2; done; [ "$(curl -s -m 3 http://198.51.100.66:8000/)" = there ]
ok "the daily list is blocked without the server's own and internal addresses; the server itself can still reach a listed one"

lazysec-worker unblock 198.51.100.66 | grep -q 'will not block it any more'; for _ in $(seq 75); do if [ "$(from 198.51.100.66 / || true)" = hi ]; then break; fi; sleep .2; done; [ "$(from 198.51.100.66 /)" = hi ]; api /v1/abuse | grep -q '"skipped":\["198.51.100.66"\]'
ok "a listed address can be unblocked on the server, and stays so"

from 203.0.113.21 /.env >/dev/null; from 203.0.113.20 /.env >/dev/null; until_has /v1/blocks '"ip":"203.0.113.20"[^}]*AbuseIPDB says 90%'; sleep .5; not from 203.0.113.20 /; [ "$(from 203.0.113.21 /)" = hi ]
for _ in $(seq 50); do if grep -q 'POST /report' /tmp/asked; then break; fi; sleep .2; done; grep 'POST /report' /tmp/asked | grep -q '"ip": "203.0.113.20", "categories": "21", "comment": "Automated probing of a web server for '
api /v1/reports/203.0.113.20 -X DELETE | grep -q '"ok":true'; grep -q 'DELETE /clear-address {"ipAddress": "203.0.113.20"}' /tmp/asked; not grep -q "$(hostname)" /tmp/asked
ok "one attack is enough if AbuseIPDB knows the visitor, it is reported, and the report can be taken back"

for i in 1 2 3 4 5; do from 192.0.2.$i /.env >/dev/null || true; done; until_has /v1/ranges '"net":"192.0.2.0/24"'; for i in 1 2 3 4 5; do until_has /v1/blocks "\"ip\":\"192.0.2.$i\""; done; sleep .5
not from 192.0.2.3 /; [ "$(from 192.0.2.6 /)" = hi ]; from 192.0.2.6 /.git/config >/dev/null; until_has /v1/blocks '"ip":"192.0.2.6"'; sleep .5; not from 192.0.2.6 /; [ "$(from 192.0.2.7 /)" = hi ]
ok "addresses of one network that attack together are blocked, and who joins them too, but not a quiet neighbour"

lazysec-worker allow home.example.com home | grep -q 'now at 203.0.113.21'; sleep 1.5
for p in .env .git/config .aws/credentials wp-login.php .env.local backup.sql; do from 203.0.113.21 "/$p" >/dev/null; done; sleep 1; [ "$(from 203.0.113.21 /)" = hi ]; api /v1/lookup/203.0.113.21 | grep -q '"state":"allowed"'
ok "the address behind an allowed name is never blocked"

from 203.0.113.10 /.env >/dev/null; from 203.0.113.10 /account -d x=1 >/dev/null; until_has /v1/suspects '"ip":"203.0.113.10","level":"check"'; api /v1/suspects/203.0.113.10/checked -X POST | grep -q '"ok":true'; not grep -q 203.0.113.10 <(api /v1/suspects)
api /v1/preview -d '{"limits":[{"id":"web-attacks","count":1,"within":600}]}' | grep -q '"change":"new"'
ok "a suspect is shown until it is checked, and a preview counts what another limit would do"

lazysec-worker abuseipdb off >/dev/null; sleep 6; api /v1/abuse | grep -q '"key":false'; not grep -q 198.51.100 <(nft list table inet lazysec); lazysec-worker remove --yes >/dev/null; not nft list table inet lazysec
ok "AbuseIPDB can be turned off on the server, and everything can be removed"

#!/bin/bash
# Runs inside the disposable container: the longer Nginx log with a real Nginx, also when something goes wrong in the middle.
set -Eeuo pipefail; trap 'echo "FAILED logger.sh line $LINENO: $BASH_COMMAND"; tail -n 5 /tmp/out /tmp/diff; tail -n 3 /var/log/nginx/shop-access.log; nginx -t; journalctl -u lazysec-worker -n 15 --no-pager | cut -c1-300' ERR
ok() { echo "ok $*"; }
not() { if "$@" >/dev/null 2>&1; then echo "should have failed: $*"; return 1; fi; }
[ -e /etc/disposable ] || { echo "only in the test container"; exit 1; }
mkdir -p /etc/nginx/sites-available; cat >/etc/nginx/sites-available/shop <<'N'
server { listen 80 default_server; server_name _; root /var/www/html; set_real_ip_from 127.0.0.1; real_ip_header X-Test-IP; location = / { return 200 "hi\n"; } }
server { listen 80; server_name shop.example.com; root /var/www/html; set_real_ip_from 127.0.0.1; real_ip_header X-Test-IP; access_log /var/log/nginx/shop-access.log; access_log /var/log/nginx/own.json; location = /app { proxy_pass http://127.0.0.1:81; } } # Geschäft
N
ln -s /etc/nginx/sites-available/shop /etc/nginx/sites-enabled/shop
until systemctl is-active -q nginx; do systemctl start nginx || true; sleep .3; done; systemctl reload nginx; until [ "$(curl -s localhost)" = hi ]; do sleep .2; done
all() { find /etc/nginx -type f -o -type l | sort | xargs stat -c '%n %F %a %U %G'; find /etc/nginx -type f | sort | xargs sha256sum; }
all >/tmp/first; same() { all | diff /tmp/first - >/tmp/diff; }
tar -C /opt -xzf "/packages/lazysec-worker-linux-$ARCH.tar.gz"; /opt/lazysec-worker/lazysec-worker install --yes --blocking off >/tmp/install; KEY=$(grep -o "lzs_[A-Za-z0-9_-]*" /tmp/install | head -1); sleep 1.5; same
api() { curl -sS -m 8 -H "Authorization: Bearer $KEY" "http://127.0.0.1:9119$1" "${@:2}"; }
until_has() { for _ in $(seq 60); do api "$1" | grep -Eq "$2" && return; sleep .2; done; echo "no $2 in $1:"; api "$1" | tail -c 1500; return 1; }
web() { curl -s -o /dev/null -H "X-Test-IP: $1" -H "Host: $2" "http://127.0.0.1$3" "${@:4}"; }
web 198.51.100.7 shop.example.com /.env; until_has /v1/events '"ip":"198.51.100.7"'; until_has /v1/status '"nginx_log":"off"'
not lazysec-worker nginx-log on </dev/null; same; ok "nothing about Nginx changes without a yes, and the interface is told what is missing"

lazysec-worker nginx-log on --yes >/tmp/out; grep -q 'It is on' /tmp/out; grep -q '^  + access_log /var/log/nginx/access.log lazysec;' /tmp/out; [ -L /etc/nginx/sites-enabled/shop ]; grep -q 'Geschäft' /etc/nginx/sites-enabled/shop; grep -q 'own.json;' /etc/nginx/sites-enabled/shop
[ "$(stat -c '%a %U' /etc/nginx/nginx.conf)" = '644 root' ]; [ "$(stat -c %a /var/lib/lazysec-update/nginx-before)" = 700 ]; not ls /etc/nginx/.*lazysec-new
for _ in $(seq 50); do web 198.51.100.8 shop.example.com /.env; if grep -q 'host="shop.example.com" port=80 time=' /var/log/nginx/shop-access.log; then break; fi; sleep .2; done
until_has '/v1/events?ip=198.51.100.8' '"host":"shop.example.com"'; until_has /v1/status '"nginx_log":"on"'; web 198.51.100.8 shop.example.com /app
for _ in $(seq 50); do if grep -q 'upstream="127.0.0.1:81" upstream_status="502" id=' /var/log/nginx/shop-access.log; then break; fi; sleep .1; done; grep -q 'upstream_status="502" id=' /var/log/nginx/shop-access.log
web 198.51.100.9 shop.example.com /.env -A 'x" host="forged.example.com" port=1'; until_has '/v1/events?ip=198.51.100.9' '"host":"shop.example.com"'; not grep -q forged <(api '/v1/events?limit=1000')
for i in 1 2 3 4 5 6 7 8 9 10; do web 198.51.100.10 203.0.113.1 "/page$i"; done; until_has /v1/decisions '"ip":"198.51.100.10"[^}]*"rule":"web-missing-by-ip"'
lazysec-worker nginx-log on --yes | grep -q 'already on'; ok "every log gets the new fields, nobody can forge them, and who scans the IP is found"

lazysec-worker nginx-log off --yes | grep -q 'It is off'; same; sleep .5; lazysec-worker nginx-log off --yes | grep -q 'was not on'; ok "off: every file is as it was, to the letter"

mv /usr/sbin/nginx /usr/sbin/nginx.real
for bad in '-t' '*reload*'; do
  printf '#!/bin/bash\ncase "$*" in %s) echo "nginx: [emerg] made up for the test" >&2; exit 1;; esac\nexec /usr/sbin/nginx.real "$@"\n' "$bad" >/usr/sbin/nginx; chmod 755 /usr/sbin/nginx
  code=0; lazysec-worker nginx-log on --yes >/tmp/out 2>&1 || code=$?; [ $code != 0 ]; grep -q 'everything is as it was' /tmp/out; same
done
rm /usr/sbin/nginx; mv /usr/sbin/nginx.real /usr/sbin/nginx; systemctl is-active -q nginx || systemctl restart nginx; [ "$(curl -s localhost)" = hi ]
echo 'broken' >/etc/nginx/conf.d/x.conf; lazysec-worker nginx-log on --yes >/tmp/out 2>&1 || true; grep -q 'Repair that first' /tmp/out; rm /etc/nginx/conf.d/x.conf; same
chown deploy /etc/nginx/sites-available/shop; not lazysec-worker nginx-log on --yes; chown root /etc/nginx/sites-available/shop; same
ok "if Nginx refuses it, cannot reload, was broken before, or others own a file, everything stays as it was"

lazysec-worker nginx-log on --yes >/dev/null; not same; lazysec-worker remove --yes >/dev/null; same; nginx -t 2>/dev/null; [ "$(curl -s localhost)" = hi ]; ok "removing lazysec also takes this back"

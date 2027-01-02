#!/bin/bash
# Runs inside the disposable container: the add-on nginx with a real Nginx, from adding it to removing it, and everything that can go wrong.
. /src/tests/system/release-page.sh
trap 'echo "FAILED addon.sh line $LINENO: $BASH_COMMAND"; tail -n 15 /tmp/out; cat /tmp/diff 2>/dev/null | head -20; head -c 1500 /var/lib/lazysec-nginx/state.json; cat /etc/nginx/lazysec/*.conf; journalctl -u lazysec-nginx -u lazysec-worker -u nginx -n 40 --no-pager -o short-precise | cut -c1-260; systemctl --no-pager status lazysec-nginx.path | head -8; nginx -t' ERR
mkdir -p /etc/nginx/sites-available /var/www/html; echo home >/var/www/html/index.html; echo SECRET >/var/www/html/.env
REAL='set_real_ip_from 127.0.0.1; real_ip_header X-Test-IP;'
cat >/etc/nginx/sites-available/shop <<N
server { listen 80 default_server; server_name shop.example.com www.shop.example.com; root /var/www/html; $REAL }
server {
    listen 80; # Geschäft
    server_name team.example.com;
    root /var/www/html;
    $REAL
    error_page 403 = @app;
    location @app { return 200 "LEAK\n"; }
    location /go { rewrite ^ /index.html last; }
}
N
echo "server { listen 80; server_name old.example.com; return 301 http://shop.example.com/; }" >/etc/nginx/conf.d/old.conf
ln -s /etc/nginx/sites-available/shop /etc/nginx/sites-enabled/shop; systemctl reload nginx
all() { find /etc/nginx -type f -o -type l | sort | xargs stat -c '%n %F %a %U %G'; find /etc/nginx -type f | sort | xargs sha256sum; }
same() { all | diff /tmp/first - >/tmp/diff; }
web() { curl -s --path-as-is -o /tmp/body -w '%{http_code}' -H "X-Test-IP: ${3:-198.51.100.7}" -H "Host: $1" "http://127.0.0.1$2"; }
is() { local want=$1 got; shift; got=$(web "$@"); [ "$got" = "$want" ] || { echo "$* gives $got instead of $want" >/tmp/out; return 1; }; }
soon() { for _ in $(seq 100); do if "$@" >/dev/null 2>&1; then return; fi; sleep .1; done; "$@"; }
idle() { [ "$(systemctl show -p ActiveState --value lazysec-nginx)" = inactive ]; }
ended() { sleep .3; soon idle; }
again() { ended; systemctl start lazysec-nginx; }  # without waiting, "start" only joins the run before
patch() { api "$1" -X PATCH -H 'Content-Type: application/json' -d "$2"; }
masters() { systemctl show -p MainPID --value nginx; }; workers() { pgrep -P "$(masters)" | sort | tr '\n' ' '; }
state() { grep -q "$1" /var/lib/lazysec-nginx/state.json; }
ADD="/packages/lazysec-addon-nginx-linux-$ARCH.tar.gz"

tar -C /opt -xzf "/packages/$P"; /opt/lazysec-worker/lazysec-worker install --yes --blocking off --nginx-log on >/tmp/install; KEY=$(grep -o "lzs_[A-Za-z0-9_-]*" /tmp/install | head -1); sleep 1.5; all >/tmp/first
api /v1/addons | grep -q '"state":"off"'; api /v1/nginx | grep -q '"state":"off"'; patch /v1/nginx '{"fresh":true}' | grep -q 'addon add nginx'; [ ! -e /var/lib/lazysec/nginx-wishes.json ]
release "$HAVE" "/packages/$P" '1 minute' no; not lazysec-worker addon add nginx --yes; same  # a release without it
ADDON=$ADD release "$HAVE" "/packages/$P" '1 minute' no; echo x >>"$W/lazysec-addon-nginx-linux-$ARCH.tar.gz"; not lazysec-worker addon add nginx --yes; ADDON=$ADD release "$HAVE" "/packages/$P" '1 minute' no other; not lazysec-worker addon add nginx --yes; same
ADDON=$ADD release "$HAVE" "/packages/$P" '1 minute' no; not lazysec-worker addon add nginx </dev/null; not lazysec-worker addon add other --yes; not su -s /bin/bash deploy -c 'lazysec-worker addon add nginx --yes'; same; [ ! -e /usr/local/lib/lazysec/addons/nginx ]; not systemctl cat lazysec-nginx.path
ok "the add-on is only added with a valid signature and a yes, on the server itself; until then nothing changes"

api /v1/rules | grep -q '"refused":true' && false; is 200 shop.example.com /.env 198.51.100.8; sleep 1.5
lazysec-worker addon add nginx --yes >/tmp/out; grep -q 'web-env .*Looks for .env' /tmp/out; grep -q '1x  shop.example.com/.env  (web-env)' /tmp/out; grep -q 'added and works' /tmp/out; is 403 shop.example.com /.env 198.51.100.9; grep -q '/etc/nginx/sites-available/shop .*lazysec/server.conf' /tmp/out; grep -q 'It is added' /tmp/out; [ "$(grep -c lazysec/server.conf /etc/nginx/sites-available/shop)" = 2 ]; grep -q 'Geschäft' /etc/nginx/sites-available/shop; [ -L /etc/nginx/sites-enabled/shop ]
is 200 shop.example.com /; is 200 team.example.com /; is 301 old.example.com /; sleep 1; api /v1/addons | grep -q "\"state\":\"on\",\"version\":\"$HAVE\""; api /v1/nginx >/tmp/out; grep -q '"name":"team.example.com"' /tmp/out; grep -q '"state":"ok"' /tmp/out; grep -q '"forwards":true' /tmp/out
systemctl is-enabled -q lazysec-nginx.path lazysec-nginx.timer; [ "$(stat -c '%a %U' /etc/nginx/lazysec)" = '700 root' ]; not pgrep -f lazysec-addon; lazysec-worker addon add nginx --yes | grep -q already
ok "after adding it, every website has its line, attacks are refused, all else is answered as before, and no program with root rights is left running"

api /v1/nginx/refusals | grep -q '"passed":1,"list":\[{"rule":"web-env","site":"shop.example.com","path":"/.env"'; api /v1/rules | grep -o '"id":"web-[a-z-]*"[^}]*"refused":true' | wc -l | grep -qx 6; lazysec-worker refused | grep -q 'web-git'
for p in /.env /%2eenv //.env /a/../.env '/a/..%2f.env' /x/.ENV.bak /.git/config '/?x=../../etc' '/?a=$\{jndi:x'; do is 403 shop.example.com "$p"; [ ! -s /tmp/body ]; done; is 403 team.example.com /.env; is 200 shop.example.com /; is 404 shop.example.com /environment
for _ in $(seq 50); do if api '/v1/events?ip=198.51.100.7' | grep -q '"path":"/.env","status":"403"'; then break; fi; sleep .2; done; api '/v1/events?ip=198.51.100.7' | grep -q '"path":"/.env","status":"403"'
for a in watch off; do patch /v1/rules/web-git "{\"action\":\"$a\"}" | grep -q ok; is 404 shop.example.com /.git/config; is 403 shop.example.com /.env; patch /v1/rules/web-git '{"action":"block"}' | grep -q ok; is 403 shop.example.com /.git/config; done; patch /v1/rules/web-git '{"action":"watch"}' | grep -q ok; before=$(workers); patch /v1/rules/web-backups '{"action":"block"}' | grep -q ok; [ "$(workers)" = "$before" ]
api /v1/exceptions -H 'Content-Type: application/json' -d '{"rule":"web-env","site":"shop.example.com"}' | grep -q ok; is 200 shop.example.com /.env; is 403 team.example.com /.env
ok "clear attacks get 403 at the first request, also in disguise, and are still counted; single rules and websites can be left out"

close() { patch /v1/nginx/sites "{\"name\":\"$1\",\"private\":${2:-true}}"; }
close team.example.com | grep -q 'Nobody could open it'; close nothing.example.com | grep -q 'no such website'; api /v1/allowed -H 'Content-Type: application/json' -d '{"ip":"203.0.113.5","name":"me"}' >/dev/null
api /v1/allowed -H 'Content-Type: application/json' -d '{"ip":"203.0.113.6","name":"payments"}' >/dev/null; patch /v1/allowed/1 '{"private":true}' | grep -q ok; close team.example.com | grep -q '"ok":true'
is 403 team.example.com /; not grep -q LEAK /tmp/body; is 200 team.example.com / 203.0.113.5; is 200 team.example.com /go 203.0.113.5; is 403 team.example.com / 203.0.113.6; is 403 team.example.com /go; is 200 shop.example.com /; is 404 team.example.com /.well-known/acme-challenge/abc_-1; is 403 team.example.com /.well-known/acme-challenge/../../index.html; is 403 team.example.com /.well-known/acme-challenge/a/b
lazysec-worker allow 2001:db8:7::/64 home --private | grep -q 'may open private'; soon is 200 team.example.com / 2001:db8:7::99; is 403 team.example.com / 2001:db8:8::1; patch /v1/allowed/1 '{"private":false}' >/dev/null; is 403 team.example.com / 203.0.113.5; patch /v1/allowed/1 '{"private":true}' >/dev/null; is 200 team.example.com / 203.0.113.5
lazysec-worker sites >/tmp/out; grep -q '^private  team.example.com' /tmp/out; READ=$(lazysec-worker key add r --read | head -1); sleep 1.5; KEY=$READ patch /v1/nginx/sites '{"name":"team.example.com","private":false}' | grep -q 'may only read'; is 403 team.example.com /
ok "a private website opens only for chosen addresses, also through its own error page; certificates can still be renewed"

sleep 1; before=$(workers); cp /etc/nginx/sites-available/shop /tmp/shop; python3 - <<'Y'
p='/etc/nginx/sites-available/shop'; t=open(p).read().replace('    include /etc/nginx/lazysec/server.conf;\n',''); open(p,'w').write(t)
Y
soon grep -q '^    include /etc/nginx/lazysec/server.conf' /etc/nginx/sites-available/shop; soon state '"repairs":\[{'; cmp /tmp/shop /etc/nginx/sites-available/shop; sleep 1; [ "$(workers)" = "$before" ]; is 403 team.example.com /
soon eval "api /v1/changes | grep -q 'put its line back into the settings of team.example.com'"
sleep 1; systemctl stop lazysec-nginx.path; sed -i '/^    include .*lazysec\/server.conf;/d' /etc/nginx/sites-available/shop; systemctl reload nginx; soon is 200 team.example.com /; systemctl start lazysec-nginx.path; again; is 403 team.example.com /
ok "if the line disappears it comes back: at once before Nginx is reloaded, otherwise with a reload"

lazysec-worker sites new private | grep -q 'begin as private'; soon state '"fresh":true'; is 200 shop.example.com /; sleep 1; before=$(workers)
echo "server { listen 80; server_name new.example.com; root /var/www/html; $REAL }" >/etc/nginx/sites-enabled/new; soon grep -q lazysec/server.conf /etc/nginx/sites-enabled/new; soon state new.example.com; [ "$(workers)" = "$before" ]; systemctl reload nginx; soon is 403 new.example.com /; is 200 new.example.com / 203.0.113.5; is 200 shop.example.com /
close new.example.com false | grep -q ok; is 200 new.example.com /
ok "a new website is private from its first moment, and somebody's half-finished changes are never switched on by a check"

sum() { all | sha256sum; }; s=$(sum); mv /usr/sbin/nginx /usr/sbin/nginx.real
printf '#!/bin/bash\n[ "$*" != -t ] || { echo "nginx: [emerg] made up for the test" >&2; exit 1; }\nexec /usr/sbin/nginx.real "$@"\n' >/usr/sbin/nginx; chmod 755 /usr/sbin/nginx
close shop.example.com | grep -q 'everything is as it was: .*made up'; [ "$(sum)" = "$s" ]; is 200 shop.example.com /; is 403 team.example.com /; api /v1/nginx | grep -q '"state":"problem"'; mv /usr/sbin/nginx.real /usr/sbin/nginx
again; is 403 shop.example.com /; close shop.example.com false | grep -q ok; is 200 shop.example.com /
python3 -m http.server 8077 --bind 0.0.0.0 >/dev/null 2>&1 & taken=$!; sleep 1; s=$(sum); echo 'server { listen 8077; server_name taken.example.com; }' >/etc/nginx/conf.d/taken.conf; sleep 2; close shop.example.com >/tmp/out; grep -q 'did not take over its new settings' /tmp/out; is 200 shop.example.com /; is 403 team.example.com /; kill $taken; rm /etc/nginx/conf.d/taken.conf
again; is 403 shop.example.com /; close shop.example.com false >/dev/null; echo broken >/etc/nginx/conf.d/x.conf; close shop.example.com | grep -q 'finds a mistake'; is 200 shop.example.com /; rm /etc/nginx/conf.d/x.conf; close shop.example.com false | grep -q ok
ok "if Nginx refuses a change, quietly keeps its old settings, or was broken before, everything stays as it was, and the interface says why"

L=/var/lib/lazysec; systemctl stop lazysec-worker
wish() { ended; rm -rf $L/nginx-wishes.json; eval "$1"; rm -f $L/nginx-asked; again; }
H=$(sha256sum /etc/nginx/lazysec/*.conf); echo TOP-SECRET >/root/secret; chmod 600 /root/secret
for bad in 'echo "{}" >$L/nginx-wishes.json' 'ln -s /root/secret $L/nginx-wishes.json' 'mkfifo $L/nginx-wishes.json' 'mkdir $L/nginx-wishes.json' 'head -c 3000000 /dev/zero >$L/nginx-wishes.json' \
  'echo "{\"format\":1,\"number\":1,\"rules\":[],\"except\":[],\"sites\":{\"team.example.com\":\"public\"},\"fresh\":false,\"friends\":[\"0.0.0.0/0\"]}" >$L/nginx-wishes.json'; do
  wish "$bad"; [ "$(sha256sum /etc/nginx/lazysec/*.conf)" = "$H" ]; state '"state":"problem"'; not state TOP-SECRET; is 403 team.example.com /; done
wish 'echo "{\"format\":1,\"number\":1,\"rules\":[\"web-missing\",\"no-such\"],\"except\":[],\"sites\":{},\"fresh\":false,\"friends\":[]}" >$L/nginx-wishes.json'; state '"rules":\[\]'; is 403 team.example.com /; is 403 team.example.com / 203.0.113.5
rm -rf $L/nginx-wishes.json $L/lazysec.db*; systemctl start lazysec-worker; sleep 3; again; is 403 team.example.com /; api /v1/nginx | grep -q '"name":"team.example.com","names":\["team.example.com"\],"private":true'
not su -s /bin/bash lazysec -c 'touch /var/lib/lazysec-nginx/state.json /etc/nginx/x'; not su -s /bin/bash lazysec -c 'cat /etc/nginx/lazysec/http.conf'; [ -z "$(find /usr/local/lib/lazysec/addons /etc/nginx/lazysec ! -user root -o ! -type l -perm /022)" ]
ok "a worker that was taken over, or lost its memory, cannot write into Nginx or make a private website public by leaving it out"

# Somebody deletes a website again and again while the add-on looks at it.
ended; for i in $(seq 0 14); do echo 'server { listen 80; server_name gone.example.com; }' >/etc/nginx/conf.d/gone.conf; systemctl start --no-block lazysec-nginx; sleep "0.$(printf %02d $((i * 2 + 2)))"; rm /etc/nginx/conf.d/gone.conf; ended; [ ! -e /etc/nginx/conf.d/gone.conf ]; state '"state":"ok"'; systemctl reset-failed lazysec-nginx.service lazysec-nginx.path; done; again; not state '"name":"gone.example.com"'
ok "a website that is deleted while the add-on works never comes back, and is no problem"

systemctl stop lazysec-worker; is 403 team.example.com /; systemctl restart nginx; soon is 403 team.example.com /; systemctl start lazysec-worker; soon is 403 shop.example.com /.env
N="/packages/next/$P"; release 9.0.1 "$N" '25 hours' no; not timer; runs "$HAVE"; grep -q 'has no lazysec-addon-nginx' /var/lib/lazysec-update/state.json; is 403 team.example.com /
tar -C /srv/pack -xzf "/packages/next/lazysec-addon-nginx-linux-$ARCH.tar.gz"; cp /srv/pack/lazysec-addon-nginx/lazysec-addon-nginx /srv/real; printf '#!/bin/sh\n[ "$1" = version ] && echo 9.0.1 && exit 0\nexit 1\n' >/srv/pack/lazysec-addon-nginx/lazysec-addon-nginx; tar -C /srv/pack -czf /srv/bad-addon.tar.gz lazysec-addon-nginx
ADDON=/srv/bad-addon.tar.gz release 9.0.1 "$N" '25 hours' no; timer; runs 9.0.1; [ "$(readlink /usr/local/lib/lazysec/addons/nginx/current)" = "$HAVE" ]; is 403 team.example.com /; is 403 shop.example.com /.env; again; state '"state":"ok"'
ADDON="/packages/next/lazysec-addon-nginx-linux-$ARCH.tar.gz" release 9.0.1 "$N" '25 hours' no; timer; [ "$(readlink /usr/local/lib/lazysec/addons/nginx/current)" = 9.0.1 ]; state '"version":"9.0.1"'; is 403 team.example.com /; is 200 shop.example.com /; sleep 1; api /v1/addons | grep -q '"version":"9.0.1"'
ok "it is updated together with the worker, comes back if the new one does not work, and private websites stay private all the time"

not lazysec-worker addon remove nginx </dev/null; is 403 team.example.com /; chown deploy /etc/nginx/sites-available/shop; not lazysec-worker addon remove nginx --yes; is 403 team.example.com /; chown root /etc/nginx/sites-available/shop; rm /etc/nginx/sites-enabled/new
lazysec-worker addon remove nginx --yes >/tmp/out; grep -q 'open to everybody' /tmp/out; grep -q '  team.example.com' /tmp/out; same; soon is 200 team.example.com /; not systemctl cat lazysec-nginx.path; [ ! -e /usr/local/lib/lazysec/addons/nginx ]; [ ! -e /var/lib/lazysec-nginx ]; [ ! -e $L/nginx-wishes.json ]; api /v1/nginx | grep -q '"state":"off"'
# Removing it just when it is at work: its watcher must not put anything back.
for i in 02 06 10 14 18 25; do lazysec-worker addon add nginx --yes >/tmp/out; systemctl start --no-block lazysec-nginx; sleep 0.$i; lazysec-worker addon remove nginx --yes >/tmp/out; sleep .7; not grep -rq /etc/nginx/lazysec /etc/nginx; nginx -t 2>/dev/null; not systemctl is-active lazysec-nginx.path; done
lazysec-worker addon add nginx --yes >/tmp/out; is 200 team.example.com /; is 403 shop.example.com /.env; lazysec-worker remove --yes >/tmp/out; not grep -rq lazysec /etc/nginx; nginx -t 2>/dev/null; is 200 shop.example.com /; is 200 shop.example.com /.env; not systemctl cat lazysec-nginx.timer
ok "removing it says what opens, and gives back every file to the letter; added again, no website is private"

#!/bin/bash
# Runs inside the disposable container: new modules without a new worker.
. /src/tests/system/release-page.sh

release "$HAVE" "/packages/$P" '25 hours' no; install_it --yes; runs "$HAVE"; KEY=$(lazysec-worker key add modules --write | grep -o 'lzs_[A-Za-z0-9_-]*' | head -1)
# Modules on their own. /srv/mod is the package of this worker, with one change.
mkdir -p $W/modules /srv/mod; cp -r /usr/local/lib/lazysec/$HAVE/modules /srv/mod/lazysec-modules
modules() { # VERSION AGE [KEY] [PURPOSE] [NEEDS]
  printf 'version = "%s"\nneeds_worker = "%s"\n' "$1" "${5:-0.5}" >/srv/mod/lazysec-modules/package/package.toml; tar -C /srv/mod -czf $W/modules/lazysec-modules.tar.gz lazysec-modules
  printf 'lazysec-modules 1\nversion %s\ndate %s\nurgent no\n%s  lazysec-modules.tar.gz\n' "$1" "$(ago "$2")" "$(sha256sum <$W/modules/lazysec-modules.tar.gz | cut -d' ' -f1)" >$W/modules/modules.txt
  rm -f $W/modules/modules.txt.sig; ssh-keygen -q -Y sign -f "/srv/${3:-key}" -n "${4:-lazysec-modules}" $W/modules/modules.txt 2>/dev/null
}
mv $W/modules /srv/hidden; timer; state 'None were released on their own'; mv /srv/hidden $W/modules
lazysec-worker update --auto on >/dev/null; R=/srv/mod/lazysec-modules/nginx/rules.toml; cp $R /srv/rules; text() { api /v1/rules | grep -q "$1"; }
sed -i 's/Looks for admin tools/Looks for ADMIN tools/' $R
modules 50.0.0 '25 hours' other; not timer; state 'signature is not valid'; modules 50.0.0 '25 hours' key lazysec-release; not timer; modules 50.0.0 '23 hours'; timer; state 'Modules 50.0.0 are available'
modules 50.0.0 '25 hours' key lazysec-modules 99.0; timer; state 'need a newer worker first'; modules 50.0.0 '25 hours'; echo x >>$W/modules/lazysec-modules.tar.gz; not timer; state 'damaged or was changed'; sleep 1; not text ADMIN
echo 'nonsense = 1' >>$R; modules 50.0.1 '25 hours'; not timer; state 'have a problem'; : >/srv/requests; timer; not grep -q modules.tar.gz /srv/requests; cp /srv/rules $R
ok "modules are refused with a wrong key, another purpose, a mistake, or if they need a newer worker"
sed -i 's/Looks for admin tools/Looks for ADMIN tools/' $R; modules 50.0.2 '25 hours'; lazysec-worker module off nginx >/dev/null; timer; runs $HAVE; state 'Modules updated from'; sleep 1; not text ADMIN; lazysec-worker module on nginx >/dev/null; sleep 2; text ADMIN
[ "$(readlink /usr/local/lib/lazysec/modules-current)" = modules-50.0.2 ]; modules 1.0.0 '25 hours'; timer; text ADMIN
ok "a day after they came out, new modules are used without a new worker; what was switched off stays off"
mkdir -p /etc/systemd/system/lazysec-worker.service.d; printf '[Service]\nExecStartPre=/bin/sh -c "! readlink /usr/local/lib/lazysec/modules-current | grep -q 50.0.3"\n' >/etc/systemd/system/lazysec-worker.service.d/test.conf; systemctl daemon-reload
sed -i 's/ADMIN tools/OTHER tools/' $R; modules 50.0.3 '25 hours'; not timer; state 'does not run with modules 50.0.3'; sleep 2; runs "$HAVE"; text ADMIN; not ls -d /usr/local/lib/lazysec/modules-50.0.3
: >/srv/requests; timer; not grep -q modules.tar.gz /srv/requests
ok "modules the worker does not run with are undone, and not tried again by themselves"

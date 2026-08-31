#!/usr/bin/env bash
set -euo pipefail
command -v apache2 >/dev/null
command -v htpasswd >/dev/null
command -v curl >/dev/null
workdir="$(mktemp -d)"
pid=""
cleanup(){ if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf -- "$workdir"; }
trap cleanup EXIT
mkdir -p "$workdir/data/alice/joplin" "$workdir/data/alice/infuse" "$workdir/locks"
touch "$workdir/users.htpasswd"
printf 'phone-password\n' | htpasswd -i -B -C 4 "$workdir/users.htpasswd" alice.joplin.phone >/dev/null
printf 'laptop-password\n' | htpasswd -i -B -C 4 "$workdir/users.htpasswd" alice.joplin.laptop >/dev/null
printf 'infuse-password\n' | htpasswd -i -B -C 4 "$workdir/users.htpasswd" alice.infuse.phone >/dev/null
printf 'davadmin.alice.joplin: alice.joplin.phone\ndavadmin.alice.infuse: alice.infuse.phone\n' > "$workdir/apps.groups"
cat > "$workdir/httpd.conf" <<CONF
ServerRoot "$workdir"
ServerName 127.0.0.1
Listen 127.0.0.1:18766
PidFile "$workdir/httpd.pid"
ErrorLog "$workdir/error.log"
LogLevel warn
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authn_core_module /usr/lib/apache2/modules/mod_authn_core.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule auth_basic_module /usr/lib/apache2/modules/mod_auth_basic.so
LoadModule authn_file_module /usr/lib/apache2/modules/mod_authn_file.so
LoadModule authz_user_module /usr/lib/apache2/modules/mod_authz_user.so
LoadModule authz_groupfile_module /usr/lib/apache2/modules/mod_authz_groupfile.so
LoadModule alias_module /usr/lib/apache2/modules/mod_alias.so
LoadModule dav_module /usr/lib/apache2/modules/mod_dav.so
LoadModule dav_fs_module /usr/lib/apache2/modules/mod_dav_fs.so
DavLockDB "$workdir/locks/DavLock"
Alias /dav "$workdir/data"
<Directory "$workdir/data">
    DAV On
    Options -Indexes
    AuthType Basic
    AuthName "WebDAV"
    AuthBasicProvider file
    AuthUserFile "$workdir/users.htpasswd"
    AuthGroupFile "$workdir/apps.groups"
    Require all denied
</Directory>
<LocationMatch "^/dav/(?<DAV_USER>[a-z0-9]+(?:-[a-z0-9]+)*)/(?<DAV_APP>[a-z0-9]+(?:-[a-z0-9]+)*)(?:/|$)">
    AuthType Basic
    AuthName "WebDAV"
    AuthBasicProvider file
    AuthUserFile "$workdir/users.htpasswd"
    AuthGroupFile "$workdir/apps.groups"
    Require group "davadmin.%{env:MATCH_DAV_USER}.%{env:MATCH_DAV_APP}"
</LocationMatch>
CONF
apache2 -f "$workdir/httpd.conf" -DFOREGROUND &
pid=$!
for _ in $(seq 1 50); do
  code="$(curl -sS -o /dev/null -w '%{http_code}' -u alice.joplin.phone:phone-password -X PROPFIND -H 'Depth: 0' http://127.0.0.1:18766/dav/alice/joplin/ || true)"
  [[ "$code" != "000" ]] && break
  sleep .1
done
[[ "$code" == "207" ]]
cross="$(curl -sS -o /dev/null -w '%{http_code}' -u alice.joplin.phone:phone-password -X PROPFIND -H 'Depth: 0' http://127.0.0.1:18766/dav/alice/infuse/)"
[[ "$cross" == "401" || "$cross" == "403" ]]
root="$(curl -sS -o /dev/null -w '%{http_code}' -u alice.joplin.phone:phone-password -X PROPFIND -H 'Depth: 0' http://127.0.0.1:18766/dav/)"
[[ "$root" == "401" || "$root" == "403" ]]
printf 'davadmin.alice.joplin: alice.joplin.phone alice.joplin.laptop\ndavadmin.alice.infuse: alice.infuse.phone\n' > "$workdir/apps.groups"
added="$(curl -sS -o /dev/null -w '%{http_code}' -u alice.joplin.laptop:laptop-password -X PROPFIND -H 'Depth: 0' http://127.0.0.1:18766/dav/alice/joplin/)"
[[ "$added" == "207" ]]
printf 'davadmin.alice.infuse: alice.infuse.phone\n' > "$workdir/apps.groups"
revoked="$(curl -sS -o /dev/null -w '%{http_code}' -u alice.joplin.phone:phone-password -X PROPFIND -H 'Depth: 0' http://127.0.0.1:18766/dav/alice/joplin/)"
[[ "$revoked" == "401" || "$revoked" == "403" ]]
echo "Apache application authorization smoke test passed"

#!/usr/bin/env bash
set -euo pipefail

binary="${1:-target/release/davadmin}"
if [[ ! -x "$binary" ]]; then
  echo "DavAdmin binary is not executable: $binary" >&2
  exit 1
fi
command -v htpasswd >/dev/null
command -v curl >/dev/null

workdir="$(mktemp -d)"
pid=""
cleanup() {
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf -- "$workdir"
}
trap cleanup EXIT

touch "$workdir/users.htpasswd" "$workdir/apps.groups" "$workdir/metadata.json"
mkdir -p "$workdir/data" "$workdir/apache2/sites-enabled"
cat >"$workdir/apache2/sites-enabled/webdav.conf" <<CONF
AuthUserFile "$workdir/users.htpasswd"
AuthGroupFile "$workdir/apps.groups"
<LocationMatch "^/dav/">
    Require group davadmin.smoke
</LocationMatch>
CONF
printf '{"schemaVersion":2,"users":[]}\n' >"$workdir/metadata.json"
printf 'smoke-password\n' | htpasswd -c -i -B -C 12 "$workdir/admin.htpasswd" smoke >/dev/null
head -c 48 /dev/urandom >"$workdir/session.key"
chmod 600 "$workdir/session.key" "$workdir/admin.htpasswd" "$workdir/metadata.json"
chmod 640 "$workdir/users.htpasswd" "$workdir/apps.groups"
expected_group=""
if [[ "$(id -u)" -eq 0 ]]; then
  for candidate in www-data nogroup nobody; do
    if getent group "$candidate" >/dev/null 2>&1; then
      expected_group="$candidate"
      break
    fi
  done
  if [[ -n "$expected_group" ]]; then
    chgrp "$expected_group" "$workdir/users.htpasswd" "$workdir/apps.groups"
  fi
fi

DAVADMIN_LISTEN=127.0.0.1:18765 \
DAVADMIN_BASE_PATH=/dav-admin \
DAVADMIN_DAV_BASE_URL=/dav \
DAVADMIN_USERS_FILE="$workdir/users.htpasswd" \
DAVADMIN_GROUPS_FILE="$workdir/apps.groups" \
DAVADMIN_ADMIN_FILE="$workdir/admin.htpasswd" \
DAVADMIN_METADATA_FILE="$workdir/metadata.json" \
DAVADMIN_DATA_ROOT="$workdir/data" \
DAVADMIN_HTPASSWD="$(command -v htpasswd)" \
DAVADMIN_APACHE_CONFIG_DIR="$workdir/apache2" \
DAVADMIN_SESSION_KEY_FILE="$workdir/session.key" \
DAVADMIN_PRODUCTION=false \
"$binary" >"$workdir/davadmin.log" 2>&1 &
pid=$!

for _ in $(seq 1 50); do
  if curl --fail --silent http://127.0.0.1:18765/dav-admin/ | grep -q 'DavAdmin'; then
    break
  fi
  sleep 0.1
done

curl --fail --silent http://127.0.0.1:18765/dav-admin/ | grep -q 'WebDAV 凭据管理'
curl --silent --output /dev/null --write-out '%{http_code}' \
  http://127.0.0.1:18765/dav-admin/api/v1/users | grep -q '^401$'

csrf="$(curl --fail --silent -c "$workdir/cookies.txt" \
  -H 'Content-Type: application/json' \
  -d '{"username":"smoke","password":"smoke-password"}' \
  http://127.0.0.1:18765/dav-admin/api/v1/login | sed -n 's/.*"csrfToken":"\([^"]*\)".*/\1/p')"
[[ -n "$csrf" ]]

curl --fail --silent -b "$workdir/cookies.txt" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $csrf" \
  -d '{"id":"alice","displayName":"Alice"}' \
  http://127.0.0.1:18765/dav-admin/api/v1/users >/dev/null
curl --fail --silent -b "$workdir/cookies.txt" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $csrf" \
  -d '{"id":"phone","displayName":"Phone"}' \
  http://127.0.0.1:18765/dav-admin/api/v1/users/alice/devices >/dev/null
curl --fail --silent -b "$workdir/cookies.txt" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $csrf" \
  -d '{"id":"joplin","displayName":"Joplin","deviceIds":["phone"]}' \
  http://127.0.0.1:18765/dav-admin/api/v1/users/alice/applications >/dev/null

[[ "$(stat -c '%a' "$workdir/users.htpasswd")" == "640" ]]
[[ "$(stat -c '%a' "$workdir/apps.groups")" == "640" ]]
[[ "$(stat -c '%a' "$workdir/metadata.json")" == "600" ]]
if [[ -n "$expected_group" ]]; then
  [[ "$(stat -c '%G' "$workdir/users.htpasswd")" == "$expected_group" ]]
  [[ "$(stat -c '%G' "$workdir/apps.groups")" == "$expected_group" ]]
fi

! grep -q 'Apache configuration consistency check failed' "$workdir/davadmin.log"
echo "DavAdmin deployment smoke test passed"

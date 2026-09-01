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
chmod 600 "$workdir/session.key" "$workdir/admin.htpasswd" "$workdir/metadata.json" "$workdir/apps.groups"
chmod 640 "$workdir/users.htpasswd"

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
! grep -q 'Apache configuration consistency check failed' "$workdir/davadmin.log"
echo "DavAdmin deployment smoke test passed"

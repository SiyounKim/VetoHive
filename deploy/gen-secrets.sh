#!/bin/sh
# Generate the secrets the Compose stack reads, one file each, into deploy/secrets/ (git-ignored).
#
# A file that already exists is kept: running this again never rotates a password the database
# was initialised with. To start over, delete deploy/secrets/ together with the database volume
# (docker compose down -v).
#
# The directory is 0700, so other users of this machine cannot open the files. The files
# themselves are 0644: Compose bind-mounts each one into the containers that list it, unchanged,
# and those containers run as their own unprivileged users. Each container gets only the
# secrets its service lists.
set -eu

cd "$(dirname "$0")"
dir=secrets
mkdir -p "$dir"
chmod 700 "$dir"

hex() { od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'; }
b64() { head -c "$1" /dev/urandom | base64 | tr -d '\n'; }
sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 | cut -d' ' -f1
  else openssl dgst -sha256 -r | cut -d' ' -f1
  fi
}

key_ring() { printf '1:%s' "$(b64 32)"; }

# secret NAME COMMAND...: print the secret, creating it from COMMAND's output if absent.
secret() {
  file="$dir/$1"
  shift
  if [ ! -s "$file" ]; then
    value="$("$@")"
    [ -n "$value" ] || { echo "could not generate $file" >&2; exit 1; }
    (umask 022 && printf '%s\n' "$value" > "$file.tmp") && mv "$file.tmp" "$file"
    echo "created $file" >&2
  fi
  cat "$file"
}

valkey_acl() {
  # The default (unauthenticated) user may only PING, for the health check. Honeybee's user is
  # limited to the rate limiter's keys and the commands its Lua script needs. Only the password's
  # SHA-256 is stored here; the plaintext is in redis_url.
  printf 'user default on nopass resetchannels -@all +ping\n'
  printf 'user honeybee on #%s resetchannels ~hb:* -@all +ping +select +evalsha +script|load +time +hmget +hset +pexpire\n' \
    "$(printf '%s' "$1" | sha256)"
}

# Database: superuser (used only while initialising), schema owner (migrations) and runtime role.
secret postgres_password hex 24 >/dev/null
owner_pw="$(secret db_owner_password hex 24)"
app_pw="$(secret db_app_password hex 24)"
secret database_owner_url printf 'postgresql+asyncpg://honeybee_owner:%s@postgres:5432/honeybee' "$owner_pw" >/dev/null
secret database_url printf 'postgresql+asyncpg://honeybee_app:%s@postgres:5432/honeybee' "$app_pw" >/dev/null

# Valkey (rate limiting).
valkey_pw="$(secret valkey_password hex 24)"
secret valkey_users.acl valkey_acl "$valkey_pw" >/dev/null
secret redis_url printf 'redis://honeybee:%s@valkey:6379/0' "$valkey_pw" >/dev/null

# Application keys (honeybee gen-secrets prints the same kinds of values).
secret api_key_pepper hex 32 >/dev/null
secret audit_hmac_key hex 32 >/dev/null
secret honeytoken_hmac_key hex 32 >/dev/null
secret encryption_keys key_ring >/dev/null  # "version:base64(32 bytes)"
secret receipt_signing_key b64 32 >/dev/null  # raw Ed25519 private key: any 32 random bytes
secret metrics_token hex 24 >/dev/null

# The first tenant administrator's password (honeybee create-tenant --admin-password-file).
secret tenant_admin_password hex 16 >/dev/null

# Observability profile: Grafana's admin password.
secret grafana_admin_password hex 16 >/dev/null

# Demo overlay: the synthetic services' credential (held by the gateway) and operator token.
secret demo_service_token hex 24 >/dev/null
secret demo_operator_token hex 24 >/dev/null

# TLS for the agents and resources paths (docs/deployment.md, "TLS"). A private CA signs one
# certificate per server and is then thrown away: its key exists only in a temporary directory
# while this script runs, so nothing can issue further certificates under it, and its name
# constraints limit what it vouches for to these Compose service names and loopback. Everything
# is issued again, together, when a file is missing or a certificate expires within 30 days:
# rerun this script, then recreate the containers (docker compose up -d --force-recreate).
TLS_FILES="tls_ca.crt gateway_tls.crt gateway_tls.key demo_services_tls.crt demo_services_tls.key"
TLS_DAYS=397

tls_present() {
  for f in $TLS_FILES; do [ -s "$dir/$f" ] || return 1; done
}

tls_current() {
  tls_present || return 1
  for f in tls_ca.crt gateway_tls.crt demo_services_tls.crt; do
    openssl x509 -checkend 2592000 -noout -in "$dir/$f" >/dev/null 2>&1 || return 1
  done
}

# tls_leaf NAME HOST: a server certificate for HOST (and localhost, 127.0.0.1 for health checks).
tls_leaf() {
  cat > "$tmp/$1.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = $2
[ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:$2, DNS:localhost, IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
  openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/$1.key"
  openssl req -new -sha256 -key "$tmp/$1.key" -config "$tmp/$1.cnf" -out "$tmp/$1.csr"
  openssl x509 -req -sha256 -days "$TLS_DAYS" -in "$tmp/$1.csr" -CA "$tmp/tls_ca.crt" -CAkey "$tmp/ca.key" \
    -set_serial "0x$(hex 16)" -extfile "$tmp/$1.cnf" -extensions ext -out "$tmp/$1.crt" 2>/dev/null
}

tls_issue() {
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  cat > "$tmp/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = Honeybee Compose deployment CA
[ext]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical, permitted;DNS:api-gateway, permitted;DNS:demo-services, permitted;DNS:localhost, permitted;IP:127.0.0.1/255.255.255.255
EOF
  openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/ca.key"
  openssl req -x509 -new -sha256 -days $((TLS_DAYS + 1)) -key "$tmp/ca.key" -config "$tmp/ca.cnf" \
    -extensions ext -set_serial "0x$(hex 16)" -out "$tmp/tls_ca.crt"
  tls_leaf gateway_tls api-gateway
  tls_leaf demo_services_tls demo-services
  for f in $TLS_FILES; do
    chmod 644 "$tmp/$f"  # readable by the containers' own users, as the other files here
    mv "$tmp/$f" "$dir/$f"
  done
  rm -rf "$tmp"
  echo "created TLS certificates in $dir, valid for $TLS_DAYS days" >&2
}

if ! command -v openssl >/dev/null 2>&1; then
  tls_present || { echo "openssl is needed to create the TLS certificates" >&2; exit 1; }
  echo "openssl not found: not checking when the TLS certificates expire" >&2
elif ! tls_current; then
  tls_issue
fi

echo "secrets ready in $(pwd)/$dir"

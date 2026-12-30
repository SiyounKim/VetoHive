#!/bin/sh
# Generate the secrets the Compose stack reads, one file each, into deploy/secrets/ (git-ignored).
#
# A file that already exists is kept: running this again never rotates a password the database
# was initialised with. To start over, delete deploy/secrets/ together with the database volume
# (docker compose down -v).
#
#   gen-secrets.sh --new-audit-key    also adds a version to the audit key, beside those that are there. That
#                                     alone changes nothing: docs/recovery.md, "Changing the audit key".
#
# The directory is 0700, so other users of this machine cannot open the files. The files
# themselves are 0644: Compose bind-mounts each one into the containers that list it, unchanged,
# and those containers run as their own unprivileged users. Each container gets only the
# secrets its service lists.
set -eu

new_audit_key=no
case "${1:-}" in
  "") ;;
  --new-audit-key) new_audit_key=yes ;;
  *) echo "usage: gen-secrets.sh [--new-audit-key]" >&2; exit 2 ;;
esac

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

# Database: superuser (used only while initialising), schema owner (migrations), runtime role, and the role
# that makes backups (backup/setup.sh creates it).
secret postgres_password hex 24 >/dev/null
secret db_backup_password hex 24 >/dev/null
owner_pw="$(secret db_owner_password hex 24)"
app_pw="$(secret db_app_password hex 24)"
secret database_owner_url printf 'postgresql+asyncpg://honeybee_owner:%s@postgres:5432/honeybee' "$owner_pw" >/dev/null
secret database_url printf 'postgresql+asyncpg://honeybee_app:%s@postgres:5432/honeybee' "$app_pw" >/dev/null

# Valkey (rate limiting).
valkey_pw="$(secret valkey_password hex 24)"
secret valkey_users.acl valkey_acl "$valkey_pw" >/dev/null
secret redis_url printf 'rediss://honeybee:%s@valkey:6379/0' "$valkey_pw" >/dev/null
# A file from before Valkey took encrypted connections only: the same address, now with TLS.
case "$(cat "$dir/redis_url")" in
  redis://*@valkey:6379/0)
    sed 's|^redis://|rediss://|' "$dir/redis_url" > "$dir/redis_url.tmp"
    mv "$dir/redis_url.tmp" "$dir/redis_url"
    echo "changed $dir/redis_url to rediss://" >&2 ;;
esac

# Application keys (honeybee gen-secrets prints the same kinds of values).
secret api_key_pepper hex 32 >/dev/null
secret audit_hmac_key hex 32 >/dev/null
if [ "$new_audit_key" = yes ]; then
  file="$dir/audit_hmac_key"
  ring="$(cat "$file")"
  printf '%s' "$ring" | grep -Eq '^[1-9][0-9]*:' || ring="1:$ring"  # one key alone is version 1
  version=$(($(printf '%s\n' "$ring" | tr ',' '\n' | cut -d: -f1 | sort -n | tail -n 1) + 1))
  (umask 022 && printf '%s,%s:%s\n' "$ring" "$version" "$(hex 32)" > "$file.tmp") && mv "$file.tmp" "$file"
  echo "added version $version to $file" >&2
fi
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

# The demo's finance signs what it authorizes (docs/financial-authority.md). The private key is for
# demo-finance alone. Whoever sets up the gateway enters the public one there.
finance="$dir/demo_finance_key.pem"
if [ ! -s "$finance" ] || [ ! -s "$finance.pub" ]; then
  command -v openssl >/dev/null 2>&1 || { echo "openssl is needed to create $finance" >&2; exit 1; }
  openssl ecparam -name prime256v1 -genkey -noout -out "$finance.tmp"
  openssl ec -in "$finance.tmp" -pubout -out "$finance.pub.tmp" 2>/dev/null
  chmod 644 "$finance.tmp" "$finance.pub.tmp"  # readable by the containers' own users, as the other files
  mv "$finance.tmp" "$finance"
  mv "$finance.pub.tmp" "$finance.pub"
  echo "created $finance and $finance.pub" >&2
fi

# TLS (docs/deployment.md, "TLS"). Two private CAs, each for its own networks: agents and resources trust
# tls_ca.crt, and only Honeybee's own processes trust data_ca.crt, which vouches for the database and
# Valkey. Two more are for the demo: one vouches for the client certificate of an agent (for your agents' use
# your own, "Agent identity" there), one for the finance system, so that an installation which gets that with
# an update keeps the certificates it has. A CA signs what is named below and is then thrown away: its key exists only in a
# temporary directory while this script runs, so nothing can issue further certificates under it, and its
# name constraints limit what it vouches for to these Compose service names and loopback. What belongs to
# one CA is issued again, together, when a file is missing or a certificate expires within 30 days: rerun
# this script, then recreate the containers (docker compose up -d --force-recreate).
TLS_DAYS=397

# tls_group CA NAME LEAF=HOST...: CA.crt, and LEAF.crt and LEAF.key for each server HOST, or for each
# client if HOST is a name like uri:spiffe://example.com/agents/one.
tls_group() {
  ca=$1 ca_name=$2
  shift 2
  files="$ca.crt"
  for server in "$@"; do files="$files ${server%%=*}.crt ${server%%=*}.key"; done
  if ! command -v openssl >/dev/null 2>&1; then
    tls_present || { echo "openssl is needed to create the TLS certificates" >&2; exit 1; }
    echo "openssl not found: not checking when the certificates of $ca expire" >&2
  elif ! tls_current; then
    tls_issue "$@"
  fi
}

tls_present() {
  for f in $files; do [ -s "$dir/$f" ] || return 1; done
}

tls_current() {
  tls_present || return 1
  for f in $files; do
    case "$f" in *.crt) openssl x509 -checkend 2592000 -noout -in "$dir/$f" >/dev/null 2>&1 || return 1 ;; esac
  done
}

# tls_leaf NAME HOST: a server certificate for HOST (and localhost, 127.0.0.1 for health checks), or a
# client certificate for uri:...
tls_leaf() {
  case "$2" in
    uri:*) cn=${2##*/} purpose=clientAuth names="URI:${2#uri:}" ;;
    *) cn=$2 purpose=serverAuth names="DNS:$2, DNS:localhost, IP:127.0.0.1" ;;
  esac
  cat > "$tmp/$1.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = $cn
[ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = $purpose
subjectAltName = $names
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
  openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/$1.key"
  openssl req -new -sha256 -key "$tmp/$1.key" -config "$tmp/$1.cnf" -out "$tmp/$1.csr"
  openssl x509 -req -sha256 -days "$TLS_DAYS" -in "$tmp/$1.csr" -CA "$tmp/$ca.crt" -CAkey "$tmp/ca.key" \
    -set_serial "0x$(hex 16)" -extfile "$tmp/$1.cnf" -extensions ext -out "$tmp/$1.crt" 2>/dev/null
}

tls_issue() {
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  permitted="permitted;DNS:localhost, permitted;IP:127.0.0.1/255.255.255.255"
  for server in "$@"; do
    host=${server#*=}
    case "$host" in
      uri:*) host=${host#*://} && permitted="permitted;URI:${host%%/*}, $permitted" ;;
      *) permitted="permitted;DNS:$host, $permitted" ;;
    esac
  done
  cat > "$tmp/ca.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = $ca_name
[ext]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical, $permitted
EOF
  openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/ca.key"
  openssl req -x509 -new -sha256 -days $((TLS_DAYS + 1)) -key "$tmp/ca.key" -config "$tmp/ca.cnf" \
    -extensions ext -set_serial "0x$(hex 16)" -out "$tmp/$ca.crt"
  for server in "$@"; do tls_leaf "${server%%=*}" "${server#*=}"; done
  for f in $files; do
    chmod 644 "$tmp/$f"  # readable by the containers' own users, as the other files here
    mv "$tmp/$f" "$dir/$f"
  done
  rm -rf "$tmp"
  echo "created $dir/$ca.crt and the certificates it signed, valid for $TLS_DAYS days" >&2
}

tls_group tls_ca "Honeybee Compose deployment CA" gateway_tls=api-gateway demo_services_tls=demo-services
tls_group data_ca "Honeybee Compose data CA" postgres_tls=postgres valkey_tls=valkey
tls_group demo_agents_ca "Honeybee demo agents CA" \
  demo_agent_tls=uri:spiffe://acme-retail.example/agents/support-bot
tls_group demo_finance_ca "Honeybee demo finance CA" demo_finance_tls=demo-finance
# Those that a client needs who talks to the demo's services and to its finance.
cat "$dir/tls_ca.crt" "$dir/demo_finance_ca.crt" > "$dir/demo_cas.crt.tmp"
if cmp -s "$dir/demo_cas.crt.tmp" "$dir/demo_cas.crt"; then
  rm "$dir/demo_cas.crt.tmp"
else
  chmod 644 "$dir/demo_cas.crt.tmp"
  mv "$dir/demo_cas.crt.tmp" "$dir/demo_cas.crt"
fi

echo "secrets ready in $(pwd)/$dir"

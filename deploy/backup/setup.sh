#!/usr/bin/env bash
# Sets up encrypted backups of this Compose deployment. docs/recovery.md. Once, while it runs
# (docker compose up -d --wait); running it again keeps what is there. It
#
#   * makes the keys: the server's go to secrets/, and the recovery key, without which nobody reads a backup,
#     to a file in the directory you call this from. Take that off this machine and keep it safe;
#   * creates the database role that makes the backups, and the directory they go to;
#   * writes an encrypted copy of secrets/ next to the recovery key: the application's keys are in no backup of
#     the database, and without them most of a restored one is of no use. "setup.sh --secrets" writes only
#     that copy, for when secrets/ has changed.
#
# "setup.sh --directory" only prepares the directory, which restore.sh wants on a new machine.
#
# To use a GnuPG key of your own (on a smart card, say), put its public part into secrets/backup_recipient.asc
# first. You then get backup_signer.asc instead of a recovery key: keep it with your private key.
set -euo pipefail

here=$(pwd)
cd "$(dirname "$0")/.."
export COMPOSE_FILE=${COMPOSE_FILE:-compose.yaml:compose.backup.yaml}

die() { echo "setup.sh: $*" >&2; exit 1; }
tools() { docker compose run --rm -T --no-deps --user "$(id -u):$(id -g)" "$@"; }
psql_superuser() { docker compose exec -T postgres psql -X -q -U postgres -v ON_ERROR_STOP=1 "$@"; }

services=$(docker compose --profile backup-tools config --services)
case $'\n'"$services"$'\n' in
  *$'\n'backup-tools$'\n'*) ;;
  *) die "COMPOSE_FILE has to name compose.backup.yaml as well: $COMPOSE_FILE" ;;
esac
case "$*" in '' | --secrets | --directory) ;; *) die "usage: setup.sh [--secrets | --directory]" ;; esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

copy_secrets() {
  local copy
  copy=$here/honeybee-secrets-$(date -u +%Y%m%dT%H%M%SZ).tar.gpg
  tar -c secrets | tools -v "$PWD/secrets:/keys:ro" backup-tools \
    encrypt /keys/backup_recipient.asc /keys/backup_signing_key.asc > "$work/secrets.tar.gpg"
  mv "$work/secrets.tar.gpg" "$copy"
  echo "written: $copy (secrets/, encrypted; keep it with the recovery key, apart from the backups)"
}

# Where the backups go belongs to the user of the service, who may do nothing else on this machine.
prepare_directory() {
  local dir=${HONEYBEE_BACKUP_DIR:-./backups}
  mkdir -p "$dir"
  docker compose run --rm -T --no-deps --user 0:0 --cap-add CHOWN --entrypoint chown \
    -v "$(cd "$dir" && pwd):/backups" backup-tools 999:999 /backups
  echo "ready: the directory $dir"
}

case "${1:-}" in
  --secrets)
    [ -s secrets/backup_signing_key.asc ] || die "there are no keys yet: run it without --secrets first"
    copy_secrets
    exit
    ;;
  --directory)
    prepare_directory
    exit
    ;;
esac

./gen-secrets.sh >/dev/null  # the role's password, in a deployment from before there were backups

if [ ! -s secrets/backup_signing_key.asc ]; then
  recovery=$here/honeybee-recovery-key.asc
  [ ! -e "$recovery" ] || die "$recovery is there already, and secrets/backup_signing_key.asc is not: move one of them"
  tools -v "$work:/keys" backup-tools new-keys /keys
  if [ -s secrets/backup_recipient.asc ]; then
    cp "$work/backup_signer.asc" "$here/backup_signer.asc"
    echo "written: $here/backup_signer.asc (keep it with your private key: it says who signs the backups)"
  else
    install -m 600 "$work/recovery_key.asc" "$recovery"
    install -m 644 "$work/backup_recipient.asc" secrets/backup_recipient.asc
    echo "written: $recovery (the only key that reads the backups: take it off this machine, and keep it safe)"
  fi
  install -m 644 "$work/backup_signer.asc" secrets/backup_signer.asc
  install -m 644 "$work/backup_signing_key.asc" secrets/backup_signing_key.asc
fi

# The password goes in by standard input: a command line can be read by everybody on the machine.
{ printf '\\set password %s\n' "$(cat secrets/db_backup_password)"; cat backup/role.sql; } |
  psql_superuser -d honeybee
echo "ready: the database role honeybee_backup"

prepare_directory
copy_secrets
echo "next: docker compose up -d --wait backup"

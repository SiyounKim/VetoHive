#!/usr/bin/env bash
# Restores a backup into this Compose deployment. docs/recovery.md says what to do around it.
#
#   backup/restore.sh --key RECOVERY_KEY BACKUP     into a database of its own, honeybee_restored. It is brought
#                                                   up to date, checked, and made safe to use. The one in use
#                                                   does not change, so this is also the exercise to do often
#   backup/restore.sh --switch                      uses the restored one from now on. The one that was in use
#                                                   stays, under another name
#   backup/restore.sh --discard                     drops the restored one, after an exercise
#   backup/restore.sh --key RECOVERY_KEY --secrets FILE   unpacks the copy of secrets/ that setup.sh wrote, on a
#                                                   new machine and before anything is started there
set -euo pipefail

here=$(pwd)
cd "$(dirname "$0")/.."
export COMPOSE_FILE=${COMPOSE_FILE:-compose.yaml:compose.backup.yaml}
live=honeybee restored=honeybee_restored

die() { echo "restore.sh: $*" >&2; exit 1; }
usage() { die "usage: restore.sh --key FILE (BACKUP | --secrets FILE) | --switch | --discard"; }
step() { printf '\n%s\n' "$*"; }
absolute() { case "$1" in /*) echo "$1" ;; *) echo "$here/$1" ;; esac; }
psql_superuser() { docker compose exec -T postgres psql -X -q -U postgres -v ON_ERROR_STOP=1 "$@"; }
exists() { [ "$(psql_superuser -d postgres -At -c "SELECT count(*) FROM pg_database WHERE datname = '$1'")" = 1 ]; }

action='' key='' file=''
while [ $# -gt 0 ]; do
  case "$1" in
    --key) [ $# -ge 2 ] || usage; key=$(absolute "$2"); shift 2 ;;
    --secrets) [ $# -ge 2 ] || usage; action=secrets file=$(absolute "$2"); shift 2 ;;
    --switch | --discard) action=${1#--}; shift ;;
    -*) usage ;;
    *) action=restore file=$(absolute "$1"); shift ;;
  esac
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# decrypted: $work/file, on standard output. In a container without a network, which sees the key and this file.
# It fails at the end if the file was changed, or not signed by the server that the key belongs to.
decrypted() {
  docker compose run --rm -T --no-deps --user "$(id -u):$(id -g)" \
    -v "$key:/run/recovery_key.asc:ro" backup-tools decrypt /run/recovery_key.asc < "$work/file"
}

take() {
  [ -n "$key" ] || usage
  [ -r "$key" ] || die "cannot read $key"
  [ -r "$file" ] || die "cannot read $file"
  cp -- "$file" "$work/file"  # what is checked now is what is used afterwards, whoever can write where it was
  step "Checking the whole file before anything of it is used"
  decrypted > /dev/null
}

case "$action" in
  secrets)
    take
    [ ! -e secrets ] || die "secrets/ is there already: move it away first"
    decrypted | tar -x --no-same-owner
    echo "secrets/ is back"
    ;;

  restore)
    take
    docker compose up -d --wait postgres
    ! exists "$restored" || die "there is a database $restored: --switch to it or --discard it first"
    step "Restoring into the database $restored"
    # All the roles that own something or have rights in the backup. A new server has the others already.
    { printf '\\set password %s\n' "$(cat secrets/db_backup_password)"; cat backup/role.sql; } | psql_superuser -d "$live"
    psql_superuser -d postgres -c "CREATE DATABASE $restored OWNER honeybee_owner TEMPLATE template0"
    decrypted | docker compose exec -T postgres \
      pg_restore -U postgres -d "$restored" --exit-on-error --single-transaction ||
      { psql_superuser -d postgres -c "DROP DATABASE $restored"; die "that failed: $restored is gone again"; }
    step "Bringing it up to date"
    docker compose run --rm -T migrate migrate --database "$restored"
    step "Checking it"
    docker compose run --rm -T ops verify-restore --database "$restored"
    step "Making it safe to use"
    docker compose run --rm -T ops after-restore --database "$restored"
    step "Done. Nothing in use has changed. Next: restore.sh --switch, or --discard after an exercise"
    ;;

  switch)
    exists "$restored" || die "there is no database $restored: restore a backup first"
    # Again, because nobody may have waited for the end of the restore.
    docker compose run --rm -T ops verify-restore --database "$restored" --made-safe >/dev/null ||
      die "$restored is not whole or not safe to use: --discard it and restore again"
    step "Stopping what uses the database"
    running=$(docker compose ps --services --status running | grep -x -e api-gateway -e api-admin -e retention -e backup |
      tr '\n' ' ' || true)
    # shellcheck disable=SC2086 # one word per service name
    [ -z "$running" ] || docker compose stop $running
    before="honeybee_before_$(date -u +%Y%m%dt%H%M%Sz)"
    psql_superuser -d postgres <<SQL
SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE datname IN ('$live', '$restored') \g /dev/null
ALTER DATABASE $live RENAME TO $before;
ALTER DATABASE $restored RENAME TO $live;
SQL
    step "Starting it again"
    if [ -z "$running" ]; then  # a new machine
      running=$(docker compose config --services | grep -vx migrate | tr '\n' ' ')
      backup/setup.sh --directory
    fi
    # shellcheck disable=SC2086
    docker compose up -d --wait $running
    echo "The restored database is in use, and the one before is still there as $before."
    echo "Every agent of every tenant is stopped until an administrator of the tenant has checked what the backup"
    echo "does not know, and releases the emergency stop: docs/recovery.md, \"After a restore\"."
    ;;

  discard)
    psql_superuser -d postgres -c "DROP DATABASE IF EXISTS $restored WITH (FORCE)"
    echo "$restored is gone"
    ;;

  *) usage ;;
esac

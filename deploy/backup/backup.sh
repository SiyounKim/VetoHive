#!/usr/bin/env bash
# Backs up the database: pg_dump, compressed, signed and encrypted on its way to the disk (crypt.sh). The
# service "backup" of compose.backup.yaml runs it. docs/recovery.md
#
#   backup.sh                      one backup, now
#   backup.sh --every-hours 24     goes on for ever: the next one when the newest file is that old
#   backup.sh --fresh 24           whether there is one from the last 24 hours, with two to spare (health check)
#
# The connection comes from the variables of libpq (PGHOST, PGDATABASE, PGUSER, PGSSLMODE, ...), and
#   HONEYBEE_BACKUP_PASSWORD_FILE      the password of PGUSER, if it needs one
#   HONEYBEE_BACKUP_RECIPIENT_FILE     what encrypts
#   HONEYBEE_BACKUP_SIGNING_KEY_FILE   what signs
#   HONEYBEE_BACKUP_DIR                where the files go
#   HONEYBEE_BACKUP_KEEP               how many of them stay (14)
#
# A backup counts once it is whole: until then it has another name. It is then put on record in the database,
# where the API reads when the last one was (honeybee_maintenance_last_success_timestamp_seconds).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
dir=${HONEYBEE_BACKUP_DIR:?set HONEYBEE_BACKUP_DIR}
keep=${HONEYBEE_BACKUP_KEEP:-14}
retry_seconds=600

say() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >&2; }

if [ -n "${HONEYBEE_BACKUP_PASSWORD_FILE:-}" ]; then
  PGPASSWORD=$(cat "$HONEYBEE_BACKUP_PASSWORD_FILE")
  export PGPASSWORD
fi

# Finished backups, oldest first. Whatever else is in the directory is left alone.
finished() { find "$dir" -maxdepth 1 -type f -name 'honeybee-*.dump.gpg' -printf '%f\n' | grep -xE 'honeybee-[0-9]{8}T[0-9]{6}Z\.dump\.gpg' | sort || true; }

# How many seconds ago the newest one was started. Its name says when.
age_of_newest() {
  local newest t
  newest=$(finished | tail -n 1)
  [ -n "$newest" ] || { echo 999999999; return; }
  t=${newest#honeybee-} t=${t%%.*}
  echo $(($(date +%s) - $(date -u -d "${t:0:4}-${t:4:2}-${t:6:2} ${t:9:2}:${t:11:2}:${t:13:2}" +%s)))
}

backup() {
  local started name partial bytes old
  exec 9< "$dir"
  flock 9  # one at a time: update.sh asks for one, whatever this service is doing
  started=$(date -u +%s)
  name=honeybee-$(date -u -d "@$started" +%Y%m%dT%H%M%SZ).dump.gpg
  partial=$dir/.$name.partial
  rm -f "$dir"/.honeybee-*.partial  # of a run that was cut off
  # One snapshot of everything, whatever happens meanwhile. If any part of the line fails, so does all of it.
  pg_dump --format=custom --compress=zstd --no-password |
    "$here/crypt.sh" encrypt "${HONEYBEE_BACKUP_RECIPIENT_FILE:?}" "${HONEYBEE_BACKUP_SIGNING_KEY_FILE:?}" > "$partial"
  chmod 644 "$partial"  # for whoever copies it elsewhere: it can be read by nobody without the recovery key
  sync "$partial"
  mv "$partial" "$dir/$name"
  bytes=$(stat -c %s "$dir/$name")
  psql --no-psqlrc --quiet --no-password --set ON_ERROR_STOP=1 \
    --set started="$started" --set name="$name" --set bytes="$bytes" <<'SQL'
INSERT INTO maintenance_runs (task, started_at, finished_at, details)
VALUES ('backup', to_timestamp(:started), clock_timestamp(), jsonb_build_object('file', :'name', 'bytes', :bytes));
SQL
  say "$name: $bytes bytes in $(($(date -u +%s) - started)) s"
  finished | head -n -"$keep" | while read -r old; do
    rm -f -- "$dir/$old"
    say "deleted $old: $keep newer ones are kept"
  done
}

number() { case "$1" in '' | *[!0-9]* | 0*) echo "backup.sh: $2 has to be a whole number above 0" >&2; exit 2 ;; esac; }
number "$keep" HONEYBEE_BACKUP_KEEP

case "${1:-}" in
  '') backup ;;
  --fresh)
    number "${2:-}" "--fresh"
    [ "$(age_of_newest)" -lt $((($2 + 2) * 3600)) ]
    ;;
  --every-hours)
    number "${2:-}" "--every-hours"
    while true; do
      wait_seconds=$(($2 * 3600 - $(age_of_newest)))
      if [ "$wait_seconds" -gt 0 ]; then
        sleep "$wait_seconds"
      # In a shell of its own, because a condition would switch "set -e" off for all that is in it.
      elif ! "$0"; then
        say "that failed: the next attempt is in $retry_seconds s"
        sleep "$retry_seconds"
      fi
    done
    ;;
  *) echo "usage: backup.sh [--every-hours N | --fresh N]" >&2; exit 2 ;;
esac

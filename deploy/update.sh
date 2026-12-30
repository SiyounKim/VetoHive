#!/usr/bin/env bash
# Takes this Compose deployment to another version of Honeybee, and by itself back to the one before if the new
# one does not become healthy. docs/recovery.md, "Updating and going back". For deployments that run from a git
# checkout and build their images there, with COMPOSE_FILE set as for every other command:
#
#   ./update.sh VERSION    to a tag, branch or commit that this checkout has (git fetch first)
#   ./update.sh --back     to the version before the last update
#
#   --without-backup       updates although nothing here makes backups
#   --anyway               goes on although going back later takes a restore, although the new version goes by
#                          less of a policy that is in force, or although going back now switches off
#                          protections that are in use. The script says which it is, and stops, without it
#
# The database is not taken back with the program, because within a generation of its schema an older version
# works with a newer one. The backup that is made first is for the case that the data itself comes to harm.
set -euo pipefail

die() { echo "update.sh: $*" >&2; exit 1; }
step() { printf '\n%s\n' "$*"; }
usage() { die "usage: update.sh VERSION | --back  [--without-backup] [--anyway]"; }

# The newest migration that a version comes with: the schema it was written for. The first digit is its
# generation (backend/src/honeybee/db/schema.py).
schema_of() {
  git ls-tree --full-tree --name-only "$1:backend/migrations/versions" | grep -oE '^[0-9]{4}' | sort | tail -n 1 ||
    die "cannot tell which schema $1 was written for"
}
generation_of() { local schema; schema=$(schema_of "$1"); echo "${schema:0:1}"; }

# All of them but "migrate", which is done once and then stops. The others start it when they need it.
services() { docker compose config --services | grep -vx migrate; }

# start [OPTION...]: every service with the images and files that are here now, until all are healthy. The
# gateway ends its calls first and records them, while the database is still there. Then all containers are
# made anew: Compose does not notice when a file has changed that it only mounts, the database's rules of
# access among them.
start() {
  # shellcheck disable=SC2046 # one word per service name
  docker compose stop api-gateway api-admin &&
    docker compose up -d --wait --wait-timeout 900 --remove-orphans --force-recreate "$@" $(services)
}

# An older version ignores the protections that came after it. What of them is in use here is said before.
ask_what_opens() {
  local status=0
  step "What ${1:0:12} does not know, and is in use here"
  docker compose run --rm -T ops check-rollback --to "$(schema_of "$1")" || status=$?
  [ "$status" -ne 3 ] ||
    die "nothing has changed. That version cannot be used with this database: see what \"breaks\" (docs/recovery.md)"
  [ "$status" -eq 0 ] || [ "$anyway" = yes ] ||
    die "nothing has changed. Going back would open what is listed. If you accept that, say --anyway as well"
}

# A newer version can go by less of a policy than the one that runs, so that more waits for a person. Its own
# program says so before it replaces anything (--no-deps: and before its migrations).
ask_what_has_no_effect() {
  step "What in the policies here $1 takes for nothing, and which tools it no longer lets go by themselves"
  docker compose run --rm --no-deps -T ops check-policies || [ "$anyway" = yes ]
}

# container SERVICE FORMAT: what Docker knows of the service's container.
container() {
  local id
  id=$(docker compose ps -a -q "$1" | head -n 1)
  [ -n "$id" ] || die "there is no container of $1: this script is for a deployment that has been running"
  docker inspect --format "$2" "$id"
}

# The images that are built here go by the same name in every version, so the one that runs gets another.
keep_images() {
  local service id name
  for service in api-gateway dashboard; do
    id=$(container "$service" '{{.Image}}')
    name=$(container "$service" '{{.Config.Image}}')
    docker tag "$id" "${name%:*}:previous"
  done
}

files_and_images_of() {
  local service name
  git checkout --quiet --detach "$1"  # first, because Compose may be unable to read the other version's files
  for service in api-gateway dashboard; do
    name=$(container "$service" '{{.Config.Image}}')
    docker tag "${name%:*}:previous" "$name"
  done
}

update() {
  local version=$1 old new before after schema_before schema_after
  new=$(git rev-parse --verify --quiet "$version^{commit}") || die "there is no version $version here: git fetch first"
  old=$(git rev-parse HEAD)
  [ "$new" != "$old" ] || die "$version is checked out already"
  before=$(generation_of "$old") after=$(generation_of "$new")
  if [ "$before" != "$after" ] && [ "$anyway" = no ]; then
    die "the version that runs cannot work with the database of $version. Going back will take a restore of the
backup from before the update, without what happened since. If that is understood: --anyway"
  fi
  schema_before=$(schema_of "$old") schema_after=$(schema_of "$new")
  if [ "$before" = "$after" ] && [ "$schema_after" -lt "$schema_before" ]; then ask_what_opens "$new"; fi
  if docker compose ps --services --status running | grep -qx backup; then
    step "A backup first"
    docker compose exec -T backup /etc/honeybee/backup/backup.sh || die "that failed, and nothing has changed"
  elif [ "$without_backup" = no ]; then
    die "nothing here makes backups. Set them up (backup/setup.sh), or say --without-backup if you have made one"
  fi

  step "Building $version, while ${old:0:12} goes on"
  keep_images
  git checkout --quiet --detach "$new"
  git update-ref refs/honeybee/previous "$old"
  if ! docker compose build; then
    files_and_images_of "$old"
    git update-ref -d refs/honeybee/previous
    die "it cannot be built. Nothing that runs has changed"
  fi
  if [ "$schema_after" -ge "$schema_before" ] && ! ask_what_has_no_effect "$version"; then
    files_and_images_of "$old"
    git update-ref -d refs/honeybee/previous
    die "nothing that runs has changed. With $version, the parts that are listed have no effect, and the
calls that relied on them, or that are made with the tools listed, wait for a person. Tell the people who
decide, and say --anyway as well"
  fi

  step "Starting it"
  if ./gen-secrets.sh && start; then
    step "$version runs. To go back to ${old:0:12}: ./update.sh --back"
    return
  fi
  step "It does not become healthy. This is what there is to see of it:"
  docker compose ps -a || true
  docker compose logs --no-color --tail 40 || true
  step "Going back to ${old:0:12}"
  files_and_images_of "$old"
  # Without "migrate": the older version has no migration that leads back, and needs none.
  start --no-deps || die "${old:0:12} does not become healthy again either: docs/recovery.md, \"Nothing starts any more\""
  git update-ref -d refs/honeybee/previous
  die "$version did not become healthy, and ${old:0:12} runs again"
}

back() {
  local to here there
  to=$(git rev-parse --verify --quiet refs/honeybee/previous) || die "there is no update on record here"
  here=$(generation_of HEAD) there=$(generation_of "$to")
  if [ "$here" != "$there" ]; then
    die "${to:0:12} cannot work with this database. Restore the backup from before the update: docs/recovery.md"
  fi
  ask_what_opens "$to"
  step "Going back to ${to:0:12}"
  files_and_images_of "$to"
  start --no-deps
  git update-ref -d refs/honeybee/previous
  step "${to:0:12} runs. It keeps the database as it is"
}

main() {
  local version=
  anyway=no without_backup=no
  while [ $# -gt 0 ]; do
    case "$1" in
      --anyway) anyway=yes ;;
      --without-backup) without_backup=yes ;;
      --back) version=--back ;;
      -*) usage ;;
      *) [ -z "$version" ] || usage; version=$1 ;;
    esac
    shift
  done
  [ -n "$version" ] || usage
  cd "$(dirname "$0")"
  [ -z "$(git status --porcelain --untracked-files=no)" ] ||
    die "this checkout has changes of its own: commit them, or move them into a Compose file of yours"
  if [ "$version" = --back ]; then back; else update "$version"; fi
}

# In one piece, because the update replaces this file while it runs.
main "$@"
exit

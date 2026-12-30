#!/usr/bin/env bash
# Loses a Compose deployment and gets it back, then updates it and goes back: what docs/recovery.md says, with
# real containers. Run by CI (.github/workflows/ci.yml), and runnable locally. In order:
#
#   1. backups are set up, one is made, and the tenant's name cannot be read in it;
#   2. an exercise: it is restored next to the database in use, with every check, and thrown away. The gateway
#      goes on answering meanwhile;
#   3. the machine is lost: containers, volumes, secrets and backups are gone. On another one, the secrets and
#      the database come back from what was kept elsewhere. The audit chain verifies, every agent is stopped,
#      and the administrator signs in and releases the stop;
#   4. update.sh takes that deployment to a version with one more migration, and back while the newer schema
#      stays. Then to a version that does not become healthy: the script has to notice, and go back by itself;
#   5. the Python in the image is taken back to the one that the image had before (backend/Dockerfile.debian)
#      by an update, comes again by another one, and goes once more with --back. After each, agents and the
#      administrator get in as before, and the audit chain verifies.
#
# Usage, from anywhere:
#
#   deploy/recovery-test.sh
#
# It tests the commit that is checked out, in checkouts of its own in a temporary directory: what is not
# committed is not in it. It builds the images there, and runs as its own Compose project (honeybee-recovery)
# with images of its own names. All of it is removed on exit, volumes included. deploy/secrets/ is not touched.
# RECOVERY_EXTRA_COMPOSE names one more Compose file, by its absolute path, to apply to all of it.
set -euo pipefail
cd "$(dirname "$0")"

repository=$(git rev-parse --show-toplevel)
version=$(git rev-parse HEAD)
work=$(mktemp -d)
elsewhere=$work/elsewhere  # what leaves the machine: the recovery key, the copy of the secrets, a backup
mkdir "$elsewhere"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-honeybee-recovery}"
export HONEYBEE_API_IMAGE=honeybee-recovery-api:local HONEYBEE_DASHBOARD_IMAGE=honeybee-recovery-dashboard:local
extra=${RECOVERY_EXTRA_COMPOSE:+:$RECOVERY_EXTRA_COMPOSE}
PRODUCTION=compose.yaml$extra
WITH_BACKUPS=compose.yaml:compose.backup.yaml$extra
export RECOVERY_WORK=$work RECOVERY_TENANT=acme-recovery RECOVERY_ADMIN=admin@acme-recovery.example

step() { printf '\n== %s\n' "$*"; }
fail() { echo "  $*" >&2; exit 1; }

timings=""
# timed WHAT COMMAND...: runs COMMAND, and puts on record how long it took.
timed() {
  local what=$1 started=$SECONDS status=0
  shift
  "$@" || status=$?
  timings+=$(printf '  %5s s  %s' $((SECONDS - started)) "$what")$'\n'
  return "$status"
}

# retry SECONDS COMMAND...: run COMMAND every 3 seconds until it succeeds or time runs out.
retry() {
  local deadline=$((SECONDS + $1))
  shift
  until "$@"; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      echo "  gave up after waiting for: $*" >&2
      return 1
    fi
    sleep 3
  done
}

# ask ACTION [ARGUMENT]: what an agent, an administrator or a probe does, over the published ports.
ask() {
  python3 -I - "$@" <<'PY'
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

WORK = os.environ["RECOVERY_WORK"]
GATEWAY = f"https://127.0.0.1:{os.environ.get('HONEYBEE_GATEWAY_PORT', '8000')}"
CONSOLE = f"http://127.0.0.1:{os.environ.get('HONEYBEE_DASHBOARD_PORT', '3000')}"
AGENT = f"{WORK}/agent.json"


def opener():
    # The CA that agents were given for the first machine. Nobody gives them another for the second one.
    trusted = ssl.create_default_context(cafile=f"{WORK}/elsewhere/tls_ca.crt")
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=trusted)
    )


def send(method, url, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json", **(headers or {})}
    request = urllib.request.Request(url, data, headers, method=method)
    try:
        with opener().open(request, timeout=20) as response:
            return response.status, json.loads(response.read()), response.headers
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}"), exc.headers


class Administrator:
    """Signs in through the dashboard, as a browser would."""

    def __init__(self):
        with open(f"{WORK}/elsewhere/password", encoding="utf-8") as fh:
            password = fh.read().strip()
        tenant, email = os.environ["RECOVERY_TENANT"], os.environ["RECOVERY_ADMIN"]
        person = {"tenant": tenant, "email": email, "password": password}
        status, body, headers = send("POST", f"{CONSOLE}/v1/auth/login", person)
        if status != 200:
            sys.exit(f"  the administrator cannot sign in: {status} {body}")
        self.headers = {"Cookie": headers["Set-Cookie"].split(";")[0], "X-CSRF-Token": body["csrf_token"]}

    def ok(self, method, path, body=None):
        status, answer, _ = send(method, f"{CONSOLE}/v1/admin{path}", body, self.headers)
        if status not in (200, 201):
            sys.exit(f"  {method} /v1/admin{path}: {status} {answer}")
        return answer


def set_up():
    """A tool that the agent runs itself once the gateway agrees, so that no protected system is needed."""
    admin = Administrator()
    tool = {
        "name": "notes.find",
        "description": "Find a note (synthetic).",
        "input_schema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
            "additionalProperties": False,
        },
        "side_effect": "read",
        "execution_mode": "authorize_only",
        "connector": {},
    }
    admin.ok("POST", "/tools", tool)
    roles = {"reader": {"capabilities": [{"tools": ["notes.*"]}]}}
    document = {"description": "recovery test", "agent_roles": roles}
    policy = admin.ok("POST", "/policies", {"document": document, "comment": "recovery test"})
    admin.ok("POST", f"/policies/{policy['version']}/activate")
    reader = {"slug": "reader", "name": "Reader", "roles": ["reader"], "environment": "production"}
    agent = admin.ok("POST", "/agents", reader)
    wanted = {"name": "recovery test", "expires_in_days": 1, "scopes": ["gateway:call"]}
    key = admin.ok("POST", f"/agents/{agent['id']}/keys", wanted)
    with open(AGENT, "w", encoding="utf-8") as fh:
        json.dump({"id": agent["id"], "key": key["api_key"]}, fh)
    return True, "a tool, a policy and an agent with a key"


def agent():
    with open(AGENT, encoding="utf-8") as fh:
        return json.load(fh)


def call():
    key = {"Authorization": f"Bearer {agent()['key']}"}
    wanted = {"tool": "notes.find", "arguments": {"text": "lunch"}}
    status, body, _ = send("POST", f"{GATEWAY}/v1/gateway/tool-calls", wanted, key)
    return status, body


def allowed():
    status, body = call()
    ok = status == 200 and body.get("status") == "authorized" and "receipt" in body
    return ok, f"the agent's call: {status} {body.get('status')}"


def refused():
    status, body = call()
    return status == 403 and body.get("decision") == "deny", f"the agent's call: {status} {body.get('decision')}"


def signs_in():
    Administrator()
    return True, "the administrator signs in"


def suspend():
    Administrator().ok("POST", f"/agents/{agent()['id']}/suspend", {"reason": "after the backup"})
    return True, "the administrator suspends the agent"


def release():
    admin = Administrator()
    tenant = admin.ok("GET", "/tenant")
    why = tenant["kill_switch_reason"] or ""
    stopped = tenant["kill_switch"] and why.startswith("Restored from a backup. Nothing after 20")
    if stopped:
        admin.ok("POST", "/tenant/kill-switch", {"enabled": False, "reason": "compared with the records"})
    return stopped, f"the administrator signs in and releases the stop: {why}"


def ready(schema):
    status, body, _ = send("GET", f"{GATEWAY}/readyz")
    return status == 200 and body["checks"]["schema"] == schema, f"readyz: {status} {body}"


def backup_on_record():
    with open("secrets/metrics_token", encoding="utf-8") as fh:
        headers = {"Authorization": f"Bearer {fh.read().strip()}"}
    with opener().open(urllib.request.Request(f"{GATEWAY}/metrics", headers=headers), timeout=5) as response:
        lines = response.read().decode().splitlines()
    name = 'honeybee_maintenance_last_success_timestamp_seconds{task="backup"} '
    made = [float(line.removeprefix(name)) for line in lines if line.startswith(name)]
    if not made or not made[0]:
        return False, "the gateway knows of no backup yet"
    return time.time() - made[0] < 900, f"the gateway knows of a backup, {time.time() - made[0]:.0f} s old"


def interruption(flag):
    """For how long at a time an agent would have got no answer, while the file is there."""
    last, longest = time.monotonic(), 0.0
    while os.path.exists(flag):
        try:
            answered = send("GET", f"{GATEWAY}/readyz")[0] == 200
        except Exception:
            answered = False
        if answered:
            now = time.monotonic()
            longest, last = max(longest, now - last), now
        time.sleep(0.2)
    longest = max(longest, time.monotonic() - last)
    return True, f"the gateway gave no answer for {longest:.0f} s"


name, arguments = sys.argv[1], sys.argv[2:]
try:
    ok, detail = globals()[name.replace("-", "_")](*arguments)
except Exception as exc:  # not up yet, or an unexpected answer: report it and let retry decide
    ok, detail = False, f"{type(exc).__name__}: {exc}"
print(f"  {'ok  ' if ok else 'no  '} {detail}", flush=True)
sys.exit(0 if ok else 1)
PY
}

# watch, watched WHEN: from the one to the other, it is measured for how long the gateway gives no answer.
watch() {
  touch "$work/watching"
  ask interruption "$work/watching" > "$work/interruption" &
  watcher=$!
}
watched() {
  rm "$work/watching"
  wait "$watcher"
  timings+="          $1: $(sed 's/^ *ok *//' "$work/interruption")"$'\n'
}

# machine NAME: a checkout of the version under test, as on a new machine, and goes there.
machine() {
  git -c advice.detachedHead=false clone --quiet --no-hardlinks "$repository" "$work/$1"
  cd "$work/$1/deploy"
  [ "$(git rev-parse HEAD)" = "$version" ] || git checkout --quiet --detach "$version"
}

start() {
  # shellcheck disable=SC2046 # one word per service name
  docker compose up --detach --wait --wait-timeout 300 $(docker compose config --services | grep -vx migrate)
}

ops() { docker compose run --rm -T ops "$@"; }

cleanup() {
  local status=$?
  rm -f "$work/watching"
  if [ "$status" -ne 0 ]; then
    step "Failed: service status and recent logs"
    docker compose ps -a || true
    docker compose logs --no-color --tail=100 || true
  fi
  # The backups belong to the user of their service, who is somebody else than whoever runs this.
  docker compose run --rm -T --no-deps --user 0:0 --cap-add DAC_OVERRIDE --entrypoint /bin/sh -v "$work:/work" \
    backup-tools -c 'rm -rf /work/*/deploy/backups' >/dev/null 2>&1 || true
  docker compose --profile ops --profile backup-tools down --volumes --remove-orphans >/dev/null 2>&1 || true
  docker image rm --force "$HONEYBEE_API_IMAGE" "$HONEYBEE_DASHBOARD_IMAGE" "${HONEYBEE_API_IMAGE%:*}:previous" \
    "${HONEYBEE_DASHBOARD_IMAGE%:*}:previous" >/dev/null 2>&1 || true
  rm -rf "$work" || true
  exit "$status"
}

export COMPOSE_FILE=$WITH_BACKUPS  # for the clean-up, if something fails before it is set below
trap cleanup EXIT

step "A deployment with a tenant, an agent and a decision"
machine first
export COMPOSE_FILE=$PRODUCTION
./gen-secrets.sh 2>/dev/null
docker compose build
timed "the first start, database included" start
created=$(ops create-tenant --slug "$RECOVERY_TENANT" --name "Acme Retail (synthetic)" \
  --admin-email "$RECOVERY_ADMIN" --admin-password-file /run/secrets/tenant_admin_password --no-password-change)
tenant_id=$(printf '%s\n' "$created" | sed -n 's/^tenant .* created: id=\([0-9a-f-]*\) .*/\1/p')
[ -n "$tenant_id" ] || fail "no tenant id in: $created"
cp secrets/tls_ca.crt "$elsewhere/tls_ca.crt"                # what the agents trust
cp secrets/tenant_admin_password "$elsewhere/password"  # what the administrator knows
ask set-up
ask allowed

step "1. Backups are set up, and one is made"
export COMPOSE_FILE=$WITH_BACKUPS
(cd "$elsewhere" && "$work/first/deploy/backup/setup.sh")
timed "the first backup, with the start of its service" docker compose up --detach --wait backup
backup=$(find "$PWD/backups" -name 'honeybee-*.dump.gpg')
[ -f "$backup" ] || fail "not one backup, but: $backup"
echo "  $(basename "$backup"): $(stat -c %s "$backup") bytes"
! grep -q -a -e "$RECOVERY_TENANT" -e "Acme Retail" -e honeybee_app "$backup" || fail "it can be read"
retry 120 ask backup-on-record

step "2. An exercise: restored next to the database in use"
watch
timed "a restore, with every check" backup/restore.sh --key "$elsewhere/honeybee-recovery-key.asc" "$backup"
watched "during the restore"
ask allowed
backup/restore.sh --discard

step "3. The machine is lost, after something that is in no backup"
ask suspend
ask refused
cp "$backup" "$elsewhere/"
docker compose down --volumes --remove-orphans
! docker volume ls --quiet | grep -q "^${COMPOSE_PROJECT_NAME}_" || fail "its volumes are still there"

step "Another machine: the secrets and the database come back from what was kept elsewhere"
machine second
[ ! -e secrets ] || fail "it has secrets already"
backup/restore.sh --key "$elsewhere/honeybee-recovery-key.asc" \
  --secrets "$(find "$elsewhere" -name 'honeybee-secrets-*.tar.gpg')"
docker compose build
timed "a restore on a new machine, database server included" \
  backup/restore.sh --key "$elsewhere/honeybee-recovery-key.asc" "$elsewhere/$(basename "$backup")"
timed "the start of everything with the restored database" backup/restore.sh --switch
ask ready ok
ops verify-audit --tenant-id "$tenant_id"
ask refused
ask release
# As docs/recovery.md says, "After a restore": what has been shut since the backup is open again.
ask allowed
newest=$(find "$PWD/backups" -name 'honeybee-*.dump.gpg')
[ -f "$newest" ] || fail "no backup is made here"
docker compose run --rm -T --no-deps --user "$(id -u):$(id -g)" \
  -v "$elsewhere/honeybee-recovery-key.asc:/run/recovery_key.asc:ro" \
  backup-tools decrypt /run/recovery_key.asc < "$newest" > /dev/null
echo "  ok   the recovery key opens the backups of this machine too"

# new_version NAME: commits what has been changed in this checkout, as $new, and goes back to what it was.
new_version() {
  git add --all
  git -c user.name="Recovery test" -c user.email=recovery-test@example.org commit --quiet --message "$1"
  new=$(git rev-parse HEAD)
  git checkout --quiet --detach "$version"
}

step "4. An update, with one more migration"
schema=$(sed -n 's/^REVISION = "\([0-9]*\)"$/\1/p' ../backend/src/honeybee/db/schema.py)
next=$(printf '%04d' $((10#$schema + 1)))
sed -i "s/^REVISION = \"$schema\"$/REVISION = \"$next\"/" ../backend/src/honeybee/db/schema.py
cat > "../backend/migrations/versions/${next}_recovery_test.py" <<PY
"""Something that the version before does not know (deploy/recovery-test.sh)."""

from alembic import op

revision, down_revision, branch_labels, depends_on = "$next", "$schema", None, None


def upgrade() -> None:
    op.execute("CREATE TABLE recovery_test (id integer)")


def downgrade() -> None:
    op.execute("DROP TABLE recovery_test")
PY
new_version "One more migration"
watch
timed "an update, with its backup and its build" ./update.sh "$new"
watched "during the update"
[ "$(git rev-parse HEAD)" = "$new" ] || fail "another version is checked out"
[ "$(find backups -name 'honeybee-*.dump.gpg' | wc -l)" -eq 2 ] || fail "it has made no backup"
ask ready ok
ask allowed

step "And back, while the database keeps the newer schema"
watch
timed "going back" ./update.sh --back
watched "while going back"
[ "$(git rev-parse HEAD)" = "$version" ] || fail "another version is checked out"
ask ready ahead
ask allowed

step "An update to a version that does not become healthy"
sed -i 's/ready = not why/ready = False/' ../backend/src/honeybee/app.py
new_version "Never ready"
status=0
watch
timed "an update that fails, and the way back by itself" ./update.sh "$new" > "$work/failed" 2>&1 || status=$?
watched "during it"
grep -e '^update.sh: ' "$work/failed" || true
if [ "$status" -ne 1 ] || ! grep -q "did not become healthy, and ${version:0:12} runs again" "$work/failed"; then
  cat "$work/failed"
  fail "that is not what it should do (exit status $status)"
fi
[ "$(git rev-parse HEAD)" = "$version" ] || fail "another version is checked out"
ask ready ahead
ask allowed
ops verify-audit --tenant-id "$tenant_id"

# runs_on PREFIX: the gateway's Python is the one there: /usr has Debian's, /opt/python the publisher's build.
runs_on() {
  local said
  said=$(docker compose exec -T api-gateway /app/venv/bin/python -c \
    'import ssl, sys; print(sys.base_prefix, "Python", sys.version.split()[0], ssl.OPENSSL_VERSION)')
  [ "${said%% *}" = "$1" ] || fail "the gateway runs on $said, and not on $1"
  echo "  ok   the gateway runs on $said"
}

# unharmed: what was there before the change of Python works after it.
unharmed() {
  ask ready ahead
  ask allowed
  ask signs-in
  ops verify-audit --tenant-id "$tenant_id"
}

step "5. The Python in the image goes back to Debian's"
runs_on /opt/python
cp ../backend/Dockerfile.debian ../backend/Dockerfile
new_version "The image as it was, with Debian's Python"
watch
timed "an update that takes the Python back" ./update.sh "$new"
watched "during it"
runs_on /usr
unharmed

step "It comes again with the next update"
watch
timed "an update that changes the Python" ./update.sh "$version"
watched "during it"
runs_on /opt/python
unharmed

step "And goes with --back, without a build"
watch
timed "going back to the other Python" ./update.sh --back
watched "while going back"
runs_on /usr
unharmed

step "How long it took, with an empty database"
printf '%s' "$timings"

step "All checks passed"

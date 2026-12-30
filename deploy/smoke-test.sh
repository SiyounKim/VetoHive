#!/usr/bin/env bash
# End-to-end test of the Compose deployment, run by CI (.github/workflows/ci.yml) and runnable
# locally. It checks, in two phases:
#
# Production (compose.yaml with the observability overlay):
#   * every service starts and passes its health check, the APIs in production mode;
#   * the published gateway answers over HTTPS only, with a certificate that verifies against
#     secrets/tls_ca.crt; it is ready, hides its API docs and serves metrics only with the token;
#   * Prometheus scrapes both API surfaces with that token (the gateway over HTTPS);
#   * the APIs hold verified TLS connections to PostgreSQL and Valkey, both refuse everybody who comes
#     without TLS, and Honeybee refuses a database that its CA does not vouch for.
# Demo (the same plus compose.demo.yaml, which runs the APIs in development mode for the mock
# LLM provider):
#   * a tenant can be created, the demo seeded over the admin API, and the enterprise demo
#     scenario holds (demo-run exits non-zero if any step's outcome differs), with the gateway
#     and the demo services on HTTPS and every receipt checked against the request it came with.
#     The gateway asks its clients for certificates there, and one key of an agent works on
#     connections that show its certificate only;
#   * the demo services keep the receipts they have used on their volume, and still have them
#     after their container was replaced;
#   * the demo tenant's audit chain verifies after the scenario, and the break-glass
#     second-factor reset reaches the database from the ops container (verify-audit, reset-mfa);
#   * the image evaluates a file of past refunds on its own, without a network, and comes to the
#     verdicts that docs/shadow-mode.md names;
#   * an agent container on the agents network reaches the gateway and nothing else, and cannot
#     open raw sockets (netcheck);
#   * the alert rules load and pass their unit tests, and the critical-event alert fires after
#     the demo's planted credential and decoy tool were used;
#   * Grafana provisions the dashboard, and every data source it provisions passes Grafana's
#     health check;
#   * Jaeger received the APIs' traces, and they carry decisions but no tool arguments (read
#     through Jaeger's API v3: 2.23.0 no longer serves the older /api/services and /api/traces
#     search);
#   * with SMOKE_E2E=1, the dashboard's Playwright suite passes against the containers, for a
#     tenant of its own, seeded and run through the scenario once (this also checks that a
#     second scenario run against the same demo services holds). Needs dashboard/node_modules
#     and Playwright's Chromium;
#   * after all of that, neither API has loaded a library whose known vulnerabilities the review
#     calls irrelevant because nothing loads it (docs/vulnerability-review.md).
#
# Usage, from anywhere (the images honeybee-api:local and honeybee-dashboard:local must exist,
# for example from `docker compose build` in deploy/):
#
#   deploy/smoke-test.sh
#
# It runs as its own Compose project (honeybee-smoke) and removes it, volumes included, on exit.
# Secrets come from deploy/secrets/ (gen-secrets.sh creates what is missing, reissues TLS
# certificates close to expiry, and keeps everything else).
# SMOKE_SKIP="grafana jaeger" skips those checks where their images are unavailable, and
# SMOKE_EXTRA_COMPOSE names one more Compose file to apply in both phases.
set -euo pipefail
cd "$(dirname "$0")"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-honeybee-smoke}"
PRODUCTION="compose.yaml:compose.observability.yaml${SMOKE_EXTRA_COMPOSE:+:$SMOKE_EXTRA_COMPOSE}"
DEMO="compose.yaml:compose.observability.yaml:compose.demo.yaml${SMOKE_EXTRA_COMPOSE:+:$SMOKE_EXTRA_COMPOSE}"
export DEMO_TENANT=acme-smoke DEMO_ADMIN_EMAIL=admin@acme-smoke.example
SKIP=" ${SMOKE_SKIP:-} "

step() { printf '\n== %s\n' "$*"; }
skipped() {
  case "$SKIP" in *" $1 "*) echo "  skipped: $1 (SMOKE_SKIP)"; return 0 ;; esac
  return 1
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

# check NAME: one HTTP check against a published port (127.0.0.1 only, never through a proxy).
check() {
  python3 -I - "$1" <<'PY'
import base64
import http.client
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

GATEWAY = f"https://127.0.0.1:{os.environ.get('HONEYBEE_GATEWAY_PORT', '8000')}"
PROMETHEUS = f"http://127.0.0.1:{os.environ.get('HONEYBEE_PROMETHEUS_PORT', '9090')}"
GRAFANA = f"http://127.0.0.1:{os.environ.get('HONEYBEE_GRAFANA_PORT', '3001')}"
JAEGER = f"http://127.0.0.1:{os.environ.get('HONEYBEE_JAEGER_PORT', '16686')}"
# HTTPS is verified against the deployment's own CA, never with verification switched off.
OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile="secrets/tls_ca.crt")),
)
# Values the demo passes as tool arguments: they must never appear in a trace.
CONTENT = ("ben.sample", "example.org", "p-2002")


def get(url, auth=None, raw=False, bearer=None):
    request = urllib.request.Request(url)
    if auth:
        request.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    if bearer:
        request.add_header("Authorization", f"Bearer {bearer}")
    with OPENER.open(request, timeout=5) as response:
        body = response.read()
    return body if raw else json.loads(body)


def status(url):
    try:
        with OPENER.open(url, timeout=5) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code


def secret(name):
    with open(f"secrets/{name}", encoding="utf-8") as fh:
        return fh.read().strip()


def grafana_admin():
    return "admin:" + secret("grafana_admin_password")


def answers_plain_http(url):
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=5):
            return True
    except urllib.error.HTTPError:
        return True  # an HTTP answer, even an error, means plain HTTP was served
    except (OSError, http.client.HTTPException):
        return False


def gateway_production():
    ready = get(f"{GATEWAY}/readyz")
    codes = {path: status(f"{GATEWAY}{path}") for path in ("/docs", "/openapi.json", "/metrics")}
    metrics = get(f"{GATEWAY}/metrics", raw=True, bearer=secret("metrics_token")).decode()
    plain = answers_plain_http(f"{GATEWAY.replace('https://', 'http://', 1)}/readyz")
    ok = (
        ready.get("status") == "ready"
        and codes == {"/docs": 404, "/openapi.json": 404, "/metrics": 401}
        and 'honeybee_build_info{surface="gateway"' in metrics
        and 'honeybee_tls_certificate_expiry_timestamp_seconds{surface="gateway"}' in metrics
        # Present once it has connected to each of them and verified who that is.
        and 'honeybee_store_certificate_expiry_timestamp_seconds{store="database"}' in metrics
        and 'honeybee_store_certificate_expiry_timestamp_seconds{store="redis"}' in metrics
        and not plain
    )
    return ok, (
        f"readyz {ready.get('status')} over HTTPS; plain HTTP {'answered' if plain else 'refused'}; "
        f"without a token {codes}; metrics with the token; stores verified: "
        f"{metrics.count('honeybee_store_certificate_expiry_timestamp_seconds{')}"
    )


def prometheus_targets():
    targets = get(f"{PROMETHEUS}/api/v1/targets")["data"]["activeTargets"]
    up = sorted(
        t["labels"]["instance"]
        for t in targets
        if t["labels"].get("job") == "honeybee" and t["health"] == "up"
    )
    return up == ["api-admin:8000", "api-gateway:8000"], f"honeybee targets up: {up}"


def rules_in_file():
    """The alerting and recording rules in the file Prometheus loads, counted from the repository."""
    with open("observability/prometheus/rules/honeybee.yml", encoding="utf-8") as fh:
        return sum(1 for line in fh if line.lstrip().startswith(("- alert:", "- record:")))


def prometheus_rules():
    rules = [r for g in get(f"{PROMETHEUS}/api/v1/rules")["data"]["groups"] for r in g["rules"]]
    healthy = [r for r in rules if r.get("health") == "ok"]
    want = rules_in_file()
    return want > 0 and len(rules) == len(healthy) == want, (
        f"{len(healthy)}/{len(rules)} rules loaded and healthy, {want} in the rules file"
    )


def critical_alert():
    alerts = get(f"{PROMETHEUS}/api/v1/alerts")["data"]["alerts"]
    firing = sorted(
        a["labels"].get("category", "")
        for a in alerts
        if a["labels"].get("alertname") == "HoneybeeCriticalSecurityEvent" and a["state"] == "firing"
    )
    return {"decoy_interaction", "honeytoken_use"} <= set(firing), f"firing for {firing}"


def grafana_health():
    health = get(f"{GRAFANA}/api/health")
    return health.get("database") == "ok", f"database {health.get('database')}"


def panels(board):
    return [p for p in board["panels"] if p.get("type") != "row"]


def grafana_dashboard():
    board = get(f"{GRAFANA}/api/dashboards/uid/honeybee-overview", auth=grafana_admin())["dashboard"]
    with open("observability/grafana/dashboards/honeybee-overview.json", encoding="utf-8") as fh:
        want = len(panels(json.load(fh)))
    have = len(panels(board))
    return want > 0 and have == want, f"{board['title']!r} with {have} panels, {want} in the file"


def datasource_health(uid):
    """Grafana's health check of a provisioned data source; a failed check answers 400 and why."""
    try:
        return get(f"{GRAFANA}/api/datasources/uid/{uid}/health", auth=grafana_admin())
    except urllib.error.HTTPError as exc:
        text = exc.read().decode(errors="replace")
        try:
            return json.loads(text)
        except ValueError:
            return {"status": f"HTTP {exc.code}", "message": text[:200]}


def grafana_datasources():
    # Every provisioned data source, so one added later is checked too.
    uids = sorted(s["uid"] for s in get(f"{GRAFANA}/api/datasources", auth=grafana_admin()))
    health = {uid: datasource_health(uid) for uid in uids}
    ok = "prometheus" in health and all(h.get("status") == "OK" for h in health.values())
    detail = {uid: h.get("status") if h.get("status") == "OK" else h for uid, h in health.items()}
    return ok, f"data sources: {detail}"


def rfc3339(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def jaeger_services():
    names = sorted(get(f"{JAEGER}/api/v3/services").get("services") or [])
    return {"honeybee-admin", "honeybee-gateway"} <= set(names), f"services with traces: {names}"


def jaeger_traces():
    now = time.time()
    query = urllib.parse.urlencode(
        {
            "query.serviceName": "honeybee-gateway",
            "query.startTimeMin": rfc3339(now - 3600),
            "query.startTimeMax": rfc3339(now + 60),
            "query.searchDepth": 1000,
        }
    )
    # OTLP JSON under "result"; Jaeger answers 404 while no trace matches.
    body = get(f"{JAEGER}/api/v3/traces?{query}", raw=True)
    spans = [
        span
        for resource in json.loads(body)["result"].get("resourceSpans", [])
        for scope in resource.get("scopeSpans", [])
        for span in scope.get("spans", [])
    ]
    decisions = sorted(
        {
            attribute["value"].get("stringValue", "")
            for span in spans
            for attribute in span.get("attributes", [])
            if attribute["key"] == "honeybee.decision"
        }
        - {""}
    )
    leaked = [c for c in CONTENT if c.encode() in body]
    ok = {"allow", "deny", "require_approval"} <= set(decisions) and not leaked
    return ok, f"{len(spans)} gateway spans; decisions {decisions}; tool arguments found: {leaked or 'none'}"


name = sys.argv[1]
try:
    ok, detail = globals()[name.replace("-", "_")]()
except Exception as exc:  # not up yet, or an unexpected answer: report it and let retry decide
    ok, detail = False, f"{type(exc).__name__}: {exc}"
print(f"  {'ok  ' if ok else 'not yet'} {name}: {detail}", flush=True)
sys.exit(0 if ok else 1)
PY
}

e2e_dir=""
shadow_dir=""
cleanup() {
  local status=$?
  [ -z "$e2e_dir" ] || rm -rf "$e2e_dir"
  [ -z "$shadow_dir" ] || rm -rf "$shadow_dir"
  if [ "$status" -ne 0 ]; then
    step "Failed: service status and recent logs"
    docker compose ps -a || true
    docker compose logs --no-color --tail=150 || true
  fi
  docker compose --profile ops --profile demo down --volumes --remove-orphans >/dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT

# start: bring up every long-running service of $COMPOSE_FILE and wait for its health check.
start() {
  local services
  docker compose config --quiet
  services=$(docker compose config --services | grep -vx migrate | tr '\n' ' ')
  echo "  services: $services"
  # shellcheck disable=SC2086 # one word per service name
  docker compose up --detach --wait --wait-timeout 300 $services
  docker compose ps --format 'table {{.Service}}\t{{.Status}}'
}

step "Secrets"
./gen-secrets.sh

step "Production: start the stack"
export COMPOSE_FILE="$PRODUCTION"
start
step "Production: the gateway and its metrics"
retry 30 check gateway-production
retry 90 check prometheus-targets

step "Production: the database and Valkey take encrypted connections only"
# expect TEXT COMMAND...: COMMAND says TEXT (whether it succeeds or not), or the test ends here.
expect() {
  local text=$1 said
  shift
  said=$("$@" 2>&1 || true)
  case "$said" in
    *"$text"*) echo "  ok   $text" ;;
    *) printf '  expected "%s", got:\n%s\n' "$text" "$said" >&2; return 1 ;;
  esac
}
in_postgres() { docker compose exec -T postgres psql "$@"; }
expect "no encryption" in_postgres "host=postgres user=honeybee_app dbname=honeybee sslmode=disable" -c "SELECT 1"
expect 'pg_hba.conf rejects connection' in_postgres "host=postgres user=postgres dbname=honeybee sslmode=require" -c "SELECT 1"
connections=$(in_postgres -U postgres -d honeybee -At -F ' ' -c "SELECT count(*), count(*) FILTER (WHERE ssl AND
  version >= 'TLSv1.2') FROM pg_stat_ssl JOIN pg_stat_activity USING (pid) WHERE client_addr IS NOT NULL")
echo "  connections over the network, and how many of them have TLS: $connections"
[ "${connections% *}" -gt 0 ] && [ "${connections% *}" = "${connections#* }" ]
valkey_says=$(docker compose exec -T valkey valkey-cli -h valkey ping 2>&1 || true)
case "$valkey_says" in *PONG*) echo "  Valkey answers without TLS" >&2; exit 1 ;; esac
echo "  ok   Valkey without TLS: ${valkey_says%%$'\n'*}"
# Without the deployment's CA file only public CAs count, and none of those has signed the certificate.
expect "CERTIFICATE_VERIFY_FAILED" docker compose run --rm -T -e HONEYBEE_DATABASE_CA_FILE= ops \
  verify-audit --tenant-id 00000000-0000-0000-0000-000000000000
docker compose down --remove-orphans

step "Demo: start the stack with the demo overlay"
export COMPOSE_FILE="$DEMO"
start
retry 90 check prometheus-targets  # before the demo, so its first events are an increase

step "Demo: tenant, seed and the enterprise demo scenario"
created=$(docker compose run --rm -T ops create-tenant --slug "$DEMO_TENANT" --name "Acme Retail (synthetic)" \
  --admin-email "$DEMO_ADMIN_EMAIL" --admin-password-file /run/secrets/tenant_admin_password \
  --no-password-change)  # demo-seed signs in with the password in the file
echo "$created"
demo_tenant_id=$(printf '%s\n' "$created" | sed -n 's/^tenant .* created: id=\([0-9a-f-]*\) .*/\1/p')
[ -n "$demo_tenant_id" ] || { echo "  no tenant id in the create-tenant output" >&2; exit 1; }
docker compose run --rm -T demo-seed
docker compose run --rm -T demo-run

step "Protected services: used receipts outlive the container"
# How many receipts the demo services have on record as used, read from the file on their volume.
used_receipts() {
  docker compose exec -T demo-services /app/venv/bin/python -c \
    'import sqlite3; db = sqlite3.connect("/home/nonroot/receipts.sqlite"); print(db.execute("SELECT count(*) FROM used_receipts").fetchone()[0])'
}
before=$(used_receipts)
docker compose up --detach --wait --force-recreate --no-deps demo-services >/dev/null 2>&1
after=$(used_receipts)
echo "  $before before, $after after"
[ "$before" -gt 0 ] && [ "$after" -eq "$before" ] || { echo "  the services forgot used receipts" >&2; exit 1; }

step "Operator commands: audit chain and break-glass resets"
# Exit status 2 if the chain does not verify.
docker compose run --rm -T ops verify-audit --tenant-id "$demo_tenant_id"
# reset-mfa connects as the application role, under row-level security. The administrator has
# no second factor, so it changes nothing and says so.
reset=$(docker compose run --rm -T ops reset-mfa --tenant-id "$demo_tenant_id" --email "$DEMO_ADMIN_EMAIL")
echo "  $reset"
case "$reset" in
  *'"reset": false'*) ;;
  *) echo "  unexpected reset-mfa output" >&2; exit 1 ;;
esac
# The administrator's password becomes temporary. Nothing below signs in as this administrator.
reset=$(docker compose run --rm -T ops reset-password --tenant-id "$demo_tenant_id" \
  --email "$DEMO_ADMIN_EMAIL" --password-file /run/secrets/tenant_admin_password)
echo "  $reset"
case "$reset" in
  *'"expires_at": "20'*) ;;
  *) echo "  unexpected reset-password output" >&2; exit 1 ;;
esac

step "Shadow evaluation: a file and the image, without a network"
# As docs/shadow-mode.md gives it to a company that only wants to try it. The digest of the verdicts on that
# page is the last one there, and backend/tests/unit/test_shadow.py holds it to the code.
shadow_dir=$(mktemp -d)
shadow() {
  docker run --rm --network none --read-only --cap-drop ALL --user "$(id -u):$(id -g)" \
    -v "$shadow_dir:/data" "${HONEYBEE_API_IMAGE:-honeybee-api:local}" shadow "$@"
}
shadow --example /data >/dev/null
said=$(shadow /data/refunds.csv --map /data/map.json --out /data/report)
echo "$said" | sed 's/^/  /'
want=$(grep -oE '[0-9a-f]{64}' ../docs/shadow-mode.md | tail -n 1)
case "$said" in
  *"verdicts $want"*) ;;
  *) echo "  not the verdicts that docs/shadow-mode.md names" >&2; exit 1 ;;
esac
[ -s "$shadow_dir/report/report.html" ] && [ -s "$shadow_dir/report/lines.csv" ]

step "Network segmentation: what an agent container can reach"
docker compose run --rm -T netcheck

step "Alert rules"
check prometheus-rules
docker compose run --rm -T --no-deps --entrypoint promtool --workdir /etc/prometheus/tests \
  prometheus test rules honeybee.test.yml
docker compose run --rm -T --no-deps --entrypoint promtool prometheus \
  check config /etc/prometheus/prometheus.yml
retry 120 check critical-alert

step "Grafana"
if ! skipped grafana; then
  retry 120 check grafana-health
  check grafana-dashboard
  retry 60 check grafana-datasources
fi

step "Jaeger"
if ! skipped jaeger; then
  retry 60 check jaeger-services
  retry 30 check jaeger-traces
fi

step "Dashboard end to end (Playwright against the containers)"
if [ "${SMOKE_E2E:-0}" != 1 ]; then
  echo "  skipped: set SMOKE_E2E=1"
else
  e2e_tenant=acme-e2e
  docker compose run --rm -T ops create-tenant --slug "$e2e_tenant" --name "Acme Retail (synthetic, e2e)" \
    --admin-email "admin@$e2e_tenant.example" --admin-password-file /run/secrets/tenant_admin_password \
    --no-password-change
  DEMO_TENANT=$e2e_tenant DEMO_ADMIN_EMAIL="admin@$e2e_tenant.example" docker compose run --rm -T demo-seed
  # One scenario run gives every detail page data (an incident, events, tool calls).
  DEMO_TENANT=$e2e_tenant docker compose run --rm -T demo-run | tail -n 1
  # The agents' keys and the delegation secret go to a private file, never to the log.
  e2e_dir=$(mktemp -d)
  DEMO_TENANT=$e2e_tenant docker compose run --rm -T --entrypoint /app/venv/bin/python demo-seed \
    -c 'import sys; sys.stdout.write(open(sys.argv[1]).read())' "/home/nonroot/demo/$e2e_tenant.json" \
    > "$e2e_dir/credentials.json"
  secrets_dir="$PWD/secrets"
  (
    cd ../dashboard
    # The tests act as agents against the gateway, over HTTPS: Node trusts the deployment's CA
    # in addition to the public roots (NODE_EXTRA_CA_CERTS); verification stays on.
    E2E_TENANT=$e2e_tenant E2E_ADMIN_EMAIL="admin@$e2e_tenant.example" \
      E2E_ADMIN_PASSWORD_FILE="$secrets_dir/tenant_admin_password" \
      E2E_CREDENTIALS_FILE="$e2e_dir/credentials.json" \
      E2E_API_URL="https://127.0.0.1:${HONEYBEE_GATEWAY_PORT:-8000}" \
      NODE_EXTRA_CA_CERTS="$secrets_dir/tls_ca.crt" \
      npx playwright test --trace off
  )
fi

step "Libraries: what the vulnerability review says no API ever loads"
# Reads the memory maps of the running processes, after everything above has gone through them. Expat cannot
# be judged this way: Debian links it into Python itself. That nothing imports the module that calls it is
# checked by backend/tests/unit/test_module_isolation.py.
for service in api-gateway api-admin; do
  docker compose exec -T "$service" /app/venv/bin/python - "$service" <<'PY'
import pathlib
import re
import sys

NEVER = ("sqlite3", "gssapi_krb5", "krb5", "k5crypto", "ncursesw", "tinfo", "panelw", "readline")
libraries = set()
for process in pathlib.Path("/proc").glob("[0-9]*"):
    try:
        program, *arguments = (process / "cmdline").read_bytes().split(b"\0")
        if b"python" in program and b"honeybee.cli" in arguments:
            libraries |= set(re.findall(r"/([^/\n]+\.so[.0-9]*)$", (process / "maps").read_text(), re.M))
    except OSError:
        continue  # it has ended, or belongs to somebody else
found = sorted(name for name in libraries if name.startswith(tuple(f"lib{one}.so" for one in NEVER)))
ok = "libc.so.6" in libraries and not found  # libc: the maps were read
print(f"  {'ok  ' if ok else 'FAIL'} {sys.argv[1]}: {len(libraries)} libraries loaded; of the others: {found or 'none'}")
sys.exit(0 if ok else 1)
PY
done

step "All checks passed"

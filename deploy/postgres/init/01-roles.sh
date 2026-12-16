#!/bin/sh
# Provision Honeybee database roles (runs once, as the PostgreSQL superuser, on first start).
#
#   honeybee_owner  LOGIN    owns schema objects, runs migrations
#   honeybee_app    LOGIN    runtime role: no table ownership, subject to row-level security,
#                            INSERT/SELECT only on audit_log
#   honeybee_auth   NOLOGIN  owns the SECURITY DEFINER auth-lookup functions; column-level
#                            SELECT on the few columns needed to map a credential to a tenant
#
# Passwords come from HONEYBEE_OWNER_PASSWORD / HONEYBEE_APP_PASSWORD, or from the files named
# by HONEYBEE_OWNER_PASSWORD_FILE / HONEYBEE_APP_PASSWORD_FILE (Docker secrets).
set -eu
if [ -n "${HONEYBEE_OWNER_PASSWORD_FILE:-}" ]; then HONEYBEE_OWNER_PASSWORD="$(cat "$HONEYBEE_OWNER_PASSWORD_FILE")"; fi
if [ -n "${HONEYBEE_APP_PASSWORD_FILE:-}" ]; then HONEYBEE_APP_PASSWORD="$(cat "$HONEYBEE_APP_PASSWORD_FILE")"; fi
: "${HONEYBEE_OWNER_PASSWORD:?set HONEYBEE_OWNER_PASSWORD}"
: "${HONEYBEE_APP_PASSWORD:?set HONEYBEE_APP_PASSWORD}"
DB="${HONEYBEE_DB_NAME:-honeybee}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v owner_pw="$HONEYBEE_OWNER_PASSWORD" -v app_pw="$HONEYBEE_APP_PASSWORD" -v db="$DB" <<'SQL'
CREATE ROLE honeybee_owner LOGIN PASSWORD :'owner_pw';
CREATE ROLE honeybee_app LOGIN PASSWORD :'app_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE honeybee_auth NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT honeybee_auth TO honeybee_owner;
CREATE DATABASE :"db" OWNER honeybee_owner;
SQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$DB" <<'SQL'
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO honeybee_owner;
GRANT USAGE ON SCHEMA public TO honeybee_app, honeybee_auth;
SQL

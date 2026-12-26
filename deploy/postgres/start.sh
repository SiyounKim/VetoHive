#!/bin/sh
# Start PostgreSQL with the deployment's certificate, for encrypted connections only (pg_hba.conf here).
#
# The server refuses a private key that others can read, and Compose mounts a secret with the permissions of
# its file. So the key is copied to a file in memory that only the server's user can read.
set -eu
umask 077
cp /run/secrets/postgres_tls.key /var/run/postgresql/server.key
exec docker-entrypoint.sh postgres \
  -c ssl=on \
  -c ssl_cert_file=/run/secrets/postgres_tls.crt \
  -c ssl_key_file=/var/run/postgresql/server.key \
  -c hba_file=/etc/honeybee/pg_hba.conf \
  "$@"

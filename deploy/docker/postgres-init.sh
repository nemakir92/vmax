#!/bin/sh
# Runs once, when the Postgres volume is new: a database for V-max owned by an ordinary role
# (not a superuser), so Postgres row-level security applies to the server's queries.
set -eu
if [ -z "${VMAX_DB_PASSWORD:-}" ]; then
  echo "set VMAX_DB_PASSWORD (in .env) for V-max's database role" >&2
  exit 1
fi
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres -v pw="$VMAX_DB_PASSWORD" <<'SQL'
CREATE ROLE vmax_app LOGIN PASSWORD :'pw';
CREATE DATABASE vmax OWNER vmax_app;
SQL

#!/bin/bash
# Runs once, in an empty database: a role that owns the tables and may read all of them for backups, and one for the server, which can neither
# change the tables nor step around the separation of tenants.
set -euo pipefail
psql -v ON_ERROR_STOP=1 -U postgres \
  -v owner="$(cat /run/secrets/owner_password)" -v app="$(cat /run/secrets/app_password)" <<'SQL'
CREATE ROLE wardreeve_owner LOGIN CREATEROLE BYPASSRLS PASSWORD :'owner';
CREATE ROLE wardreeve_app LOGIN PASSWORD :'app';
CREATE DATABASE wardreeve OWNER wardreeve_owner;
SQL

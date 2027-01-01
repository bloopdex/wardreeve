#!/bin/sh
# Puts a backup into a new installation of compose.yaml: .env and secrets/ are there, the old master key in
# secrets/master_keys, and the database is empty.
# usage: ./restore.sh FILE [--plain]     Then: docker compose up -d
# --plain: FILE is your own, although it is not encrypted, as backup.sh left it before 1.0.0-beta.3.
set -eu
[ $# -ge 1 ] && [ -r "$1" ] && case ${2:-} in ""|--plain) ;; *) false ;; esac || { echo "usage: ./restore.sh FILE [--plain]" >&2; exit 2; }
plain=${2:-}
case $1 in /*) file=$1 ;; *) file=$PWD/$1 ;; esac
cd "$(dirname "$0")"
docker compose up -d --wait db
sql() { docker compose exec -T db psql -U postgres -d wardreeve -qAt -v ON_ERROR_STOP=1 -c "$1"; }
[ "$(sql "SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace")" = 0 ] || { echo "the database is not empty; nothing was changed" >&2; exit 1; }
# Roles are in no backup. The second is named by installations that began with 1.0.0-beta.1.
for role in wardreeve_runtime aegis_runtime; do
  [ "$(sql "SELECT count(*) FROM pg_roles WHERE rolname = '$role'")" = 1 ] || sql "SET ROLE wardreeve_owner; CREATE ROLE $role NOLOGIN" # so that the owner may grant it
done
contents() { docker compose run --rm -T --no-deps wardreeve backup --open $plain < "$file"; }
contents > /dev/null # reads all of it first: a file that was cut or altered stops here
contents | docker compose exec -T db pg_restore -U postgres -d wardreeve --exit-on-error --single-transaction
sql ANALYZE
docker compose run --rm wardreeve migrate
docker compose run --rm wardreeve restored

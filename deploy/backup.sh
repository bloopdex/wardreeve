#!/bin/sh
# Writes an encrypted backup of the installation of compose.yaml, and notes it for the status page of the console.
# usage: ./backup.sh FILE      It cannot be read without secrets/master_keys: keep that in another place.
set -eu
[ $# -eq 1 ] || { echo "usage: ./backup.sh FILE" >&2; exit 2; }
case $1 in /*) file=$1 ;; *) file=$PWD/$1 ;; esac
[ ! -e "$file" ] || { echo "$file exists already" >&2; exit 1; }
cd "$(dirname "$0")"
umask 077
trap 'rm -f "$file.part" "$file.failed"' EXIT
{ docker compose exec -T db pg_dump -U postgres -Fc wardreeve || : > "$file.failed"; } | docker compose exec -T wardreeve /wardreeve backup --seal > "$file.part"
[ ! -e "$file.failed" ] || { echo "pg_dump failed; there is no backup" >&2; exit 1; }
docker compose exec -T wardreeve /wardreeve backup --open < "$file.part" | docker compose exec -T db sh -c 'pg_restore --list > /dev/null; s=$?; cat > /dev/null; exit $s'
mv "$file.part" "$file"
docker compose exec -T wardreeve /wardreeve backup --record "$(($(wc -c < "$file")))"

#!/bin/sh
# Writes a backup of the installation of compose.yaml, and notes it for the status page of the console.
# usage: ./backup.sh FILE      It cannot be read without secrets/master_keys: keep that in another place.
set -eu
[ $# -eq 1 ] || { echo "usage: ./backup.sh FILE" >&2; exit 2; }
case $1 in /*) file=$1 ;; *) file=$PWD/$1 ;; esac
[ ! -e "$file" ] || { echo "$file exists already" >&2; exit 1; }
cd "$(dirname "$0")"
umask 077
trap 'rm -f "$file.part"' EXIT
docker compose exec -T db pg_dump -U postgres -Fc wardreeve > "$file.part"
docker compose exec -T db pg_restore --list < "$file.part" > /dev/null
mv "$file.part" "$file"
docker compose exec -T wardreeve /wardreeve backup --record "$(($(wc -c < "$file")))"

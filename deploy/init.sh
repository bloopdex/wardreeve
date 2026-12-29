#!/bin/sh
# Makes the secrets for compose.yaml. Keeps what exists: a new master key could not read the old data.
# usage: ./init.sh HOSTNAME
set -eu
cd "$(dirname "$0")"
[ $# -eq 1 ] || { echo "usage: ./init.sh HOSTNAME, such as id.example.com or localhost" >&2; exit 2; }
if [ -e .env ] || [ -e secrets ]; then
  echo "deploy/.env or deploy/secrets exists already; nothing was changed." >&2
  exit 1
fi
umask 022 # the programs in the containers read the files under their own user; the directory is closed to others
mkdir -m 700 secrets
put() { printf '%s' "$2" > "secrets/$1"; }
owner=$(openssl rand -hex 24) app=$(openssl rand -hex 24)
put postgres_password "$(openssl rand -hex 24)"
put owner_password "$owner"
put app_password "$app"
put owner_database_url "postgres://wardreeve_owner:$owner@db:5432/wardreeve?sslmode=disable"
put database_url "postgres://wardreeve_app:$app@db:5432/wardreeve?sslmode=disable"
put master_keys "$(openssl rand -base64 32)"
put smtp_url ""
printf 'WARDREEVE_HOST=%s\n# Sender of mail. The server is in secrets/smtp_url, such as smtps://user:password@mail.example.com:465\nWARDREEVE_MAIL_FROM=\n' "$1" > .env
echo "Made .env and secrets/. Keep a copy of secrets/master_keys apart from the backups of the database:"
echo "without it the backups cannot be used, and with it they can be read."

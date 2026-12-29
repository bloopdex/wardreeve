#!/usr/bin/env bash
# Runs deploy/development/compose.yaml from nothing, as the first step of the documentation.
# usage: WARDREEVE_IMAGE=... scripts/development-test.sh     (needs Docker; uses ports 8080 and 8025)
set -euo pipefail
cd deploy/development
export WARDREEVE_IMAGE
trap 'st=$?; [ $st = 0 ] || docker compose logs --tail 60; docker compose down -v >/dev/null 2>&1; exit $st' EXIT
docker compose up -d --wait wardreeve mail
link=$(docker compose logs --no-log-prefix setup | grep -o 'http://localhost:8080/t/acme/link?token=[^ ]*' | tail -1)
has() { case $1 in *"$2"*) ;; *) echo "'$2' is not in: $1" >&2; exit 1 ;; esac; } # grep -q would end before what it reads
has "$(curl -sfL -b '' "$link")" "Continue"
has "$(docker compose run --rm setup 2>&1)" "exists already"
docker compose run --rm setup tenant owner acme anna anna@example.com
for _ in $(seq 30); do curl -sf http://localhost:8025/api/v1/messages | grep -q anna@example.com && break; sleep 1; done
curl -sf http://localhost:8025/api/v1/messages | grep -q anna@example.com || { echo "no mail arrived" >&2; exit 1; }
if docker compose port db 5432 2>/dev/null | grep -q .; then echo "the database is reachable from outside" >&2; exit 1; fi
echo "development test passed"

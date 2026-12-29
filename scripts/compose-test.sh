#!/usr/bin/env bash
# Runs deploy/compose.yaml from nothing: setup, HTTPS, restart, backup, restore on a new machine.
# usage: WARDREEVE_IMAGE=... scripts/compose-test.sh     (needs Docker; uses ports 80 and 443)
set -euo pipefail
src=$PWD/deploy work=$(mktemp -d)
cp -r "$src/." "$work/"; cd "$work"
rm -rf .env secrets
# Some runners of GitHub use port 443 of another local address themselves.
printf 'services: { caddy: { ports: !override ["127.0.0.1:80:80", "127.0.0.1:443:443"] } }\n' > ports.yaml
export WARDREEVE_IMAGE COMPOSE_FILE=compose.yaml:ports.yaml
trap 'st=$?; [ $st = 0 ] || { docker compose logs --tail 60; docker ps; sudo -n ss -tanp "( sport = :443 or sport = :80 )"; } || true; docker compose down -v >/dev/null 2>&1; rm -rf "$work"; exit $st' EXIT
page() { curl -skL -b '' --retry 20 --retry-all-errors --retry-delay 1 -o "${2:-/dev/null}" -w '%{http_code}' "https://localhost$1"; }
want() { [ "$1" = "$2" ] || { echo "$3: got $1, want $2" >&2; exit 1; }; }

./init.sh localhost
if ./init.sh localhost 2>/dev/null; then echo "init.sh replaced the secrets" >&2; exit 1; fi
docker compose run --rm wardreeve setup --owner olga --tenant acme --name "Acme Ltd" | tee setup.txt
link=$(grep -o 'https://localhost/t/acme/link?token=[^ ]*' setup.txt)
docker compose up -d --wait
want "$(page /t/acme/.well-known/openid-configuration conf.json)" 200 discovery
grep -q '"issuer":"https://localhost/t/acme"' conf.json
want "$(page "${link#https://localhost}")" 200 "invitation"
want "$(page /t/acme/login)" 200 "sign-in page"
want "$(page /metrics)" 404 "metrics from outside"
docker compose exec -T wardreeve /wardreeve doctor
docker compose exec -T wardreeve /wardreeve audit verify acme

echo "--- the server's role is powerless"
if docker compose exec -T db psql -qAt "$(cat secrets/database_url | sed 's/@db:/@127.0.0.1:/')" -c 'DROP TABLE users' 2>/dev/null; then echo "the server may drop tables" >&2; exit 1; fi
want "$(docker compose exec -T db psql -qAt "$(cat secrets/database_url | sed 's/@db:/@127.0.0.1:/')" -c 'SELECT count(*) FROM users')" 0 "users without a tenant"

echo "--- backup, and restore on an empty machine"
./backup.sh wardreeve.dump
if ./restore.sh wardreeve.dump 2>/dev/null; then echo "restore.sh wrote over data" >&2; exit 1; fi
docker compose down -v
./restore.sh wardreeve.dump
docker compose up -d --wait
want "$(page /t/acme/.well-known/openid-configuration conf2.json)" 200 "discovery after the restore"
cmp conf.json conf2.json
grep -q "error" <(curl -sk "$link") || { echo "a link from before the backup still works" >&2; exit 1; }
docker compose exec -T wardreeve /wardreeve tenant owner acme anna | grep -q "https://localhost/t/acme/link?token="
docker compose exec -T wardreeve /wardreeve doctor
echo "compose test passed"

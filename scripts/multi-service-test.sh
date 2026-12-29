#!/usr/bin/env bash
# Runs deploy/multi-service.yaml from nothing: two servers, an application and its agent. Then servers go away.
# usage: WARDREEVE_IMAGE=... scripts/multi-service-test.sh     (needs Docker; uses ports 80 and 443)
set -euo pipefail
work=$(mktemp -d)
cp -r go.mod go.sum client cmd internal deploy "$work/"; cp .dockerignore "$work/"; cd "$work/deploy"
rm -rf .env secrets docs
# Some runners of GitHub use port 443 of another local address themselves.
printf 'services: { caddy: { ports: !override ["127.0.0.1:80:80", "127.0.0.1:443:443"] } }\n' > ports.yaml
export WARDREEVE_IMAGE
trap 'st=$?; [ $st = 0 ] || { docker compose --profile apps ps -a; docker compose --profile apps logs --tail 60; } || true; docker compose --profile apps down -v >/dev/null 2>&1; rm -rf "$work"; exit $st' EXIT
fail() { echo "$1" >&2; exit 1; }

./init.sh id.localhost
echo 'COMPOSE_FILE=compose.yaml:multi-service.yaml:ports.yaml' >> .env
docker compose run --rm wardreeve setup --owner olga --tenant acme
docker compose up -d --wait
discovery() { curl -skf --max-time 10 --retry "${1:-0}" --retry-all-errors --retry-delay 1 -o /dev/null https://id.localhost/t/acme/.well-known/openid-configuration; }
discovery 20

# What olga would do in the console. The table holds only the hash of a token.
token=agt_$(openssl rand -hex 32)
hash=$(printf %s "$token" | openssl dgst -sha256 -r | cut -d' ' -f1)
docker compose exec -T db psql -U postgres -d wardreeve -q -v ON_ERROR_STOP=1 -c "UPDATE users SET status = 'active'" -c "INSERT INTO api_tokens (tenant_id, hash, user_id, name, scopes, expires_at)
  SELECT tenant_id, '\\x$hash', id, 'test', '{admin}', now() + interval '1 hour' FROM users WHERE username = 'olga' AND tenant_id = (SELECT id FROM tenants WHERE slug = 'acme')"
WARDREEVE_API_TOKEN=$token ./multi-service.sh acme

cli() { docker compose run --rm -T --no-deps --user "$(id -u):$(id -g)" -v "$PWD/docs:/docs:ro" -e WARDREEVE_ISSUER=https://id.localhost/t/acme -e WARDREEVE_API_TOKEN="$token" -e SSL_CERT_FILE=/docs/ca.crt wardreeve "$@"; }
location=$(curl -sk --retry 20 --retry-all-errors --retry-delay 1 -o /dev/null -w '%{redirect_url}' https://docs.id.localhost/login)
case $location in https://id.localhost/t/acme/*) ;; *) fail "the application sends people to '$location'" ;; esac
for _ in $(seq 30); do cli api GET status > status.json; grep -q '"state": "current"' status.json && break; sleep 1; done
grep -q '"state": "current"' status.json || fail "the agent does not report"

ulf=$(cli user create ulf | sed -n 's/^  "id": "\(.*\)",$/\1/p')
cli relations add docs "docs.document:1#viewer@user:$ulf"
# As the application would: on the network that it shares with its agent.
ask() { docker run --rm --network "container:$(docker compose ps -q docs)" --entrypoint wget caddy:2.11.9-alpine -qO- --header 'Content-Type: application/json' \
  --post-data "{\"requests\":[{\"principal\":\"$ulf\",\"action\":\"$1\",\"resource\":{\"type\":\"docs.document\",\"id\":\"1\"}}]}" http://127.0.0.1:8181/api/v1/check; }
for _ in $(seq 20); do ask read > answer.json; grep -q '"allowed":true' answer.json && break; sleep 1; done
grep -q '"allowed":true' answer.json || fail "the agent refuses: $(cat answer.json)"
ask write | grep -q '"allowed":false' || fail "the agent permits too much"

echo "--- one of two servers dies"
docker kill "$(docker compose ps -q wardreeve | head -1)" >/dev/null
for n in $(seq 40); do discovery || fail "request $n failed after a server died"; done

echo "--- all servers are gone: the agent goes on, and stops when its copy is too old"
docker compose stop wardreeve >/dev/null 2>&1
ask read | grep -q '"allowed":true' || fail "the agent stopped too early"
start=$SECONDS
until ask read > answer.json; grep -q '"allowed":false' answer.json; do [ $((SECONDS - start)) -lt 90 ] || fail "the agent still answers after 90 seconds"; sleep 3; done
echo "refused after $((SECONDS - start)) seconds: $(cat answer.json)"

echo "--- the servers are back"
docker compose up -d --wait wardreeve
for _ in $(seq 60); do ask read > answer.json; grep -q '"allowed":true' answer.json && break; sleep 1; done
grep -q '"allowed":true' answer.json || fail "the agent did not recover: $(cat answer.json)"
echo "multi-service test passed"

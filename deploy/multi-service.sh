#!/bin/sh
# Connects the example application `docs` to the running installation, and starts it with its agent.
# usage: WARDREEVE_API_TOKEN=agt_... ./multi-service.sh TENANT
#        The token is made in the console under Account, by somebody who may manage applications.
set -eu
cd "$(dirname "$0")"
[ $# -eq 1 ] && [ -n "${WARDREEVE_API_TOKEN:-}" ] || { echo "usage: WARDREEVE_API_TOKEN=... ./multi-service.sh TENANT" >&2; exit 2; }
if [ -e docs ]; then echo "deploy/docs exists already; remove it to connect again" >&2; exit 1; fi
. ./.env
umask 077
mkdir docs
# With a name of your own the certificates are public ones. For localhost, Caddy is its own authority.
case $WARDREEVE_HOST in
  localhost | *.localhost) docker compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > docs/ca.crt ;;
  *) docker compose exec -T caddy cat /etc/ssl/certs/ca-certificates.crt > docs/ca.crt ;;
esac
chmod 644 docs/ca.crt
export WARDREEVE_API_TOKEN WARDREEVE_ISSUER="https://$WARDREEVE_HOST/t/$1"
wardreeve() {
  docker compose run --rm -T --no-deps --user "$(id -u):$(id -g)" -v "$PWD/docs:/docs" \
    -e WARDREEVE_ISSUER -e WARDREEVE_API_TOKEN -e SSL_CERT_FILE=/docs/ca.crt wardreeve "$@"
}
wardreeve init docs /docs --name Documents --return-to "https://docs.$WARDREEVE_HOST/callback"
wardreeve client create docs Agent --kind agent --env > docs/agent.raw
# The agent has settings of its own for the client.
sed -n 's/^WARDREEVE_CLIENT_/WARDREEVE_AGENT_CLIENT_/p; /^WARDREEVE_ISSUER=/p' docs/agent.raw > docs/agent.env
rm docs/agent.raw
docker compose --profile apps up -d --build
echo "The application runs at https://docs.$WARDREEVE_HOST/login"

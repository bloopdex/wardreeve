#!/usr/bin/env bash
# Starts the OpenID Foundation's conformance suite and lets it test a server that runs here.
# The suite uses the network of this machine, because it has to reach the server at localhost.
# Its name localhost.emobix.co.uk belongs to its authors and means 127.0.0.1.
set -euo pipefail
docker run -d --name suite-db -p 127.0.0.1:27017:27017 mongo:6.0.13
docker run -d --name suite --network host -e MONGODB_HOST=127.0.0.1 -e SPRING_PROFILES_ACTIVE=dev \
  -e OIDC_GOOGLE_CLIENTID=unused -e OIDC_GOOGLE_SECRET=unused -e OIDC_GITLAB_CLIENTID=unused -e OIDC_GITLAB_SECRET=unused -e JAVA_EXTRA_ARGS=-Dfintechlabs.devmode=true \
  -e BASE_URL=https://localhost.emobix.co.uk:8443 -e BASE_MTLS_URL=https://localhost.emobix.co.uk:8444 \
  registry.gitlab.com/openid/conformance-suite:release-v5.3.6@sha256:d138e9c6001468a676446ae817573203f824788b85cda968b7a998428f887510
docker run -d --name suite-web --add-host server:host-gateway -p 8443:8443 -p 8444:8444 \
  registry.gitlab.com/openid/conformance-suite/nginx:release-v5.3.6@sha256:71628b8fe29dabad0cb27ca73ba0a20689d9d0ffd56bf02b050fbff802e9cbe1
base=https://localhost.emobix.co.uk:8443
for _ in $(seq 120); do
  curl -skf "$base/api/runner/available" > /dev/null && break
  sleep 2
done
curl -skf "$base/api/runner/available" > /dev/null || { docker logs --tail 80 suite; exit 1; }
mkdir -p .dev
WARDREEVE_TEST_CONFORMANCE=$base go test -count=1 ./cmd/wardreeve -run TestConformance -v -timeout 70m > .dev/conformance.log 2>&1 || { tail -80 .dev/conformance.log; exit 1; }
grep "PASSED:" .dev/conformance.log

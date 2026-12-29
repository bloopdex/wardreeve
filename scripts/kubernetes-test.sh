#!/usr/bin/env bash
# Applies deploy/kubernetes.yaml to a cluster made with kind, with two servers.
# usage: WARDREEVE_IMAGE=... scripts/kubernetes-test.sh     (needs Docker, kind and kubectl)
set -euo pipefail
trap 'st=$?; [ $st = 0 ] || { kubectl get pods -o wide; kubectl describe pods | tail -60; kubectl logs -l app=wardreeve --tail 40; kubectl logs job/wardreeve-migrate --tail 40; }; kind delete cluster -q; docker rm -f wardreeve-kind-db >/dev/null 2>&1; exit $st' EXIT
kind create cluster --wait 120s
kind load docker-image "$WARDREEVE_IMAGE"
owner=$(openssl rand -hex 16) app=$(openssl rand -hex 16)
docker run -d --name wardreeve-kind-db --network kind -e POSTGRES_PASSWORD="$(openssl rand -hex 16)" postgres:18.7 >/dev/null
until docker exec wardreeve-kind-db pg_isready -h 127.0.0.1 -q; do sleep 1; done
docker exec -i wardreeve-kind-db psql -U postgres -q -c "CREATE ROLE wardreeve_owner LOGIN CREATEROLE PASSWORD '$owner'" -c "CREATE ROLE wardreeve_app LOGIN PASSWORD '$app'" -c 'CREATE DATABASE wardreeve OWNER wardreeve_owner'
db=$(docker inspect -f '{{.NetworkSettings.Networks.kind.IPAddress}}' wardreeve-kind-db)
kubectl create secret generic wardreeve --from-literal=WARDREEVE_DATABASE_URL="postgres://wardreeve_app:$app@$db:5432/wardreeve?sslmode=disable" --from-literal=WARDREEVE_MASTER_KEYS="$(openssl rand -base64 32)"
kubectl create secret generic wardreeve-owner --from-literal=WARDREEVE_OWNER_DATABASE_URL="postgres://wardreeve_owner:$owner@$db:5432/wardreeve?sslmode=disable"
sed "s|image: .*/wardreeve:.*|image: $WARDREEVE_IMAGE|" deploy/kubernetes.yaml | kubectl apply -f -
kubectl wait --for=condition=complete job/wardreeve-migrate --timeout 120s
kubectl rollout status deployment/wardreeve --timeout 240s
kubectl exec deploy/wardreeve -- /wardreeve tenant create system --owner olga
kubectl exec deploy/wardreeve -- /wardreeve doctor
kubectl port-forward service/wardreeve 18080:80 >/dev/null & forward=$!
code=$(curl -s --retry 20 --retry-all-errors --retry-delay 1 -o /dev/null -w '%{http_code}' -H 'Host: id.example.com' http://127.0.0.1:18080/t/system/.well-known/openid-configuration)
kill $forward
[ "$code" = 200 ] || { echo "discovery answers $code" >&2; exit 1; }
kubectl rollout restart deployment/wardreeve
kubectl rollout status deployment/wardreeve --timeout 240s
echo "kubernetes test passed"

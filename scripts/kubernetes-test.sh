#!/usr/bin/env bash
# Applies deploy/kubernetes.yaml to a cluster made with kind, with two servers.
# usage: AEGIS_IMAGE=... scripts/kubernetes-test.sh     (needs Docker, kind and kubectl)
set -euo pipefail
trap 'st=$?; [ $st = 0 ] || { kubectl get pods -o wide; kubectl describe pods | tail -60; kubectl logs -l app=aegis --tail 40; kubectl logs job/aegis-migrate --tail 40; }; kind delete cluster -q; docker rm -f aegis-kind-db >/dev/null 2>&1; exit $st' EXIT
kind create cluster --wait 120s
kind load docker-image "$AEGIS_IMAGE"
owner=$(openssl rand -hex 16) app=$(openssl rand -hex 16)
docker run -d --name aegis-kind-db --network kind -e POSTGRES_PASSWORD="$(openssl rand -hex 16)" postgres:18.7 >/dev/null
until docker exec aegis-kind-db pg_isready -h 127.0.0.1 -q; do sleep 1; done
docker exec -i aegis-kind-db psql -U postgres -q -c "CREATE ROLE aegis_owner LOGIN CREATEROLE PASSWORD '$owner'" -c "CREATE ROLE aegis_app LOGIN PASSWORD '$app'" -c 'CREATE DATABASE aegis OWNER aegis_owner'
db=$(docker inspect -f '{{.NetworkSettings.Networks.kind.IPAddress}}' aegis-kind-db)
kubectl create secret generic aegis --from-literal=AEGIS_DATABASE_URL="postgres://aegis_app:$app@$db:5432/aegis?sslmode=disable" --from-literal=AEGIS_MASTER_KEYS="$(openssl rand -base64 32)"
kubectl create secret generic aegis-owner --from-literal=AEGIS_OWNER_DATABASE_URL="postgres://aegis_owner:$owner@$db:5432/aegis?sslmode=disable"
sed "s|image: .*/aegis:.*|image: $AEGIS_IMAGE|" deploy/kubernetes.yaml | kubectl apply -f -
kubectl wait --for=condition=complete job/aegis-migrate --timeout 120s
kubectl rollout status deployment/aegis --timeout 240s
kubectl exec deploy/aegis -- /aegis tenant create system --owner olga
kubectl exec deploy/aegis -- /aegis doctor
kubectl port-forward service/aegis 18080:80 >/dev/null & forward=$!
code=$(curl -s --retry 20 --retry-all-errors --retry-delay 1 -o /dev/null -w '%{http_code}' -H 'Host: id.example.com' http://127.0.0.1:18080/t/system/.well-known/openid-configuration)
kill $forward
[ "$code" = 200 ] || { echo "discovery answers $code" >&2; exit 1; }
kubectl rollout restart deployment/aegis
kubectl rollout status deployment/aegis --timeout 240s
echo "kubernetes test passed"

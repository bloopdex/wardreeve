#!/usr/bin/env bash
# Checks a published release on this machine: checksum, version, the same bytes when built from source,
# and a server that starts, is set up, answers and stops.
# usage: DATABASE_URL=postgres://postgres:...@localhost:5432/postgres scripts/release-smoke.sh VERSION
set -euo pipefail
version=$1 repo=${GITHUB_REPOSITORY:-bloopdex/aegis}
os=$(go env GOOS) arch=$(go env GOARCH) ext= pack=tar.gz
[ "$os" != windows ] || { ext=.exe pack=zip; }
name="aegis-$version-$os-$arch"
work=$(mktemp -d)
gh release download "v$version" --repo "$repo" --dir "$work" --pattern "$name.$pack" --pattern SHA256SUMS
( cd "$work"
  grep " [*]\?$name.$pack\$" SHA256SUMS > one && { sha256sum -c one 2>/dev/null || shasum -a 256 -c one; }
  if [ "$pack" = zip ]; then 7z x -bd "$name.zip" > /dev/null; else tar xzf "$name.tar.gz"; fi )
bin="$work/$name/aegis$ext"
[ "$("$bin" version)" = "$version" ]
for f in LICENSE NOTICE THIRD-PARTY-LICENSES.txt README.md CHANGELOG.md "aegis-saml$ext"; do test -s "$work/$name/$f"; done

echo "--- built from source it has the same bytes"
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$version" -o "$work/own/" ./cmd/aegis ./cmd/aegis-saml
cmp "$work/own/aegis$ext" "$bin"
cmp "$work/own/aegis-saml$ext" "$work/$name/aegis-saml$ext"

echo "--- it runs"
export AEGIS_DATABASE_URL=$DATABASE_URL AEGIS_DEV=true AEGIS_PUBLIC_URL=http://localhost:18080 AEGIS_LISTEN=127.0.0.1:18080
AEGIS_MASTER_KEYS=$("$bin" genkey); export AEGIS_MASTER_KEYS
"$bin" setup --owner olga --tenant acme
"$bin" doctor
"$bin" serve > "$work/log" 2>&1 & pid=$!
trap 'st=$?; kill $pid 2>/dev/null || true; [ $st = 0 ] || cat "$work/log"' EXIT
curl -fsS --retry 30 --retry-connrefused --retry-delay 1 http://localhost:18080/t/acme/.well-known/openid-configuration | grep -q '"issuer":"http://localhost:18080/t/acme"'
"$bin" healthcheck
echo "release $version works on $os/$arch"

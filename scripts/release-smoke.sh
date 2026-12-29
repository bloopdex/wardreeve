#!/usr/bin/env bash
# Checks a published release on this machine: checksum, version, the same bytes when built from source,
# and a server that starts, is set up, answers and stops.
# usage: DATABASE_URL=postgres://postgres:...@localhost:5432/postgres scripts/release-smoke.sh VERSION
set -euo pipefail
version=$1 repo=${GITHUB_REPOSITORY:-bloopdex/wardreeve}
os=$(go env GOOS) arch=$(go env GOARCH) ext= pack=tar.gz
[ "$os" != windows ] || { ext=.exe pack=zip; }
name="wardreeve-$version-$os-$arch"
work=$(mktemp -d)
gh release download "v$version" --repo "$repo" --dir "$work" --pattern "$name.$pack" --pattern SHA256SUMS
( cd "$work"
  grep " [*]\?$name.$pack\$" SHA256SUMS > one && { sha256sum -c one 2>/dev/null || shasum -a 256 -c one; }
  if [ "$pack" = zip ]; then 7z x -bd "$name.zip" > /dev/null; else tar xzf "$name.tar.gz"; fi )
bin="$work/$name/wardreeve$ext"
[ "$("$bin" version)" = "$version" ]
for f in LICENSE NOTICE THIRD-PARTY-LICENSES.txt README.md CHANGELOG.md "wardreeve-saml$ext"; do test -s "$work/$name/$f"; done

echo "--- built from source it has the same bytes"
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$version" -o "$work/own/" ./cmd/wardreeve ./cmd/wardreeve-saml
cmp "$work/own/wardreeve$ext" "$bin"
cmp "$work/own/wardreeve-saml$ext" "$work/$name/wardreeve-saml$ext"

echo "--- it runs"
export WARDREEVE_DATABASE_URL=$DATABASE_URL WARDREEVE_DEV=true WARDREEVE_PUBLIC_URL=http://localhost:18080 WARDREEVE_LISTEN=127.0.0.1:18080
WARDREEVE_MASTER_KEYS=$("$bin" genkey); export WARDREEVE_MASTER_KEYS
"$bin" setup --owner olga --tenant acme
"$bin" doctor
"$bin" serve > "$work/log" 2>&1 & pid=$!
trap 'st=$?; kill $pid 2>/dev/null || true; [ $st = 0 ] || cat "$work/log"' EXIT
curl -fsS --retry 30 --retry-connrefused --retry-delay 1 http://localhost:18080/t/acme/.well-known/openid-configuration | grep -q '"issuer":"http://localhost:18080/t/acme"'
"$bin" healthcheck
echo "release $version works on $os/$arch"

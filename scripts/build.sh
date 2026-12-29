#!/usr/bin/env bash
# Builds the release archives into dist/. The same source and Go version give the same bytes on every machine.
# usage: scripts/build.sh VERSION [OS/ARCH...]
set -euo pipefail
version=$1; shift
targets=("$@")
[ ${#targets[@]} -gt 0 ] || targets=(linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64)
mkdir -p dist
sh scripts/licenses.sh > dist/THIRD-PARTY-LICENSES.txt
for t in "${targets[@]}"; do
  os=${t%/*} arch=${t#*/}
  name="wardreeve-$version-$os-$arch"
  rm -rf "dist/$name"
  mkdir -p "dist/$name"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$version" -o "dist/$name/" ./cmd/wardreeve ./cmd/wardreeve-saml
  cp LICENSE NOTICE README.md CHANGELOG.md dist/THIRD-PARTY-LICENSES.txt "dist/$name/"
  cd dist
  if [ "$os" = windows ]; then 7z a -bd "$name.zip" "$name" > /dev/null; else tar czf "$name.tar.gz" "$name"; fi
  cd ..
done

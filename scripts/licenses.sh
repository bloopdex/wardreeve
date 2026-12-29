#!/bin/sh
# Prints the licenses of every library in the programs. Fails if one of them has none.
set -eu
tmp=$(mktemp)
for os in linux darwin windows; do
  CGO_ENABLED=0 GOOS=$os go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}|{{.Dir}}{{end}}{{end}}' ./cmd/wardreeve ./cmd/wardreeve-saml
done | sort -u > "$tmp"
echo "Go $(go env GOVERSION)|$(go env GOROOT)" >> "$tmp"
while IFS='|' read -r name dir; do
  [ -n "$name" ] || continue
  found=
  for f in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/NOTICE*; do
    [ -f "$f" ] || continue
    printf '\n======== %s: %s\n\n' "$name" "${f##*[/\\]}"
    tr -d '\r' < "$f"
    found=1
  done
  [ -n "$found" ] || { echo "no license found for $name" >&2; exit 1; }
done < "$tmp"
rm "$tmp"
cat "$(dirname "$0")/../internal/web/licenses.txt"

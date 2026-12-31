#!/usr/bin/env bash
# Checks that everything that names the version names this one.
set -euo pipefail
v=$1 bad=
same() { [ "$2" = "$3" ] || { echo "$1 says $2, not $3" >&2; bad=1; }; }
same sdk/typescript/package.json "$(sed -n 's/^  "version": "\(.*\)",/\1/p' sdk/typescript/package.json)" "$v"
same sdk/java/pom.xml "$(sed -n 's/^  <version>\(.*\)<\/version>/\1/p' sdk/java/pom.xml)" "$v"
same sdk/python/pyproject.toml "$(sed -n 's/^version = "\(.*\)"/\1/p' sdk/python/pyproject.toml)" "$(echo "$v" | sed 's/-beta\./b/; s/-rc\./rc/')"
same sdk/dotnet/Directory.Build.props "$(sed -n 's/^ *<Version>\(.*\)<\/Version>/\1/p' sdk/dotnet/Directory.Build.props)" "$v"
same sdk/php/composer.json "$(sed -n 's/^  "version": "\(.*\)",/\1/p' sdk/php/composer.json)" "$v"
for f in deploy/compose.yaml deploy/development/compose.yaml deploy/multi-service.yaml deploy/kubernetes.yaml; do
  for image in $(grep -o 'ghcr.io/bloopdex/wardreeve:[^}" ]*' $f | sort -u); do same $f "${image##*:}" "$v"; done
done
grep -q "^## \[$v\]" CHANGELOG.md || { echo "CHANGELOG.md has no section [$v]" >&2; bad=1; }
[ -z "$bad" ]

#!/usr/bin/env bash
# Fetches the pinned files that some tests need, and names them for the next steps.
set -euo pipefail
dir="$PWD/.dev/dl"
mkdir -p "$dir"
curl -fsSL -o "$dir/ldap.jar" https://repo1.maven.org/maven2/com/unboundid/unboundid-ldapsdk/7.0.4/unboundid-ldapsdk-7.0.4.jar
echo "b1f86e0ad2e9114e4c09b77d3162190740fc73160689693f2faafe79bf89ebde  $dir/ldap.jar" | sha256sum -c -
curl -fsSL -o "$dir/axe.min.js" https://cdn.jsdelivr.net/npm/axe-core@4.14.1/axe.min.js
echo "29348999450cdf2849a8e70b7912fc2da85a849da39c0d0d5394f51d4a9ed95c  $dir/axe.min.js" | sha256sum -c -
{
  echo "AEGIS_TEST_LDAP_JAR=$dir/ldap.jar"
  echo "AEGIS_TEST_AXE=$dir/axe.min.js"
} >> "$GITHUB_ENV"

#!/usr/bin/env bash
# Fetches the pinned files that some tests need, and names them for the next steps.
set -euo pipefail
dir="$PWD/.dev/dl"
mkdir -p "$dir"
curl -fsSL --retry 6 --retry-all-errors -o "$dir/ldap.jar" https://repo1.maven.org/maven2/com/unboundid/unboundid-ldapsdk/7.0.4/unboundid-ldapsdk-7.0.4.jar
echo "b1f86e0ad2e9114e4c09b77d3162190740fc73160689693f2faafe79bf89ebde  $dir/ldap.jar" | sha256sum -c -
curl -fsSL --retry 6 --retry-all-errors -o "$dir/axe.min.js" https://cdn.jsdelivr.net/npm/axe-core@4.14.1/axe.min.js
echo "29348999450cdf2849a8e70b7912fc2da85a849da39c0d0d5394f51d4a9ed95c  $dir/axe.min.js" | sha256sum -c -
# The published versions, for the test that upgrades from them. 1.0.0-beta.1 had another name.
mkdir -p "$dir/releases"
gh release download v1.0.0-beta.1 --pattern '*linux-amd64.tar.gz' --output - | tar xzO --wildcards '*/aegis' > "$dir/releases/1.0.0-beta.1"
for v in 1.0.0-beta.2 1.0.0-beta.3 1.0.0-beta.4 1.0.0-beta.5; do
  gh release download "v$v" --pattern '*linux-amd64.tar.gz' --output - | tar xzO --wildcards '*/wardreeve' > "$dir/releases/$v"
done
chmod +x "$dir/releases/"*
{
  echo "WARDREEVE_TEST_RELEASES=$dir/releases"
  echo "WARDREEVE_TEST_LDAP_JAR=$dir/ldap.jar"
  echo "WARDREEVE_TEST_AXE=$dir/axe.min.js"
} >> "$GITHUB_ENV"

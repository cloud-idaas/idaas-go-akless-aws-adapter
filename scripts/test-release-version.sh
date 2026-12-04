#!/bin/sh
set -eu

check_tag() {
  expected=$(printf 'version=%s\nprerelease=%s' "$1" "$2")
  actual=$(sh scripts/release-version.sh "$1")
  test "$actual" = "$expected"
}

check_tag v0.0.0 false
check_tag v1.23.456 false
check_tag v0.3.0-beta.4 true
check_tag v1.0.0-rc-1.0 true

for invalid in v0.3.0+build.1 v0.3.0-beta.4+build v2.0.0 v0.02.3 v1.0.0-01 v1.0.0- v1.0; do
  if sh scripts/release-version.sh "$invalid" >/dev/null 2>&1; then
    echo "unexpectedly accepted $invalid" >&2
    exit 1
  fi
done

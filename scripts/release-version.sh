#!/bin/sh
set -eu
export LC_ALL=C

if [ "$#" -ne 1 ]; then
  echo 'usage: release-version.sh vMAJOR.MINOR.PATCH[-prerelease]' >&2
  exit 1
fi
tag=$1
# These modules have no /vN suffix. Go drops +build metadata from module versions.
case "$tag" in
  *[!0-9A-Za-z.-]*) echo 'invalid Go module release tag' >&2; exit 1 ;;
esac
number='(0|[1-9][0-9]*)'
identifier='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
if ! printf '%s\n' "$tag" | grep -Eq "^v[01]\\.$number\\.$number(-$identifier(\\.$identifier)*)?$"; then
  echo 'expected v0.x.y or v1.x.y with an optional SemVer prerelease' >&2
  exit 1
fi
case "$tag" in
  *-*) prerelease=true ;;
  *) prerelease=false ;;
esac
printf 'version=%s\nprerelease=%s\n' "$tag" "$prerelease"

#!/bin/sh
# Exercise the consumer check against a local Git upstream without publishing.
set -eu
scripts_dir=$(cd scripts && pwd)
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
cd "$test_dir"

module=github.com/cloud-idaas/release-check-fixture
tag=v0.1.0
export GOWORK=off GOPROXY=direct GOSUMDB=off GIT_ALLOW_PROTOCOL=file
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GOMODCACHE="$test_dir/cache" GOFLAGS=-modcacherw
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="url.$test_dir/upstream.insteadOf"
export GIT_CONFIG_VALUE_0="https://$module"

git init -q upstream
cd upstream
go mod init "$module"
for pkg in pam; do
  mkdir "$pkg"
  echo "package $pkg" > "$pkg/package.go"
done
git add .
git config user.name CI
git config user.email ci@example.com
git commit -qm fixture
git tag "$tag"
cd ..
git clone -q --no-tags --depth=1 "file://$test_dir/upstream" checkout
cd checkout
mkdir scripts
cp "$scripts_dir"/release-version.sh "$scripts_dir"/verify-release.sh scripts/

sh scripts/verify-release.sh "$tag"
# A caller that already downloaded the tag must still fail without a source.
go mod download "$module@$tag"
if GOPROXY=off sh scripts/verify-release.sh "$tag" > "$test_dir/offline.log" 2>&1; then
  echo "accepted an unavailable public module from the caller's cache" >&2
  exit 1
fi
if ! grep -q 'GOPROXY=off' "$test_dir/offline.log"; then
  cat "$test_dir/offline.log" >&2
  exit 1
fi
echo "Rejected unavailable module despite a populated caller cache."
echo 'const Changed = true' >> pam/package.go
git add pam/package.go
git -c user.name=CI -c user.email=ci@example.com commit -qm changed
if sh scripts/verify-release.sh "$tag" > "$test_dir/rejected.log" 2>&1; then
  echo "accepted changed source under the same tag" >&2
  exit 1
fi
if ! grep -q 'checksum mismatch' "$test_dir/rejected.log"; then
  cat "$test_dir/rejected.log" >&2
  exit 1
fi
echo "Rejected different module contents under the same tag."

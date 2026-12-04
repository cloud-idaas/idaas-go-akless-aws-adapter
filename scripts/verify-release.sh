#!/bin/sh
# Run from the tagged checkout. Resolve and build the public package as a consumer.
set -eu
export GOWORK=off
tag=${1:?release tag required}
sh scripts/release-version.sh "$tag" >/dev/null
module=$(go list -m -f '{{.Path}}')
source_dir=$(git rev-parse --show-toplevel)
consumer_dir=$(mktemp -d)
trap 'rm -rf "$consumer_dir"' EXIT
cd "$consumer_dir"
go mod init example.com/adapter-consumer
go mod edit -require="$module@$tag"

# Give Git's immutable HEAD the release name in a private repository. Ask Go to
# generate the canonical module checksum there, independently of the public proxy.
git init -q --bare source.git
git -C source.git fetch -q --no-tags --depth=1 "$source_dir" "HEAD:refs/tags/$tag"
GIT_CONFIG_COUNT=1 \
GIT_CONFIG_KEY_0="url.$consumer_dir/source.git.insteadOf" \
GIT_CONFIG_VALUE_0="https://$module" \
GIT_ALLOW_PROTOCOL=file GOPROXY=direct GOSUMDB=off \
GOMODCACHE="$consumer_dir/source-cache" GOFLAGS=-modcacherw \
  go mod download "$module"
awk -v module="$module" -v tag="$tag" \
  '$1 == module && $2 == tag && $3 ~ /^h1:/ { found=1 } END { exit !found }' go.sum

# Resolve the public module again without any caller or setup-go cache.
export GOMODCACHE="$consumer_dir/public-cache"
export GOFLAGS="${GOFLAGS:+$GOFLAGS }-modcacherw"
go get "$module/pam@$tag"
resolved=$(go list -m -f '{{.Version}}' "$module")
if [ "$resolved" != "$tag" ]; then
  echo "expected $module@$tag, resolved $resolved" >&2
  exit 1
fi
go build -mod=readonly "$module/pam"
go mod verify

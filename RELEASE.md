# Release procedure

## Prepare the release

1. Publish the Core version required by `go.mod` first.
2. With no local module replacements, update dependencies and verify them:

   ```sh
   GOWORK=off go mod tidy
   GOWORK=off go mod verify
   GOWORK=off go build -mod=readonly ./...
   GOWORK=off go test -mod=readonly -race ./...
   ```

3. Review and commit dependency changes without raising the Go 1.22 floor.
   Align the READMEs and CHANGELOG, review licenses and release contents for
   secrets, and verify the private reporting channel in [SECURITY.md](SECURITY.md).
4. Pass all [CI](.github/workflows/ci.yml) jobs on the exact revision to release.
   Record applicable real-service acceptance separately from offline tests.

## Publish

Run from a clean clone of the public repository. Set `version` to the approved
canonical tag (`vMAJOR.MINOR.PATCH`, optionally with a prerelease suffix) and
`revision` to a verified commit already on its public default branch.
The current module path supports major versions 0 and 1.

```sh
git tag -a "$version" "$revision" -m "$version"
git push https://github.com/cloud-idaas/idaas-go-akless-aws-adapter.git "refs/tags/$version"
```

The Go module is distributed by its Git tag. This repository's CI does not
create tags or Releases. If creating a GitHub Release manually, mark beta,
alpha and RC tags as prereleases. Never move a published tag; fixes use a new
version.

## Verify the published module

Keep `version` set to the published tag and build a fresh consumer outside
the repository, without a workspace or local replacements:

```sh
consumer_dir="$(mktemp -d)"
(
  cd "$consumer_dir"
  GOWORK=off go mod init example.com/aws-adapter-consumer
  GOWORK=off go get "github.com/cloud-idaas/idaas-go-akless-aws-adapter@$version"
  printf 'package main\nimport _ "github.com/cloud-idaas/idaas-go-akless-aws-adapter/pam"\nfunc main() {}\n' > main.go
  GOWORK=off go build -mod=readonly ./...
  GOWORK=off go mod verify
)
```

Verify both the supported minimum and a current patched toolchain before
announcing availability. A local workspace build is not published-version
verification.

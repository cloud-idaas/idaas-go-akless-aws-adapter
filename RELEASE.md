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
sh scripts/release-version.sh "$version"
git tag -a "$version" "$revision" -m "$version"
git push https://github.com/cloud-idaas/idaas-go-akless-aws-adapter.git "refs/tags/$version"
```

The Go module is distributed by its Git tag. The [tag workflow](.github/workflows/release.yml) reruns CI and verifies that a fresh consumer resolves the exact tag, matches the Go module checksum of the checked-out commit, and compiles the published package. GitHub Release creation stays manual. Mark alpha, beta and RC releases as prereleases. Publish fixes under a new tag.

## Verify the published module

From the tagged checkout, run the same consumer check as CI. Both Go 1.22 and stable run this check with an empty module cache and workspace mode disabled:

```sh
sh scripts/verify-release.sh "$version"
```

Verify both the supported minimum and a current patched toolchain before
announcing availability. A local workspace build is not published-version
verification.

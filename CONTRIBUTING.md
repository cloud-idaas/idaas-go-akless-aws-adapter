# Contributing

Keep source and dependencies compatible with Go 1.22. Use a supported,
security-patched Go release for development and production. Keep the English
and Chinese READMEs aligned with the public API.

## Local checks

Run from the repository root:

```sh
gofmt -w .
go mod verify
go build -mod=readonly ./...
go vet ./...
go vet -tags=integration ./...
go test -mod=readonly -race -count=1 -covermode=atomic -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
```

[CI](.github/workflows/ci.yml) runs the Go 1.22 compatibility floor and the
current stable toolchain, enforces 80% statement coverage, and scans reachable
dependency vulnerabilities. The older toolchain checks compatibility, not
production security. The S3 example is excluded from the default package build;
its AWS service dependencies belong in the consuming application.

Integration tests are opt-in (`-tags=integration`, `IDAAS_INTEGRATION=on`)
and require a real IDaaS configuration and AWS role. Regular CI only compiles
this suite. Keep real credentials outside the checkout, and never commit or
log tokens, STS secrets or raw service responses.

## Changes and releases

Keep changes focused and add behavior tests for code changes. Preserve context
cancellation, credential expiration, resource ownership and AWS provider
contracts. Document public changes in [CHANGELOG.md](CHANGELOG.md).

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
Run `sh scripts/test-release-version.sh` to check the tag rules. Follow [RELEASE.md](RELEASE.md) for publishing and consumer verification.
Contributions are licensed under the [Apache License 2.0](LICENSE).

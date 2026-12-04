# Changelog

## [Unreleased]

### Added

- Supply a Core credential provider with `WithCredentialProvider`. The AWS configuration example supports Go 1.22, and the S3 example uses service modules that require Go 1.24.
- Request an optional PAM STS duration with `WithDurationSeconds`, including through `GetAwsCredentialsProviderWithOptions`.

### Fixed

- Handle an already-expired credential in a successful PAM response using `ExpiredPamCredential` (previously `StaleCredentialExpired`).
- Core-backed factories require HTTPS by default and an explicit credential source when switching IDaaS instances. Passing only a nil source returns a configuration error.
- Reject empty OIDC tokens, invalid PAM endpoints and canceled credential requests. The S3 example delegates refresh and strict-mode errors to the adapter.
- Return independent credential copies from both Getters so caller changes cannot corrupt the cache or extend cached credential validity.
- Reject expired credentials consistently in both public Getters and `Retrieve`; preserve the exact PAM expiration when computing refresh windows.
- Preserve typed PAM errors, service codes and request IDs without including response contents in errors.
- Correct the default configuration path and explicit client-secret environment-variable setup.

- Identify direct PAM requests with both the Core SDK and this adapter's repository names and independent module versions. Inherit Core User-Agent diagnostic settings in convenience factories and snapshot validated metadata for explicit/custom HTTP paths via `WithUserAgentConfiguration`; hostname opt-out now applies to adapter requests as well.

### Changed

- Upgrade the required `idaas-go-core-sdk` version to `v0.1.0-beta.4`.
- `GetOIDCToken()` is deprecated and returns an empty string. Obtain tokens directly from the configured Core credential provider when needed.
- `WithFailureMode` configures STS refresh failures. The earlier PAM or STS expiration bounds credential validity. Missing required constructor options return Core `ConfigError`.

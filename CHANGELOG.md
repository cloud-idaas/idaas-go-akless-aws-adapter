# Changelog

## [Unreleased]

### Added

- Request an optional PAM STS duration with `WithDurationSeconds`, including through `GetAwsCredentialsProviderWithOptions`.

### Fixed

- Return independent credential copies from both Getters so caller changes cannot corrupt the cache or extend cached credential validity.
- Reject expired credentials consistently in both public Getters and `Retrieve`; preserve the exact PAM expiration when computing refresh windows.
- Preserve typed PAM errors, service codes and request IDs without including response contents in errors.
- Correct the default configuration path and explicit client-secret environment-variable setup.
- Complete published Core v0.1.0-beta.2 checksums for independent builds.

- Identify direct PAM requests with both the Core SDK and this adapter's repository names and independent module versions. Inherit Core User-Agent diagnostic settings in convenience factories and snapshot validated metadata for explicit/custom HTTP paths via `WithUserAgentConfiguration`; hostname opt-out now applies to adapter requests as well.

### Changed

- Upgrade the Core SDK dependency to the published `v0.1.0-beta.2` version.

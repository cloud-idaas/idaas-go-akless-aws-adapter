# Security policy

## Reporting vulnerabilities

Use [GitHub private vulnerability reporting](https://github.com/cloud-idaas/idaas-go-akless-aws-adapter/security/advisories/new).
Include the affected SDK and dependency versions, impact and a minimal
reproduction using synthetic data. Do not send credentials, customer data
or raw production responses, and do not disclose vulnerabilities in public
issues. Coordinate disclosure with maintainers after remediation is available.

Maintainers must verify the private reporting channel before publication and
provide a confirmed private alternative if that channel is unavailable.
Security fixes target the latest published version; an unreleased branch
is not a supported release.

## Credential handling

Keep native cloud SDK credential objects, adapter credential fields and getter values out of logs and serialized diagnostics.

- Use trusted endpoints, HTTPS and certificate verification.
- Grant the PAM role only the cloud permissions required by the application.
- Keep Go and dependencies supported and security-patched. Go 1.22 is the
  source compatibility floor, not the recommended production runtime.
- Never commit or log IDaaS tokens, access keys, STS secrets or raw responses.
- Caller-supplied credential providers must preserve
  cancellation, expiration and credential protection requirements.

See [RELEASE.md](RELEASE.md) for release checks.

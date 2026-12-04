# idaas-go-akless-aws-adapter

[![Go Version](https://img.shields.io/badge/go-1.22%2B-blue)](https://go.dev/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Development Status](https://img.shields.io/badge/status-Beta-orange)](https://github.com/cloud-idaas/idaas-go-akless-aws-adapter)

[简体中文](README_zh.md) | English

Go SDK for IDaaS (Identity as a Service) AKless AWS Adapter — Enables AK-free authentication for AWS services using IDaaS PAM (Privileged Access Management) to obtain AWS STS temporary credentials.

## How It Works

```
┌──────────┐    OIDC Token    ┌──────────────┐   AWS STS Credentials   ┌─────────────┐
│  IDaaS   │ ──────────────►  │  PAM          │ ──────────────────────► │  AWS        │
│  Core    │                  │  Developer    │   (AccessKeyId,         │  Service    │
│  SDK     │                  │  API          │    SecretAccessKey,     │  (S3, etc.) │
└──────────┘                  └──────────────┘    SessionToken)         └─────────────┘
```

1. The IDaaS Core SDK obtains an **OIDC Token** via machine-to-machine authentication
2. This adapter sends the OIDC Token to the **PAM Developer API** to obtain AWS STS temporary credentials
3. The temporary credentials are used to authenticate with **AWS services** (S3, DynamoDB, Lambda, EC2, SQS, etc.)
4. Credential reads trigger refresh as needed. Core applies jitter to the prefetch and synchronous refresh thresholds.

## Features

- **AK-free Authentication**: Uses OIDC Token to obtain AWS STS temporary credentials via IDaaS PAM
- **AWS SDK Compatible**: Implements `aws.CredentialsProvider` interface, can be used directly with all AWS SDK Go v2 service clients
- **Automatic Credential Refresh**: Built-in credential caching via Core SDK `CachedResultSupplier` with dynamic prefetch
- **Customizable Timeouts**: Supports separate connect and read timeout configuration
- **Simple Integration**: Factory function provides one-line creation of credential providers

## Requirements

- Go >= 1.22. Use a supported, security-patched Go release for production.
- Dependencies:
  - github.com/cloud-idaas/idaas-go-core-sdk v0.1.0-beta.4
  - github.com/aws/aws-sdk-go-v2

## Installation

```bash
go get github.com/cloud-idaas/idaas-go-akless-aws-adapter/pam
```

## Prerequisites

Initialize the IDaaS Core factory before using a convenience constructor. With the explicit constructor, supply your own credential source, PAM endpoint, instance ID and role.

1. Add and configure `idaas-go-core-sdk`, refer to [idaas-go-core-sdk README](https://github.com/cloud-idaas/idaas-go-core-sdk/blob/main/README.md) for details.

2. In the configuration file, set the `scope` to the IDaaS built-in scope for PAM:

   ```json
   {
       "scope": "urn:cloud:idaas:pam|.all"
   }
   ```

3. Complete the IDaaS Core SDK initialization:

   ```go
   import (
       idaasconfig "github.com/cloud-idaas/idaas-go-core-sdk/config"
       "github.com/cloud-idaas/idaas-go-core-sdk/factory"
   )

   cfg, err := idaasconfig.NewConfigReader().LoadWithPriority("")
   if err != nil {
       log.Fatalf("Failed to load IDaaS config: %v", err)
   }
   if err := factory.InitWithConfig(cfg); err != nil {
       log.Fatalf("Failed to initialize IDaaS: %v", err)
   }
   ```

## Quick Start

The provider and AWS configuration example support Go 1.22 with
`github.com/aws/aws-sdk-go-v2/config@v1.29.9`. Run `go test ./...` in
`examples/` to verify credential rotation with that configuration.

The S3 example requires Go 1.24 or later. Install the tested service modules:

```bash
go get github.com/aws/aws-sdk-go-v2/config@v1.33.22 github.com/aws/aws-sdk-go-v2/service/s3@v1.116.1
```

Run `go test ./...` in `examples/s3/` to exercise rotation through an S3 client locally.

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/cloud-idaas/idaas-go-akless-aws-adapter/pam"
    idaasconfig "github.com/cloud-idaas/idaas-go-core-sdk/config"
    "github.com/cloud-idaas/idaas-go-core-sdk/factory"
    awsconfig "github.com/aws/aws-sdk-go-v2/config"
    "github.com/aws/aws-sdk-go-v2/service/s3"
)

func main() {
    // 1. Initialize IDaaS Core SDK
    idaasCfg, err := idaasconfig.NewConfigReader().LoadWithPriority("")
    if err != nil {
        log.Fatalf("Failed to load IDaaS config: %v", err)
    }
    if err := factory.InitWithConfig(idaasCfg); err != nil {
        log.Fatalf("Failed to initialize IDaaS: %v", err)
    }

    // 2. Create AWS credentials provider
    awsProvider, err := pam.GetAwsCredentialsProviderWithOptions("your-role-arn", pam.WithDurationSeconds(1800))
    if err != nil {
        log.Fatalf("Failed to create provider: %v", err)
    }

    // 3. Create AWS SDK config with IDaaS credentials
    cfg, err := awsconfig.LoadDefaultConfig(context.TODO(),
        awsconfig.WithCredentialsProvider(awsProvider),
        awsconfig.WithRegion("us-east-1"),
    )
    if err != nil {
        log.Fatalf("Failed to load config: %v", err)
    }

    // Let PAM apply its refresh window and failure policy on each signing call.
    cfg.Credentials = awsProvider

    // 4. Use any AWS service
    s3Client := s3.NewFromConfig(cfg)
    output, err := s3Client.ListBuckets(context.TODO(), &s3.ListBucketsInput{})
    if err != nil {
        log.Fatalf("Failed to list buckets: %v", err)
    }
    for _, bucket := range output.Buckets {
        fmt.Println(*bucket.Name)
    }
}
```

## API Reference

### Factory

| Function | Return Type | Description |
|----------|-------------|-------------|
| `pam.GetAwsCredentialsProvider(roleArn)` | `(*IDaaSPamAwsCredentialsProvider, error)` | Creates a provider using Core SDK Factory configuration |
| `pam.GetAwsCredentialsProviderWithOptions(roleArn, options...)` | `(*IDaaSPamAwsCredentialsProvider, error)` | Overrides factory defaults, including the requested STS lifetime and refresh failure policy. |

The Core-backed factory requires HTTPS unless Core was initialized with `allowInsecureEndpoint` for development. To switch instances, supply a credential source for the target instance. Explicitly passing only a nil source is a configuration error.

### IDaaSPamAwsCredentialsProvider

| Method | Return Type | Description |
|--------|-------------|-------------|
| `Retrieve(ctx)` | `(aws.Credentials, error)` | Implements `aws.CredentialsProvider`. Returns cached credentials, auto-refreshes if expired |
| `GetCredentials()` | `(*domain.AwsStsCredential, error)` | Returns an independent STS credential copy for custom use |
| `GetCredentialsWithContext(ctx)` | `(*domain.AwsStsCredential, error)` | Same, with caller cancellation and deadline support |
| `GetRoleArn()` | `string` | Returns the configured role ARN |
| `GetOIDCToken()` | `string` | Deprecated; returns an empty string. To obtain a token for an operation, call the Core provider’s `GetCredentialWithContext(ctx)`, check the error, then call `GetAccessToken()` on the returned credential. |
| `GetIdaasInstanceId()` | `string` | Returns the IDaaS instance ID |
| `GetDeveloperApiEndpoint()` | `string` | Returns the Developer API endpoint |
| `GetConnectTimeout()` | `int` | Returns the connect timeout (ms) |
| `GetReadTimeout()` | `int` | Returns the read timeout (ms) |

### Constructor (Advanced)

```go
provider, err := pam.NewIDaaSPamAwsCredentialsProvider(
    pam.WithOidcTokenProvider(oidcTokenProvider),
    pam.WithDeveloperApiEndpoint("https://your-pam-endpoint.example.com"),
    pam.WithIdaasInstanceId("your-instance-id"),
    pam.WithRoleArn("your-role-arn"),
    // pam.WithDurationSeconds(3600), // Optional, 900 to 43200 seconds. Omit to use the service default.
    pam.WithConnectTimeout(5000),  // optional, default 5000ms
    pam.WithReadTimeout(10000),    // optional, default 10000ms
)
```

Use `pam.WithCredentialProvider(coreProvider)` to pass a Core `provider.IDaaSCredentialProvider` directly. An explicit OIDC provider takes precedence in either option order.

## User-Agent

Requests made by this adapter to IDaaS PAM include `idaas-go-core-sdk/<core-version>` and `idaas-go-akless-aws-adapter/<adapter-version>`. Each version comes from its own module build metadata, or an explicit `-ldflags -X` stamp; local source replacements use `0.0.0-dev`.

The convenience factory inherits Core's hostname switch/alias, application name/version, and deployment label. Advanced constructors accept `WithUserAgentConfiguration(*config.HttpConfiguration)` from the Core config package; this option affects only User-Agent metadata. The header is validated and built during construction.

These are direct PAM REST calls, so they do not add an unused `idaas-go-pam-client-sdk` identifier. Core's own Token requests retain the Core identifier; cloud service SDKs continue to control their own request headers.

## Caching and migration

`LoadDefaultConfig` wraps a supplied provider in an additional cache. Set `cfg.Credentials = awsProvider` before constructing service clients so PAM controls refresh timing and error propagation.

Never log a formatted or serialized cloud SDK credential object.

The earliest supplied deadline from PAM `accessCredentialExpiresAt` and STS `expiration` governs credential validity. An already-expired PAM response fails the refresh with `ExpiredPamCredential`. `WithFailureMode(enums.FailureModeStrict)` propagates errors in the waiting phase. `FailureModeLenient` permits fallback to a still-valid cached credential. Omitting the option preserves the existing policy.

Missing required constructor options return Core `ConfigError`. For a PAM request failure, use `errors.As` to inspect the service code and request ID on Core `ClientError` or `ServerError`.

## Environment Variables

| Variable | Description |
|----------|-------------|
| `CLOUD_IDAAS_CONFIG_PATH` | Path to the IDaaS configuration file. Defaults to `~/.cloud_idaas/client-config.json` |
| `IDAAS_CLIENT_SECRET` | Example secret variable; set `authnConfiguration.clientSecretEnvVarName` to `IDAAS_CLIENT_SECRET` in the config file. The variable name is explicit, not inferred |

## Support and Feedback

- **Issues**: [Submit an Issue](https://github.com/cloud-idaas/idaas-go-akless-aws-adapter/issues)

## License

This project is licensed under the [Apache License 2.0](LICENSE).

## Contributing and releases

See [CONTRIBUTING.md](CONTRIBUTING.md) for development checks,
[SECURITY.md](SECURITY.md) for private vulnerability reporting, and
[RELEASE.md](RELEASE.md) for the release procedure.

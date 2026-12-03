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
4. Credentials are **automatically cached and refreshed** before expiration (dynamic prefetch at 1/3 remaining lifetime)

## Features

- **AK-free Authentication**: Uses OIDC Token to obtain AWS STS temporary credentials via IDaaS PAM
- **AWS SDK Compatible**: Implements `aws.CredentialsProvider` interface, can be used directly with all AWS SDK Go v2 service clients
- **Automatic Credential Refresh**: Built-in credential caching via Core SDK `CachedResultSupplier` with dynamic prefetch
- **Customizable Timeouts**: Supports separate connect and read timeout configuration
- **Simple Integration**: Factory function provides one-line creation of credential providers

## Requirements

- Go >= 1.22. Use a supported, security-patched Go release for production.
- Dependencies:
  - github.com/cloud-idaas/idaas-go-core-sdk
  - github.com/aws/aws-sdk-go-v2

## Installation

```bash
go get github.com/cloud-idaas/idaas-go-akless-aws-adapter
```

## Prerequisites

This SDK depends on [idaas-go-core-sdk](https://github.com/cloud-idaas/idaas-go-core-sdk). You need to complete the IDaaS Core SDK initialization before using this adapter.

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
   if err := factory.GetInstance().Initialize(cfg); err != nil {
       log.Fatalf("Failed to initialize IDaaS: %v", err)
   }
   ```

## Quick Start

The S3 example also needs the AWS configuration and S3 service modules. Install
them in your application module before building the example:

```bash
go get github.com/aws/aws-sdk-go-v2/config github.com/aws/aws-sdk-go-v2/service/s3
```

Choose service-module versions compatible with your application's Go toolchain;
their minimum Go versions are independent of this adapter's Go 1.22 floor.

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
    if err := factory.GetInstance().Initialize(idaasCfg); err != nil {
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

### IDaaSPamAwsCredentialsProvider

| Method | Return Type | Description |
|--------|-------------|-------------|
| `Retrieve(ctx)` | `(aws.Credentials, error)` | Implements `aws.CredentialsProvider`. Returns cached credentials, auto-refreshes if expired |
| `GetCredentials()` | `(*domain.AwsStsCredential, error)` | Returns an independent STS credential copy for custom use |
| `GetCredentialsWithContext(ctx)` | `(*domain.AwsStsCredential, error)` | Same, with caller cancellation and deadline support |
| `GetRoleArn()` | `string` | Returns the configured role ARN |
| `GetOIDCToken()` | `string` | Returns the last used OIDC token |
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

## User-Agent

Requests made by this adapter to IDaaS PAM include `idaas-go-core-sdk/<core-version>` and `idaas-go-akless-aws-adapter/<adapter-version>`. Each version comes from its own module build metadata, or an explicit `-ldflags -X` stamp; local source replacements use `0.0.0-dev`.

The convenience factory inherits Core's hostname switch/alias, application name/version, and deployment label. Advanced constructors accept `WithUserAgentConfiguration(*config.HttpConfiguration)` from the Core config package; this option affects only User-Agent metadata. Existing timeout and TLS options retain their meanings. The header is validated and frozen during construction, including when a custom HTTP client is used.

These are direct PAM REST calls, so they do not add an unused `idaas-go-pam-client-sdk` identifier. Core's own Token requests retain the Core identifier; cloud service SDKs continue to control their own request headers.

All credential retrieval methods reject expired credentials with `StaleCredentialExpired`. A failed refresh may return cached credentials only before their expiration. PAM non-2xx responses produce Core `ClientError` (below 500) or `ServerError` (500 and above), retaining the service error code and request ID; `PamApiError` is the fallback code. Error messages include the HTTP status without echoing the response body.

## Environment Variables

| Variable | Description |
|----------|-------------|
| `CLOUD_IDAAS_CONFIG_PATH` | Path to the IDaaS configuration file. Defaults to `~/.cloud_idaas/client-config.json` |
| `IDAAS_CLIENT_SECRET` | Example secret variable; set `authnConfiguration.clientSecretEnvVarName` to `IDAAS_CLIENT_SECRET` in the config file. The variable name is explicit, not inferred |

## Support and Feedback

- **Email**: cloudidaas@list.alibaba-inc.com
- **Issues**: [Submit an Issue](https://github.com/cloud-idaas/idaas-go-akless-aws-adapter/issues)

## License

This project is licensed under the [Apache License 2.0](LICENSE).

## Contributing and releases

See [CONTRIBUTING.md](CONTRIBUTING.md) for development checks,
[SECURITY.md](SECURITY.md) for private vulnerability reporting, and
[RELEASE.md](RELEASE.md) for the release procedure.

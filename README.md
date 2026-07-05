# idaas-go-akless-aws-adapter

[![Go Version](https://img.shields.io/badge/go-1.25%2B-blue)](https://go.dev/)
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
4. Credentials are **automatically cached and refreshed** before expiration (3-minute proactive buffer)

## Features

- **AK-free Authentication**: Uses OIDC Token to obtain AWS STS temporary credentials via IDaaS PAM
- **AWS SDK Compatible**: Implements `aws.CredentialsProvider` interface, can be used directly with all AWS SDK Go v2 service clients
- **Automatic Credential Refresh**: Built-in credential caching with proactive refresh before expiration
- **Simple Integration**: Factory function provides one-line creation of credential providers

## Requirements

- Go >= 1.25
- Dependencies:
  - github.com/aliyun/idaas-go-core-sdk
  - github.com/aws/aws-sdk-go-v2

## Installation

```bash
go get github.com/aliyun/idaas-go-akless-aws-adapter
```

## Quick Start

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/aliyun/idaas-go-akless-aws-adapter/pam"
    "github.com/aliyun/idaas-go-core-sdk/factory"
    "github.com/aws/aws-sdk-go-v2/config"
    "github.com/aws/aws-sdk-go-v2/service/s3"
)

func main() {
    // 1. Initialize IDaaS Core SDK
    f := factory.GetInstance()
    if err := f.Initialize(nil); err != nil {
        log.Fatalf("Failed to initialize IDaaS: %v", err)
    }

    // 2. Create AWS credentials provider
    awsProvider, err := pam.NewAwsCredentialsProvider("your-role-arn")
    if err != nil {
        log.Fatalf("Failed to create provider: %v", err)
    }

    // 3. Create AWS SDK config with IDaaS credentials
    cfg, err := config.LoadDefaultConfig(context.TODO(),
        config.WithCredentialsProvider(awsProvider),
        config.WithRegion("us-east-1"),
    )
    if err != nil {
        log.Fatalf("Failed to load config: %v", err)
    }

    // 4. Use any AWS service
    s3Client := s3.NewFromConfig(cfg)
    output, _ := s3Client.ListBuckets(context.TODO(), &s3.ListBucketsInput{})
    for _, bucket := range output.Buckets {
        fmt.Println(*bucket.Name)
    }
}
```

## API Reference

### Factory

| Function | Return Type | Description |
|----------|-------------|-------------|
| `pam.NewAwsCredentialsProvider(roleArn)` | `(*IDaaSPamAwsCredentialsProvider, error)` | Creates a provider using Core SDK Factory configuration |

### IDaaSPamAwsCredentialsProvider

| Method | Return Type | Description |
|--------|-------------|-------------|
| `Retrieve(ctx)` | `(aws.Credentials, error)` | Implements `aws.CredentialsProvider`. Returns cached credentials, auto-refreshes if expired |
| `GetStsCredential()` | `(*AwsStsCredential, error)` | Returns the raw STS credential for custom use |

### Constructor (Advanced)

```go
provider := pam.NewIDaaSPamAwsCredentialsProvider(
    idaasCredProvider,    // provider.IDaaSCredentialProvider from Core SDK
    "https://your-pam-endpoint.example.com",
    "your-instance-id",
    "your-role-arn",
)
```

## Support and Feedback

- **Email**: cloudidaas@list.alibaba-inc.com
- **Issues**: Please submit an Issue for questions or suggestions

## License

This project is licensed under the [Apache License 2.0](LICENSE).

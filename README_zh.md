# idaas-go-akless-aws-adapter

[![Go Version](https://img.shields.io/badge/go-1.25%2B-blue)](https://go.dev/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Development Status](https://img.shields.io/badge/status-Beta-orange)](https://github.com/cloud-idaas/idaas-go-akless-aws-adapter)

简体中文 | [English](README.md)

IDaaS（身份即服务）AKless AWS 适配器的 Go SDK —— 通过 IDaaS PAM（特权访问管理）获取 AWS STS 临时凭证，实现无 AccessKey 访问 AWS 服务。

## 工作原理

```
┌──────────┐    OIDC Token    ┌──────────────┐   AWS STS 临时凭证       ┌─────────────┐
│  IDaaS   │ ──────────────►  │  PAM          │ ──────────────────────► │  AWS        │
│  Core    │                  │  Developer    │   (AccessKeyId,         │  服务       │
│  SDK     │                  │  API          │    SecretAccessKey,     │  (S3 等)    │
└──────────┘                  └──────────────┘    SessionToken)         └─────────────┘
```

1. IDaaS Core SDK 通过机器对机器认证获取 **OIDC Token**
2. 本适配器将 OIDC Token 发送到 **PAM Developer API** 获取 AWS STS 临时凭证
3. 临时凭证用于 **AWS 服务** 认证（S3、DynamoDB、Lambda、EC2、SQS 等）
4. 凭证在过期前 **自动缓存和刷新**（动态预取，剩余有效期的 1/3 时触发）

## 功能特性

- **免 AK 认证**：使用 OIDC Token 通过 IDaaS PAM 获取 AWS STS 临时凭证
- **AWS SDK 兼容**：实现 `aws.CredentialsProvider` 接口，可直接用于所有 AWS SDK Go v2 服务客户端
- **自动凭证刷新**：基于 Core SDK `CachedResultSupplier` 的内置凭证缓存，动态预取刷新
- **可自定义超时**：支持独立配置连接超时和读取超时
- **简单集成**：工厂函数一行代码创建凭证提供器

## 环境要求

- Go >= 1.25
- 依赖：
  - github.com/cloud-idaas/idaas-go-core-sdk
  - github.com/aws/aws-sdk-go-v2

## 安装

```bash
go get github.com/cloud-idaas/idaas-go-akless-aws-adapter
```

## 前置准备

本 SDK 依赖 [idaas-go-core-sdk](https://github.com/cloud-idaas/idaas-go-core-sdk)，使用本适配器前需要先完成 IDaaS Core SDK 的初始化。

1. 添加并配置 `idaas-go-core-sdk`，详情参见 [idaas-go-core-sdk README](https://github.com/cloud-idaas/idaas-go-core-sdk/blob/main/README_zh.md)。

2. 在配置文件中，将 `scope` 设置为 IDaaS PAM 内置 scope：

   ```json
   {
       "scope": "urn:cloud:idaas:pam|.all"
   }
   ```

3. 完成 IDaaS Core SDK 初始化：

   ```go
   import (
       idaasconfig "github.com/cloud-idaas/idaas-go-core-sdk/config"
       "github.com/cloud-idaas/idaas-go-core-sdk/factory"
   )

   cfg, err := idaasconfig.NewConfigReader().LoadWithPriority("")
   if err != nil {
       log.Fatalf("加载 IDaaS 配置失败: %v", err)
   }
   if err := factory.GetInstance().Initialize(cfg); err != nil {
       log.Fatalf("初始化 IDaaS 失败: %v", err)
   }
   ```

## 快速开始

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
    // 1. 初始化 IDaaS Core SDK
    idaasCfg, err := idaasconfig.NewConfigReader().LoadWithPriority("")
    if err != nil {
        log.Fatalf("加载 IDaaS 配置失败: %v", err)
    }
    if err := factory.GetInstance().Initialize(idaasCfg); err != nil {
        log.Fatalf("初始化 IDaaS 失败: %v", err)
    }

    // 2. 创建 AWS 凭证提供器
    awsProvider, err := pam.GetAwsCredentialsProvider("your-role-arn")
    if err != nil {
        log.Fatalf("创建凭证提供器失败: %v", err)
    }

    // 3. 创建 AWS SDK 配置
    cfg, err := awsconfig.LoadDefaultConfig(context.TODO(),
        awsconfig.WithCredentialsProvider(awsProvider),
        awsconfig.WithRegion("us-east-1"),
    )
    if err != nil {
        log.Fatalf("加载 AWS 配置失败: %v", err)
    }

    // 4. 使用任意 AWS 服务
    s3Client := s3.NewFromConfig(cfg)
    output, _ := s3Client.ListBuckets(context.TODO(), &s3.ListBucketsInput{})
    for _, bucket := range output.Buckets {
        fmt.Println(*bucket.Name)
    }
}
```

## API 参考

### 工厂函数

| 函数 | 返回类型 | 描述 |
|------|----------|------|
| `pam.GetAwsCredentialsProvider(roleArn)` | `(*IDaaSPamAwsCredentialsProvider, error)` | 使用 Core SDK 工厂配置创建凭证提供器 |

### IDaaSPamAwsCredentialsProvider

| 方法 | 返回类型 | 描述 |
|------|----------|------|
| `Retrieve(ctx)` | `(aws.Credentials, error)` | 实现 `aws.CredentialsProvider` 接口，返回缓存的凭证，过期时自动刷新 |
| `GetCredentials()` | `(*domain.AwsStsCredential, error)` | 返回原始 STS 凭证 |
| `GetRoleArn()` | `string` | 返回配置的角色 ARN |
| `GetOIDCToken()` | `string` | 返回最近使用的 OIDC Token |
| `GetIdaasInstanceId()` | `string` | 返回 IDaaS 实例 ID |
| `GetDeveloperApiEndpoint()` | `string` | 返回 Developer API 端点 |
| `GetConnectTimeout()` | `int` | 返回连接超时时间（毫秒） |
| `GetReadTimeout()` | `int` | 返回读取超时时间（毫秒） |

### 构造函数（高级用法）

```go
provider, err := pam.NewIDaaSPamAwsCredentialsProvider(
    pam.WithOidcTokenProvider(oidcTokenProvider),
    pam.WithDeveloperApiEndpoint("https://your-pam-endpoint.example.com"),
    pam.WithIdaasInstanceId("your-instance-id"),
    pam.WithRoleArn("your-role-arn"),
    pam.WithConnectTimeout(5000),  // 可选，默认 5000ms
    pam.WithReadTimeout(10000),    // 可选，默认 10000ms
)
```

## 环境变量

| 变量 | 描述 |
|------|------|
| `CLOUD_IDAAS_CONFIG_PATH` | IDaaS 配置文件路径，默认从当前目录中加载 `cloud_idaas.json` |
| `IDAAS_CLIENT_SECRET` | IDaaS 认证的客户端密钥，建议通过环境变量传递而非写入配置文件 |

## 支持与反馈

- **邮箱**：cloudidaas@list.alibaba-inc.com
- **问题反馈**：[提交 Issue](https://github.com/cloud-idaas/idaas-go-akless-aws-adapter/issues)

## 许可证

本项目基于 [Apache License 2.0](LICENSE) 许可证授权。

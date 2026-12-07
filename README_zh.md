# idaas-go-akless-aws-adapter

[![Go Version](https://img.shields.io/badge/go-1.22%2B-blue)](https://go.dev/)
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
4. 读取凭据时检查是否需要刷新。Core 为预取和同步刷新窗口的起点加入随机偏移。

## 功能特性

- **免 AK 认证**：使用 OIDC Token 通过 IDaaS PAM 获取 AWS STS 临时凭证
- **AWS SDK 兼容**：实现 `aws.CredentialsProvider` 接口，可直接用于所有 AWS SDK Go v2 服务客户端
- **自动凭证刷新**：基于 Core SDK `CachedResultSupplier` 的内置凭证缓存，动态预取刷新
- **可自定义超时**：支持独立配置连接超时和读取超时
- **简单集成**：工厂函数一行代码创建凭证提供器

## 环境要求

- Go >= 1.22。生产环境请使用仍受支持且已安装安全补丁的 Go 版本。
- 依赖：
  - 本分支依赖 Go Core `v0.1.1-beta.0` 提供的 `factory.GetProxyConfig` 和 `http.NewDefaultHttpClientWithProxy`。本地联调可用 Go workspace 引入两个 SDK 模块；公开的 `v0.1.0-beta.4` 尚未包含这些接口。
  - 凭据缓存通过 Core 的 `CacheError.Is` 识别带刷新失败原因的过期错误。覆盖依赖或更新 vendor 时，请保持与所声明 Core 版本一致。
  - github.com/aws/aws-sdk-go-v2

## 安装

```bash
go get github.com/cloud-idaas/idaas-go-akless-aws-adapter/pam
```

## 前置准备

使用便捷工厂前需初始化 IDaaS Core。使用显式构造器时，可直接传入凭据源、PAM 端点、实例 ID 和角色。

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
       "github.com/cloud-idaas/idaas-go-core-sdk/factory"
   )

   if err := factory.Init(); err != nil {
       log.Fatalf("初始化 IDaaS 失败: %v", err)
   }
   ```

## 快速开始

适配器及 AWS 配置示例支持 Go 1.22，使用 `github.com/aws/aws-sdk-go-v2/config@v1.29.9`。在 `examples/` 目录运行 `go test ./...` 可验证此配置下的凭据轮转。

S3 示例要求 Go 1.24 或更高版本。可在应用模块安装已验证的依赖组合：

```bash
go get github.com/aws/aws-sdk-go-v2/config@v1.33.22 github.com/aws/aws-sdk-go-v2/service/s3@v1.116.1
```

在 `examples/s3/` 目录运行 `go test ./...` 可在本地验证 S3 客户端的凭据轮转。

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/cloud-idaas/idaas-go-akless-aws-adapter/pam"
    "github.com/cloud-idaas/idaas-go-core-sdk/factory"
    awsconfig "github.com/aws/aws-sdk-go-v2/config"
    "github.com/aws/aws-sdk-go-v2/service/s3"
)

func main() {
    if err := run(); err != nil {
        log.Fatal(err)
    }
}

func run() error {
    // 1. 初始化 IDaaS Core SDK
    if err := factory.Init(); err != nil {
        return fmt.Errorf("初始化 IDaaS 失败: %w", err)
    }

    // 2. 创建 AWS 凭证提供器
    awsProvider, err := pam.GetAwsCredentialsProviderWithOptions("your-role-arn", pam.WithDurationSeconds(1800))
    if err != nil {
        return fmt.Errorf("创建凭证提供器失败: %w", err)
    }
    defer func() {
        if err := awsProvider.Close(); err != nil {
            log.Printf("Close AWS credentials provider: %v", err)
        }
    }()

    // 3. 创建 AWS SDK 配置
    cfg, err := awsconfig.LoadDefaultConfig(context.TODO(),
        awsconfig.WithCredentialsProvider(awsProvider),
        awsconfig.WithRegion("us-east-1"),
    )
    if err != nil {
        return fmt.Errorf("加载 AWS 配置失败: %w", err)
    }

    // 让 PAM 的提前刷新和失败策略在每次签名时生效。
    cfg.Credentials = awsProvider

    // 4. 使用任意 AWS 服务
    s3Client := s3.NewFromConfig(cfg)
    output, err := s3Client.ListBuckets(context.TODO(), &s3.ListBucketsInput{})
    if err != nil {
        return fmt.Errorf("列举 bucket 失败: %w", err)
    }
    for _, bucket := range output.Buckets {
        fmt.Println(*bucket.Name)
    }
    return nil
}
```

## API 参考

### 工厂函数

| 函数 | 返回类型 | 描述 |
|------|----------|------|
| `pam.GetAwsCredentialsProvider(roleArn)` | `(*IDaaSPamAwsCredentialsProvider, error)` | 使用 Core SDK 工厂配置创建凭证提供器 |
| `pam.GetAwsCredentialsProviderWithOptions(roleArn, options...)` | `(*IDaaSPamAwsCredentialsProvider, error)` | 在工厂默认值基础上覆盖超时、TLS 校验、代理配置、STS 有效期与刷新失败策略。 |

便捷工厂继承 Core 的 `httpConfiguration`（`connectTimeout`、`readTimeout`）与 `factory.GetProxyConfig()` 代理快照（`useHttpsProxy`/`httpsProxy`、`useEnvProxy` 或环境变量 `IDAAS_USE_HTTPS_PROXY`/`HTTPS_PROXY`）。默认要求 HTTPS；开发环境使用 HTTP 须在初始化 Core 时显式启用 `allowInsecureEndpoint`。切换实例时需提供该实例的凭据源。只显式传入 nil 凭据源会返回配置错误。

使用环境代理时设置 `IDAAS_USE_HTTPS_PROXY=true` 和 `HTTPS_PROXY`。Core 忽略通用 `NO_PROXY` 规则，并对实例元数据地址（含 EC2 IPv6 地址）直连。默认 Core 客户端提供已解析的路由；自定义 Core 客户端自行管理路由；要让 PAM 复用其 CA、跟踪或连接池配置，请通过 `WithHttpClient` 显式传入该客户端。内置 PAM 客户端默认校验证书，只有显式传入 `WithUnsafeIgnoreSSLCert(true)` 才跳过校验；生产环境请保持证书校验开启。

通过工厂创建时，省略 `WithUseEnvProxy` 即可保留继承的代理路由。传入 `WithUseEnvProxy(false)` 会清空继承的文件代理并选择直连，后续选项可通过启用显式代理并设置地址来恢复代理路由。

### IDaaSPamAwsCredentialsProvider

| 方法 | 返回类型 | 描述 |
|------|----------|------|
| `Retrieve(ctx)` | `(aws.Credentials, error)` | 实现 `aws.CredentialsProvider` 接口，返回缓存的凭证，过期时自动刷新 |
| `GetCredentials()` | `(*domain.AwsStsCredential, error)` | 返回 STS 凭证的独立副本，修改副本不会影响缓存 |
| `GetCredentialsWithContext(ctx)` | `(*domain.AwsStsCredential, error)` | 同上，支持调用方取消及截止时间 |
| `GetRoleArn()` | `string` | 返回配置的角色 ARN |
| `GetOIDCToken()` | `string` | 已废弃，返回空字符串。操作确需令牌时，调用 Core 凭据源的 `GetCredentialWithContext(ctx)`，检查错误后，从返回的凭据调用 `GetAccessToken()`。 |
| `GetIdaasInstanceId()` | `string` | 返回 IDaaS 实例 ID |
| `GetDeveloperApiEndpoint()` | `string` | 返回 Developer API 端点 |
| `GetConnectTimeout()` | `int` | 返回连接超时时间（毫秒） |
| `GetReadTimeout()` | `int` | 返回读取超时时间（毫秒） |
| `Close()` | `error` | 释放空闲 HTTP 连接与缓存资源（幂等） |

### 构造函数（高级用法）

```go
provider, err := pam.NewIDaaSPamAwsCredentialsProvider(
    pam.WithOidcTokenProvider(oidcTokenProvider),
    pam.WithDeveloperApiEndpoint("https://your-pam-endpoint.example.com"),
    pam.WithIdaasInstanceId("your-instance-id"),
    pam.WithRoleArn("your-role-arn"),
    // pam.WithDurationSeconds(3600), // 可选，900 至 43200 秒。省略时使用服务端默认值。
    pam.WithConnectTimeout(5000),  // 可选，默认 5000ms
    pam.WithReadTimeout(10000),    // 可选，默认 10000ms
    pam.WithUnsafeIgnoreSSLCert(false),
    // pam.WithHttpsProxy("http://proxy.example.com:3128"),
)
```

多实例调用可传 `pam.WithCredentialProvider(coreProvider)`，直接使用 Core 的 `provider.IDaaSCredentialProvider`。若同时指定 OIDC 提供者，优先使用 OIDC 提供者，与选项顺序无关。

注入 HTTP 客户端时，超时查询方法返回 Provider 的配置值，实际请求使用注入客户端的超时。所有使用方停止取证后再调用 `Close()`。

## User-Agent

适配器向 IDaaS PAM 发出的请求包含 `idaas-go-core-sdk/<Core版本>` 和 `idaas-go-akless-aws-adapter/<适配器自身版本>`。各组件独立读取模块构建版本或显式 `-ldflags -X` 注入值；本地源码替换显示 `0.0.0-dev`。

便捷工厂继承 Core 的 hostname 开关／别名、应用名／版本和部署标签。高级构造器可传入 `WithUserAgentConfiguration(*config.HttpConfiguration)`，类型来自 Core 的 config 包；该选项仅设置 User-Agent 元数据，请求头在构造时校验并生成。

适配器直接调用 PAM REST，不添加未使用的 `idaas-go-pam-client-sdk` 标识。Core 取票请求保留 Core 标识，云服务 SDK 的业务请求头仍由对应官方 SDK 管理。

## 缓存与迁移

`LoadDefaultConfig` 会为传入的凭据提供者再建一层缓存。在创建服务客户端前设置 `cfg.Credentials = awsProvider`，这样仍由 PAM 决定何时刷新及传播错误。

请勿将云 SDK 原生凭据对象整体格式化或序列化到日志中。

可向构造函数或 `GetAwsCredentialsProviderWithOptions` 传入 `pam.WithHttpClient(client)`，在 PAM 请求中复用已有的 Core HTTP 客户端。调用方负责该客户端的生命周期、代理、TLS 和超时。省略此选项或传入 nil 时，Provider 创建并管理默认客户端。请为注入客户端设置超时，或向 `Retrieve` 传入有截止时间的上下文。返回 Core SDK 错误可保留详细传输分类；其他客户端错误使用通用诊断，避免暴露 URL 和凭据。

以 PAM `accessCredentialExpiresAt` 和 STS `expiration` 中已提供字段的最早时间作为有效期。PAM 返回已过期凭据时，本次刷新以 `ExpiredPamCredential` 失败。`WithFailureMode(enums.FailureModeStrict)` 在等待刷新阶段传播错误，`FailureModeLenient` 允许在刷新失败时使用仍有效的缓存凭证。省略该选项时沿用原有策略。

构造提供者时缺少必填参数会返回 Core `ConfigError`。PAM 请求失败时，可通过 `errors.As` 检查 Core `ClientError` 或 `ServerError` 的业务码和请求 ID。

## 环境变量

| 变量 | 描述 |
|------|------|
| `CLOUD_IDAAS_CONFIG_PATH` | IDaaS 配置文件路径，默认加载 `~/.cloud_idaas/client-config.json` |
| `IDAAS_CLIENT_SECRET` | 密钥环境变量示例；需在配置文件中显式设置 `authnConfiguration.clientSecretEnvVarName` 为 `IDAAS_CLIENT_SECRET`，不会自动推断变量名 |

## 支持与反馈

- **问题反馈**：[提交 Issue](https://github.com/cloud-idaas/idaas-go-akless-aws-adapter/issues)

## 许可证

本项目基于 [Apache License 2.0](LICENSE) 许可证授权。

## 贡献与发布

开发检查见 [CONTRIBUTING.md](CONTRIBUTING.md)，私密漏洞报告方式见
[SECURITY.md](SECURITY.md)，发布步骤见 [RELEASE.md](RELEASE.md)。

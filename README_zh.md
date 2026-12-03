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
4. 凭证在过期前 **自动缓存和刷新**（动态预取，剩余有效期的 1/3 时触发）

## 功能特性

- **免 AK 认证**：使用 OIDC Token 通过 IDaaS PAM 获取 AWS STS 临时凭证
- **AWS SDK 兼容**：实现 `aws.CredentialsProvider` 接口，可直接用于所有 AWS SDK Go v2 服务客户端
- **自动凭证刷新**：基于 Core SDK `CachedResultSupplier` 的内置凭证缓存，动态预取刷新
- **可自定义超时**：支持独立配置连接超时和读取超时
- **简单集成**：工厂函数一行代码创建凭证提供器

## 环境要求

- Go >= 1.22。生产环境请使用仍受支持且已安装安全补丁的 Go 版本。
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

S3 示例还需要 AWS 配置和 S3 服务模块。在应用模块中安装后再编译示例：

```bash
go get github.com/aws/aws-sdk-go-v2/config github.com/aws/aws-sdk-go-v2/service/s3
```

服务模块有各自的最低 Go 版本要求，请选择与应用工具链兼容的版本；本适配器仍支持 Go 1.22。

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
    awsProvider, err := pam.GetAwsCredentialsProviderWithOptions("your-role-arn", pam.WithDurationSeconds(1800))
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
    output, err := s3Client.ListBuckets(context.TODO(), &s3.ListBucketsInput{})
    if err != nil {
        log.Fatalf("列举 bucket 失败: %v", err)
    }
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
| `GetCredentials()` | `(*domain.AwsStsCredential, error)` | 返回 STS 凭证的独立副本，修改副本不会影响缓存 |
| `GetCredentialsWithContext(ctx)` | `(*domain.AwsStsCredential, error)` | 同上，支持调用方取消及截止时间 |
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
    // pam.WithDurationSeconds(3600), // 可选，900 至 43200 秒。省略时使用服务端默认值。
    pam.WithConnectTimeout(5000),  // 可选，默认 5000ms
    pam.WithReadTimeout(10000),    // 可选，默认 10000ms
)
```

## User-Agent

适配器向 IDaaS PAM 发出的请求包含 `idaas-go-core-sdk/<Core版本>` 和 `idaas-go-akless-aws-adapter/<适配器自身版本>`。各组件独立读取模块构建版本或显式 `-ldflags -X` 注入值；本地源码替换显示 `0.0.0-dev`。

便捷工厂继承 Core 的 hostname 开关／别名、应用名／版本和部署标签。高级构造器可传入 `WithUserAgentConfiguration(*config.HttpConfiguration)`，类型来自 Core 的 config 包；此选项仅控制 UA，既有超时及 TLS 选项语义不变。UA 在构造时校验并生成快照，自定义 HTTP 路径同样携带。

适配器直接调用 PAM REST，不添加未使用的 `idaas-go-pam-client-sdk` 标识。Core 取票请求保留 Core 标识，云服务 SDK 的业务请求头仍由对应官方 SDK 管理。

所有凭证读取入口都会以 `StaleCredentialExpired` 拒绝过期凭证；刷新失败时只允许回退尚未过期的缓存。PAM 非 2xx 响应返回 Core 的 `ClientError`（低于 500）或 `ServerError`（500 及以上），保留服务端业务码和请求 ID；无业务码时使用 `PamApiError`。错误消息包含 HTTP 状态码，不回显响应体。

## 环境变量

| 变量 | 描述 |
|------|------|
| `CLOUD_IDAAS_CONFIG_PATH` | IDaaS 配置文件路径，默认加载 `~/.cloud_idaas/client-config.json` |
| `IDAAS_CLIENT_SECRET` | 密钥环境变量示例；需在配置文件中显式设置 `authnConfiguration.clientSecretEnvVarName` 为 `IDAAS_CLIENT_SECRET`，不会自动推断变量名 |

## 支持与反馈

- **邮箱**：cloudidaas@list.alibaba-inc.com
- **问题反馈**：[提交 Issue](https://github.com/cloud-idaas/idaas-go-akless-aws-adapter/issues)

## 许可证

本项目基于 [Apache License 2.0](LICENSE) 许可证授权。

## 贡献与发布

开发检查见 [CONTRIBUTING.md](CONTRIBUTING.md)，私密漏洞报告方式见
[SECURITY.md](SECURITY.md)，发布步骤见 [RELEASE.md](RELEASE.md)。

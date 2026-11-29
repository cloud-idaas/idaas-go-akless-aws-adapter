//go:build integration

// 集成测试：连接真实 IDaaS 环境与 PAM Developer API，端到端验证 AWS akless 链路
// （OIDC Token → PAM 换取 AWS STS → 用 SigV4 真打一次 AWS STS GetCallerIdentity）。
//
// 默认不参与常规 `go test ./...`，需显式开启：
//
//	export CLOUD_IDAAS_CONFIG_PATH=/abs/path/cloud_idaas.json   # 或把配置放仓库根 cloud_idaas.json
//	export IDAAS_CLIENT_SECRET='<client 密钥>'                   # 配置里 clientSecretEnvVarName 指向的名字
//	export AWS_ROLE_ARN='arn:aws:iam::<uid>:role/<name>'        # PAM 中配置的 AWS 账号角色 ARN（兼容旧名 IDAAS_ROLE_ARN）
//	go test -tags=integration ./pam/ -run TestIntegration -v -timeout 5m
//
// 其中 TestIntegration_ConfigWiring 不访问网络，可先单独跑它确认"配置本身对不对"：
//
//	IDAAS_INTEGRATION=on go test -tags=integration ./pam/ -run TestIntegration_ConfigWiring -v
package pam

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-akless-aws-adapter/domain"
	idaasconfig "github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

// integrationEnabled 集成测试开关。
func integrationEnabled() bool { return os.Getenv("IDAAS_INTEGRATION") == "on" }

// requireIntegration 前置校验：开关关闭则 Skip；开启则校验缺项、加载真实配置并重建工厂。
// 缺什么就 Fatal 出可执行的补齐指令，不让人猜。
func requireIntegration(t *testing.T) (*idaasconfig.IDaaSClientConfig, string) {
	t.Helper()

	if !integrationEnabled() {
		t.Skip("集成测试未开启：加 -tags=integration 并 export IDAAS_INTEGRATION=on")
	}

	roleArn := firstNonEmpty(os.Getenv("AWS_ROLE_ARN"), os.Getenv("IDAAS_ROLE_ARN"))
	if roleArn == "" {
		t.Fatal("缺 AWS_ROLE_ARN：PAM 中配置的 AWS 账号角色 ARN，" +
			"形如 arn:aws:iam::<uid>:role/<name>（兼容旧名 IDAAS_ROLE_ARN）")
	}
	if !strings.HasPrefix(roleArn, "arn:aws:iam::") {
		t.Logf("警告：AWS_ROLE_ARN 不是标准 AWS IAM role ARN 形态：%s", roleArn)
	}

	cfg := loadRealConfig(t)

	if msg := missingCredentialInputs(cfg); msg != "" {
		t.Fatal(msg)
	}

	// 同包单测可能已把进程级工厂置为已初始化；先 Reset 再用真实配置重建，
	// 避免"改了配置看起来没生效"的误诊断。
	factory.Reset()
	if err := factory.InitWithConfig(cfg); err != nil {
		t.Fatalf("初始化核心 SDK 工厂失败：%v", err)
	}
	return cfg, roleArn
}

// loadRealConfig 加载真实 IDaaS 配置（只解析校验，不初始化工厂、不访问网络）。
func loadRealConfig(t *testing.T) *idaasconfig.IDaaSClientConfig {
	t.Helper()
	cfgPath := findLocalConfigPath()
	cfg, err := idaasconfig.NewConfigReader().LoadWithPriority(cfgPath)
	if err != nil {
		t.Fatalf("加载 IDaaS 配置失败（path=%q）：%v\n"+
			"请把真实配置放到仓库根 cloud_idaas.json，或 export CLOUD_IDAAS_CONFIG_PATH=/abs/path/cloud_idaas.json"+
			"（两者都不给则回退核心 SDK 默认链 ~/.cloud_idaas/client-config.json）", cfgPath, err)
	}
	return cfg
}

// findLocalConfigPath 定位本地真实配置：CLOUD_IDAAS_CONFIG_PATH > 仓库根 cloud_idaas.json >
// 包目录 cloud_idaas.json > 空串（交核心 SDK 默认链）。
// go test 的工作目录是包目录 pam/ 而非仓库根，必须按测试文件位置定位，否则会静默回退到
// ~/.cloud_idaas 下的旧配置。
func findLocalConfigPath() string {
	if p := os.Getenv("CLOUD_IDAAS_CONFIG_PATH"); p != "" {
		return p
	}
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		return ""
	}
	for _, c := range []string{
		filepath.Join(filepath.Dir(thisFile), "..", "cloud_idaas.json"),
		filepath.Join(filepath.Dir(thisFile), "cloud_idaas.json"),
	} {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

// missingCredentialInputs 把"还缺什么"折算成一句可执行提示。
func missingCredentialInputs(cfg *idaasconfig.IDaaSClientConfig) string {
	var missing []string
	if authn := cfg.AuthnConfiguration; authn != nil {
		if envName := authn.ClientSecretEnvVarName; envName != "" && os.Getenv(envName) == "" {
			missing = append(missing, fmt.Sprintf("export %s='<client 密钥>'（配置 clientSecretEnvVarName 指向它）", envName))
		}
	}
	if len(missing) == 0 {
		return ""
	}
	return "集成测试还缺：\n  " + strings.Join(missing, "\n  ")
}

// redact 输出"前缀 + 长度 + SHA256 前 8 位"，可跨行关联又不把凭证原文送进测试日志。
func redact(s string) string {
	if s == "" {
		return "(empty)"
	}
	prefix := s
	if len(prefix) > 4 {
		prefix = prefix[:4]
	}
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%s**(len=%d,sha256=%x)", prefix, len(s), sum[:4])
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func integrationTimeout() time.Duration {
	if v := os.Getenv("IDAAS_INTEGRATION_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return 30 * time.Second
}

func containsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if n != "" && strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func firstChars(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ---- TestIntegration_ConfigWiring：离线校验配置结构本身（不访问网络、不要求密钥） ----

func TestIntegration_ConfigWiring(t *testing.T) {
	if !integrationEnabled() {
		t.Skip("集成测试未开启：加 -tags=integration 并 export IDAAS_INTEGRATION=on")
	}

	cfg := loadRealConfig(t)

	if cfg.ClientId == "" || cfg.InstanceId == "" {
		t.Errorf("clientId/idaasInstanceId 不能为空：clientId=%q instanceId=%q", cfg.ClientId, cfg.InstanceId)
	}
	if cfg.IssuerEndpoint == "" || cfg.TokenEndpoint == "" {
		t.Errorf("issuer/tokenEndpoint 不能为空：issuer=%q token=%q", cfg.IssuerEndpoint, cfg.TokenEndpoint)
	}
	if cfg.DeveloperApiEndpoint == "" {
		t.Error("developerApiEndpoint 不能为空——PAM Developer API 是本适配器的调用入口")
	}
	if !strings.Contains(cfg.Scope, "urn:cloud:idaas:pam|") {
		t.Errorf("scope 必须是 PAM 内置 scope（如 urn:cloud:idaas:pam|.all 或 "+
			"urn:cloud:idaas:pam|cloud_account_role:obtain_access_credential），got %q", cfg.Scope)
	}
	authn := cfg.AuthnConfiguration
	if authn == nil {
		t.Fatal("authnConfiguration 缺失")
	}
	if string(authn.IdentityType) != "CLIENT" {
		t.Errorf("identityType 应为 CLIENT，got %q", authn.IdentityType)
	}
	if !strings.HasPrefix(string(authn.AuthnMethod), "client_secret") {
		t.Logf("提示：authnMethod=%s（本用例假定 client_secret_*，其他认证方式请先人工确认可用性）", authn.AuthnMethod)
	}
	if authn.ClientSecretEnvVarName != "" {
		_, set := os.LookupEnv(authn.ClientSecretEnvVarName)
		t.Logf("clientSecretEnvVarName=%s 已设置=%v（未设置时，在线用例开跑前需 export %s='<密钥>'）",
			authn.ClientSecretEnvVarName, set, authn.ClientSecretEnvVarName)
	}

	roleArn := firstNonEmpty(os.Getenv("AWS_ROLE_ARN"), os.Getenv("IDAAS_ROLE_ARN"))
	if roleArn != "" && !strings.HasPrefix(roleArn, "arn:aws:iam::") {
		t.Logf("警告：AWS_ROLE_ARN 不是标准 AWS IAM role ARN 形态：%s", roleArn)
	}

	hc := cfg.HttpConfiguration
	if hc == nil {
		hc = idaasconfig.DefaultHttpConfiguration()
	}
	t.Logf("配置就绪：instance=%s client=%s issuer=%s developerApi=%s scope=%s roleArn=%s region=%s connect/read=%dms/%dms",
		cfg.InstanceId, cfg.ClientId, cfg.IssuerEndpoint, cfg.DeveloperApiEndpoint, cfg.Scope,
		roleArn, firstNonEmpty(os.Getenv("AWS_REGION"), "ap-southeast-1"),
		hc.ConnectTimeout, hc.ReadTimeout)
}

// ---- TestIntegration_AwsStsCredential：OIDC → PAM 换取 AWS STS（含缓存命中验证） ----

func TestIntegration_AwsStsCredential(t *testing.T) {
	_, roleArn := requireIntegration(t)

	provider, err := GetAwsCredentialsProvider(roleArn)
	if err != nil {
		t.Fatalf("GetAwsCredentialsProvider: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout())
	defer cancel()

	cred, err := provider.GetCredentialsWithContext(ctx)
	if err != nil {
		t.Fatalf("GetCredentialsWithContext 失败：%v", err)
	}
	if cred.GetAccessKeyId() == "" || cred.GetSecretAccessKey() == "" || cred.GetSessionToken() == "" {
		t.Fatalf("PAM 返回的凭证字段不完整：%+v", cred)
	}
	if !cred.GetExpiration().After(time.Now()) {
		t.Errorf("PAM 返回的凭证已过期：expiration=%s", cred.GetExpiration())
	}
	t.Logf("AccessKeyId=%s SecretAccessKey=%s SessionToken=%s expiration=%s",
		redact(cred.GetAccessKeyId()), redact(cred.GetSecretAccessKey()), redact(cred.GetSessionToken()), cred.GetExpiration())

	if provider.GetOIDCToken() == "" {
		t.Error("刷新后应记录最近一次使用的 OIDC Token")
	}
	if provider.GetRoleArn() != roleArn {
		t.Errorf("GetRoleArn=%q，期望 %q", provider.GetRoleArn(), roleArn)
	}

	again, err := provider.GetCredentialsWithContext(ctx)
	if err != nil {
		t.Fatalf("第二次 GetCredentialsWithContext 失败：%v", err)
	}
	if again.GetAccessKeyId() != cred.GetAccessKeyId() {
		t.Error("缓存未命中：两次拿到不同凭证（PAM 被重复调用）")
	}
}

// ---- TestIntegration_Retrieve：aws.CredentialsProvider 契约路径 ----

func TestIntegration_Retrieve(t *testing.T) {
	_, roleArn := requireIntegration(t)

	provider, err := GetAwsCredentialsProvider(roleArn)
	if err != nil {
		t.Fatalf("GetAwsCredentialsProvider: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout())
	defer cancel()

	awsCred, err := provider.Retrieve(ctx)
	if err != nil {
		t.Fatalf("Retrieve 失败：%v", err)
	}
	if awsCred.AccessKeyID == "" || awsCred.SecretAccessKey == "" || awsCred.SessionToken == "" {
		t.Fatalf("Retrieve 返回的 aws.Credentials 字段不完整：%+v", awsCred)
	}
	if awsCred.Expired() {
		t.Errorf("Retrieve 返回了已过期凭证：%+v", awsCred)
	}
	t.Logf("Retrieve OK：AccessKeyId=%s canExpire=%v expires=%s", redact(awsCred.AccessKeyID), awsCred.CanExpire, awsCred.Expires)
}

// ---- TestIntegration_CallerContextBoundsWait：调用方 ctx 必须参与凭证等待，取消即返回 ----

func TestIntegration_CallerContextBoundsWait(t *testing.T) {
	_, roleArn := requireIntegration(t)

	provider, err := GetAwsCredentialsProvider(roleArn)
	if err != nil {
		t.Fatalf("GetAwsCredentialsProvider: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	cred, err := provider.GetCredentialsWithContext(ctx)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("已取消的 ctx 不应取到凭证，got %+v", cred)
	}
	if cred != nil {
		t.Errorf("已取消的 ctx 却返回了凭证：%+v", cred)
	}
	if elapsed > 5*time.Second {
		t.Errorf("ctx 取消后仍在干等刷新：耗时 %s", elapsed)
	}
	if !errors.Is(err, context.Canceled) {
		t.Logf("取消路径的错误形态（非 context.Canceled，请人工确认）：%T %v", err, err)
	} else {
		t.Logf("ctx 取消在 %s 内返回：%v", elapsed, err)
	}
}

// ---- TestIntegration_AwsApiProbe：用换来的 STS 真打一次 AWS（GetCallerIdentity） ----
//
// 判定口径：STS 回 200（GetCallerIdentity 无需任何权限）即证明 akless 凭证端到端可用；
// AccessDenied 视为认证已通过、仅权限被拒，同样判通过；凭证类错误
// （ExpiredToken / InvalidClientTokenId / SignatureDoesNotMatch 等）判失败；
// 网络层错误无法下结论，判失败。想跳过：export AWS_STS_PROBE=off。
func TestIntegration_AwsApiProbe(t *testing.T) {
	if os.Getenv("AWS_STS_PROBE") == "off" {
		t.Skip("AWS_STS_PROBE=off，跳过真实 AWS 接口探测")
	}
	_, roleArn := requireIntegration(t)

	provider, err := GetAwsCredentialsProvider(roleArn)
	if err != nil {
		t.Fatalf("GetAwsCredentialsProvider: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout())
	defer cancel()

	cred, err := provider.GetCredentialsWithContext(ctx)
	if err != nil {
		t.Fatalf("获取凭证失败：%v", err)
	}

	region := firstNonEmpty(os.Getenv("AWS_REGION"), os.Getenv("AWS_STS_PROBE_REGION"), "ap-southeast-1")
	status, body, err := stsGetCallerIdentity(ctx, cred, region)
	if err != nil {
		if containsAny(err.Error(), "dial tcp", "no such host", "connection refused", "i/o timeout", "x509", "TLS") {
			t.Fatalf("没打到 AWS（网络/传输层问题），无法判定链路：%v", err)
		}
		t.Fatalf("调用 STS 失败：%v", err)
	}

	if status == http.StatusOK {
		re := regexp.MustCompile(`<(Account|Arn|UserId)>([^<]+)</(Account|Arn|UserId)>`)
		fields := map[string]string{}
		for _, m := range re.FindAllStringSubmatch(body, -1) {
			fields[m[1]] = m[2]
		}
		t.Logf("STS GetCallerIdentity 成功（region=%s）：Account=%s Arn=%s UserId=%s",
			region, fields["Account"], fields["Arn"], redact(fields["UserId"]))
		return
	}

	switch {
	case containsAny(body, "ExpiredToken", "InvalidClientTokenId", "SignatureDoesNotMatch",
		"IncompleteSignature", "MalformedCertificate", "UnrecognizedClientException"):
		t.Errorf("凭证/签名被 AWS 拒绝（HTTP %d），链路有问题：%s", status, firstChars(body, 512))
	case containsAny(body, "AccessDenied"):
		t.Logf("已通过身份认证、仅被权限策略拒绝 ⇒ akless 链路端到端可用：%s", firstChars(body, 512))
	default:
		t.Errorf("STS 返回未预期结果（HTTP %d）：%s", status, firstChars(body, 512))
	}
}

// stsGetCallerIdentity 用 SigV4（仅标准库实现，避免为测试引入 service/sts 依赖）
// 调用 sts.<region>.amazonaws.com 的 GetCallerIdentity。
func stsGetCallerIdentity(ctx context.Context, cred *domain.AwsStsCredential, region string) (int, string, error) {
	host := fmt.Sprintf("sts.%s.amazonaws.com", region)
	payload := "Action=GetCallerIdentity&Version=2011-06-15"
	contentType := "application/x-www-form-urlencoded;charset=utf-8"

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := hexSha256([]byte(payload))

	signedHeaders := "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
	canonicalHeaders := "content-type:" + contentType + "\n" +
		"host:" + host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + amzDate + "\n" +
		"x-amz-security-token:" + cred.GetSessionToken() + "\n"
	credentialScope := dateStamp + "/" + region + "/sts/aws4_request"
	canonicalRequest := strings.Join([]string{
		http.MethodPost, "/", "", canonicalHeaders, signedHeaders, payloadHash,
	}, "\n")
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256", amzDate, credentialScope, hexSha256([]byte(canonicalRequest)),
	}, "\n")

	kDate := hmacSha256([]byte("AWS4"+cred.GetSecretAccessKey()), dateStamp)
	kRegion := hmacSha256(kDate, region)
	kService := hmacSha256(kRegion, "sts")
	kSigning := hmacSha256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSha256(kSigning, stringToSign))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/", strings.NewReader(payload))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Security-Token", cred.GetSessionToken())
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		cred.GetAccessKeyId(), credentialScope, signedHeaders, signature))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(body), nil
}

func hexSha256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSha256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

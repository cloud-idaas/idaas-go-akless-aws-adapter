package pam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	adapterconstants "github.com/cloud-idaas/idaas-go-akless-aws-adapter/constants"
	"github.com/cloud-idaas/idaas-go-akless-aws-adapter/domain"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	sdkconstants "github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkdomain "github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"

	"github.com/aws/aws-sdk-go-v2/aws"
)

const (
	defaultConnectTimeout = 5000
	defaultReadTimeout    = 10000
)

type IDaaSPamAwsCredentialsProvider struct {
	roleArn              string
	oidcToken            atomic.Value
	oidcTokenProvider    provider.OidcTokenProvider
	connectTimeout       int
	readTimeout          int
	idaasInstanceId      string
	developerApiEndpoint string
	developerApiPath     string
	httpClient           sdkhttp.HttpClient
	supplier             *cache.CachedResultSupplier[*domain.AwsStsCredential]
}

type CredentialsProviderOption func(*credentialsProviderConfig)

type credentialsProviderConfig struct {
	developerApiEndpoint string
	idaasInstanceId      string
	oidcTokenProvider    provider.OidcTokenProvider
	roleArn              string
	connectTimeout       int
	readTimeout          int
}

func WithDeveloperApiEndpoint(endpoint string) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.developerApiEndpoint = endpoint
	}
}

func WithIdaasInstanceId(instanceId string) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.idaasInstanceId = instanceId
	}
}

func WithOidcTokenProvider(p provider.OidcTokenProvider) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.oidcTokenProvider = p
	}
}

func WithRoleArn(roleArn string) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.roleArn = roleArn
	}
}

func WithConnectTimeout(timeout int) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.connectTimeout = timeout
	}
}

func WithReadTimeout(timeout int) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.readTimeout = timeout
	}
}

func NewIDaaSPamAwsCredentialsProvider(opts ...CredentialsProviderOption) (*IDaaSPamAwsCredentialsProvider, error) {
	cfg := &credentialsProviderConfig{
		connectTimeout: defaultConnectTimeout,
		readTimeout:    defaultReadTimeout,
	}
	for _, opt := range opts {
		opt(cfg)
	}

	if cfg.roleArn == "" {
		return nil, sdkerrors.NewCredentialError("InvalidParameter", "roleArn cannot be empty", nil)
	}
	if cfg.oidcTokenProvider == nil {
		return nil, sdkerrors.NewCredentialError("InvalidParameter", "oidcTokenProvider cannot be nil", nil)
	}
	if cfg.idaasInstanceId == "" {
		return nil, sdkerrors.NewCredentialError("InvalidParameter", "idaasInstanceId cannot be empty", nil)
	}
	if cfg.developerApiEndpoint == "" {
		return nil, sdkerrors.NewCredentialError("InvalidParameter", "developerApiEndpoint cannot be empty", nil)
	}

	p := &IDaaSPamAwsCredentialsProvider{
		roleArn:              cfg.roleArn,
		oidcTokenProvider:    cfg.oidcTokenProvider,
		connectTimeout:       cfg.connectTimeout,
		readTimeout:          cfg.readTimeout,
		idaasInstanceId:      cfg.idaasInstanceId,
		developerApiEndpoint: normalizeEndpoint(cfg.developerApiEndpoint),
		developerApiPath:     fmt.Sprintf(adapterconstants.ObtainAccessCredentialPath, cfg.idaasInstanceId),
		httpClient:           sdkhttp.NewDefaultHttpClient(cfg.connectTimeout, cfg.readTimeout),
	}

	p.supplier = cache.NewCachedResultSupplier[*domain.AwsStsCredential](
		p.refreshCredential,
		enums.StaleValueBehaviorRefresh,
	)

	return p, nil
}

// Retrieve implements aws.CredentialsProvider.
func (p *IDaaSPamAwsCredentialsProvider) Retrieve(ctx context.Context) (aws.Credentials, error) {
	cred, err := p.GetCredentialsWithContext(ctx)
	if err != nil {
		return aws.Credentials{}, err
	}
	// 防御:Core SDK beta.1 在刷新失败且缓存处于 stale 窗口时会带 ErrStaleCredentialReturned
	// 返回旧值,GetCredentialsWithContext 会吞掉该错误降级返回 stale 凭证。若该 stale 凭证的
	// Expiration 已过去,把它当作 CanExpire:true 的可用凭证交还 AWS SDK 会导致
	// aws.CredentialsCache 看到 Expired()==true 后立即重新调用 Retrieve,而 Core SDK 仍处于
	// staleRetryBackoff 退避窗口、每次回同一过期值,形成 Retrieve 紧循环并空耗 PAM 配额。
	// 此时直接返回错误,让调用方快速失败,而非用过期凭证签名(必然被 AWS 拒为 403)。
	if !cred.Expiration.IsZero() && !cred.Expiration.After(time.Now()) {
		return aws.Credentials{}, sdkerrors.NewCredentialError(
			"StaleCredentialExpired",
			"cached credential is expired and refresh is currently unavailable",
			nil,
		)
	}
	return aws.Credentials{
		AccessKeyID:     cred.AccessKeyId,
		SecretAccessKey: cred.SecretAccessKey,
		SessionToken:    cred.SessionToken,
		Source:          "IDaaSPamAwsCredentialsProvider",
		CanExpire:       true,
		Expires:         cred.Expiration,
	}, nil
}

// GetCredentials 获取 AWS STS 临时凭证（带缓存）。等价于 GetCredentialsWithContext(context.Background())。
func (p *IDaaSPamAwsCredentialsProvider) GetCredentials() (*domain.AwsStsCredential, error) {
	return p.GetCredentialsWithContext(context.Background())
}

// GetCredentialsWithContext 获取 AWS STS 临时凭证（带缓存），ctx 透传到同步刷新链路，
// 支持调用方取消与 deadline。
func (p *IDaaSPamAwsCredentialsProvider) GetCredentialsWithContext(ctx context.Context) (*domain.AwsStsCredential, error) {
	result, err := p.supplier.GetWithContext(ctx)
	if err != nil {
		// Refresh 语义下，过期凭证刷新失败时 beta.1 会带上 ErrStaleCredentialReturned
		// 并同时返回旧值；保持与旧版一致的"降级提供 stale 值"行为。
		if errors.Is(err, cache.ErrStaleCredentialReturned) && result != nil {
			return result.Value, nil
		}
		return nil, err
	}
	return result.Value, nil
}

func (p *IDaaSPamAwsCredentialsProvider) refreshCredential(ctx context.Context) (*cache.RefreshResult[*domain.AwsStsCredential], error) {
	token, err := p.oidcTokenProvider.GetOidcTokenWithContext(ctx)
	if err != nil {
		return nil, sdkerrors.NewCredentialError("OidcTokenError", "failed to get OIDC token", err)
	}
	p.oidcToken.Store(token)

	queryParams := url.Values{}
	queryParams.Set(adapterconstants.CloudAccountRoleExternalId, p.roleArn)

	requestURL := p.developerApiEndpoint + p.developerApiPath

	headers := map[string]string{
		sdkconstants.HeaderAuthorization: "Bearer " + token,
	}

	httpRequest := &sdkdomain.HttpRequest{
		Method:      enums.HttpMethodGet,
		URL:         requestURL,
		Headers:     headers,
		QueryParams: queryParams,
	}

	httpResponse, err := p.httpClient.ExecuteContext(ctx, httpRequest)
	if err != nil {
		return nil, sdkerrors.NewCredentialError("HttpError", "failed to call PAM API", err)
	}

	if !httpResponse.IsSuccess() {
		// 非 2xx 响应是 PAM 的错误报文,不含已下发的真实 AK/SK/Token,可带一段截断前缀以便排障。
		return nil, sdkerrors.NewCredentialError("PamApiError",
			fmt.Sprintf("PAM API returned status %d: %s", httpResponse.StatusCode, summarizeBodyForError(httpResponse.Body, true)), nil)
	}

	var responseMap map[string]interface{}
	if err := json.Unmarshal(httpResponse.Body, &responseMap); err != nil {
		return nil, sdkerrors.NewCredentialError("ParseError", "failed to parse PAM response", err)
	}

	accessCredential, ok := responseMap[adapterconstants.CloudAccountRoleAccessCredential]
	if !ok {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("PAM response missing %q field: %s", adapterconstants.CloudAccountRoleAccessCredential, summarizeBodyForError(httpResponse.Body, false)), nil)
	}

	accessCredentialMap, ok := accessCredential.(map[string]interface{})
	if !ok {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("PAM response field %q is not an object: %s", adapterconstants.CloudAccountRoleAccessCredential, summarizeBodyForError(httpResponse.Body, false)), nil)
	}

	stsToken, ok := accessCredentialMap[adapterconstants.AwsStsToken]
	if !ok {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("PAM response missing %q field: %s", adapterconstants.AwsStsToken, summarizeBodyForError(httpResponse.Body, false)), nil)
	}

	stsTokenMap, ok := stsToken.(map[string]interface{})
	if !ok {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("PAM response field %q is not an object: %s", adapterconstants.AwsStsToken, summarizeBodyForError(httpResponse.Body, false)), nil)
	}

	accessKeyId, _ := stsTokenMap[adapterconstants.AwsAccessKeyId].(string)
	secretAccessKey, _ := stsTokenMap[adapterconstants.AwsSecretAccessKey].(string)
	sessionToken, _ := stsTokenMap[adapterconstants.AwsSessionToken].(string)
	expirationStr, _ := stsTokenMap[adapterconstants.AwsExpiration].(string)

	if accessKeyId == "" || secretAccessKey == "" || sessionToken == "" {
		// 2xx 成功响应的 body 含已下发的真实 AK/SK/Token,绝不能整段回显到 error,否则经上层日志/APM 流出。
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("PAM response has empty credential field(s) [%s/%s/%s]: %s",
				adapterconstants.AwsAccessKeyId, adapterconstants.AwsSecretAccessKey, adapterconstants.AwsSessionToken,
				summarizeBodyForError(httpResponse.Body, false)), nil)
	}

	expiration, err := parseUTCDate(expirationStr)
	if err != nil {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("failed to parse expiration date '%s'", expirationStr), err)
	}

	now := time.Now()
	expiresIn := expiration.Sub(now)

	credential := &domain.AwsStsCredential{
		AccessKeyId:     accessKeyId,
		SecretAccessKey: secretAccessKey,
		SessionToken:    sessionToken,
		Expiration:      expiration,
	}

	if expiresIn <= 0 {
		// 已过期凭证：三时点全部落在当前时刻，缓存层下一次读取即触发刷新（行为与旧版一致）。
		return &cache.RefreshResult[*domain.AwsStsCredential]{
			Value:        credential,
			StaleTime:    now,
			PrefetchTime: now,
			ExpiresAt:    now,
		}, nil
	}

	// 使用 SDK 统一构造器：ExpiresAt=真实过期时间，StaleTime(80%)/PrefetchTime(67%)
	// 自动计算并叠加 jitter，防多副本同时刷新惊群。
	// 注意：此处用整秒截断（向下取整），ExpiresAt = now + floor(expiresIn) 会略早于
	// 真实过期时刻（亚秒级 TTL 时最多早 1s），使缓存宁可提前刷新也不在真实过期后仍当有效，
	// 方向是安全的；切勿改成向上取整，否则 ExpiresAt 会晚于真实过期，导致短暂用过期凭证签名。
	expiresInSeconds := int64(expiresIn / time.Second)
	if expiresInSeconds < 1 {
		expiresInSeconds = 1
	}
	result, err := cache.NewRefreshResult(credential, now, expiresInSeconds)
	if err != nil {
		return nil, sdkerrors.NewCredentialError("CacheError", "failed to build cached refresh result", err)
	}
	return &result, nil
}

func parseUTCDate(dateStr string) (time.Time, error) {
	formats := []string{
		time.RFC3339,
		"2006-01-02T15:04:05Z",
		"2006-01-02T15:04:05+00:00",
		"2006-01-02 15:04:05",
	}
	for _, format := range formats {
		if t, err := time.Parse(format, dateStr); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unable to parse date string: %s", dateStr)
}

func normalizeEndpoint(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	endpoint = strings.TrimRight(endpoint, "/")
	if endpoint == "" {
		return endpoint
	}
	lower := strings.ToLower(endpoint)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		endpoint = "https://" + endpoint
	}
	return endpoint
}

// summarizeBodyForError 返回 HTTP 响应体的排障安全摘要,绝不原样回显完整 body。
// PAM 的 2xx 成功响应包含已下发的真实 AccessKeyId/SecretAccessKey/SessionToken,
// 若整段拼进 error message,会经上层日志/APM 链路泄露半敏感甚至敏感字段。
// includePrefix=true 时仅适用于非 2xx 错误响应(不含凭证),可带最多 128 字节前缀辅助排障;
// includePrefix=false 时只报告长度,不暴露任何内容。
func summarizeBodyForError(body []byte, includePrefix bool) string {
	if len(body) == 0 {
		return "<empty body>"
	}
	if !includePrefix {
		return fmt.Sprintf("<%d-byte body omitted>", len(body))
	}
	const maxPrefixLen = 128
	prefix := body
	if len(prefix) > maxPrefixLen {
		prefix = prefix[:maxPrefixLen]
	}
	return fmt.Sprintf("<%d-byte body, prefix=%q>", len(body), string(prefix))
}

func (p *IDaaSPamAwsCredentialsProvider) GetRoleArn() string {
	return p.roleArn
}

func (p *IDaaSPamAwsCredentialsProvider) GetOIDCToken() string {
	if v := p.oidcToken.Load(); v != nil {
		return v.(string)
	}
	return ""
}

func (p *IDaaSPamAwsCredentialsProvider) GetIdaasInstanceId() string {
	return p.idaasInstanceId
}

func (p *IDaaSPamAwsCredentialsProvider) GetDeveloperApiEndpoint() string {
	return p.developerApiEndpoint
}

func (p *IDaaSPamAwsCredentialsProvider) GetConnectTimeout() int {
	return p.connectTimeout
}

func (p *IDaaSPamAwsCredentialsProvider) GetReadTimeout() int {
	return p.readTimeout
}

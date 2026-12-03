package pam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	adapterconstants "github.com/cloud-idaas/idaas-go-akless-aws-adapter/constants"
	"github.com/cloud-idaas/idaas-go-akless-aws-adapter/domain"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/config"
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
	durationSeconds      *int
	roleArn              string
	oidcToken            atomic.Value
	oidcTokenProvider    provider.OidcTokenProvider
	connectTimeout       int
	readTimeout          int
	idaasInstanceId      string
	developerApiEndpoint string
	developerApiPath     string
	httpClient           sdkhttp.HttpClient
	userAgent            string
	supplier             *cache.CachedResultSupplier[*domain.AwsStsCredential]
}

type CredentialsProviderOption func(*credentialsProviderConfig)

type credentialsProviderConfig struct {
	durationSeconds        *int
	userAgentConfiguration *config.HttpConfiguration
	developerApiEndpoint   string
	idaasInstanceId        string
	oidcTokenProvider      provider.OidcTokenProvider
	roleArn                string
	connectTimeout         int
	readTimeout            int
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

// WithDurationSeconds requests a PAM STS lifetime of 900 to 43200 seconds.
// Omit this option to use the service default.
func WithDurationSeconds(seconds int) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.durationSeconds = &seconds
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

	const minDurationSeconds, maxDurationSeconds = 900, 43200
	if cfg.durationSeconds != nil && (*cfg.durationSeconds < minDurationSeconds || *cfg.durationSeconds > maxDurationSeconds) {
		message := fmt.Sprintf("durationSeconds must be between %d and %d, got %d",
			minDurationSeconds, maxDurationSeconds, *cfg.durationSeconds)
		return nil, sdkerrors.NewCredentialError("InvalidParameter", message, nil)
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

	userAgent, err := sdkhttp.BuildUserAgentWithModule(cfg.userAgentConfiguration, adapterModulePath, sdkVersion)
	if err != nil {
		return nil, err
	}
	p := &IDaaSPamAwsCredentialsProvider{
		userAgent:            userAgent,
		durationSeconds:      cfg.durationSeconds,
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

// GetCredentialsWithContext 返回 AWS STS 临时凭证的独立副本；ctx 约束等待刷新的时间。
// 刷新失败时仅允许回退仍有效的缓存，所有取值入口都拒绝已过期凭证。
func (p *IDaaSPamAwsCredentialsProvider) GetCredentialsWithContext(ctx context.Context) (*domain.AwsStsCredential, error) {
	result, err := p.supplier.GetWithContext(ctx)
	if err != nil && !errors.Is(err, cache.ErrStaleCredentialReturned) {
		return nil, err
	}
	if result == nil || result.Value == nil || !result.Value.Expiration.After(cache.GetClock().Now()) {
		return nil, sdkerrors.NewCredentialError("StaleCredentialExpired",
			"cached credential is expired and refresh is currently unavailable", err)
	}
	credential := *result.Value
	return &credential, nil
}

func (p *IDaaSPamAwsCredentialsProvider) refreshCredential(ctx context.Context) (*cache.RefreshResult[*domain.AwsStsCredential], error) {
	token, err := p.oidcTokenProvider.GetOidcTokenWithContext(ctx)
	if err != nil {
		return nil, sdkerrors.NewCredentialError("OidcTokenError", "failed to get OIDC token", err)
	}
	p.oidcToken.Store(token)

	queryParams := url.Values{}
	queryParams.Set(adapterconstants.CloudAccountRoleExternalId, p.roleArn)
	if p.durationSeconds != nil {
		queryParams.Set(adapterconstants.DurationSeconds, strconv.Itoa(*p.durationSeconds))
	}

	requestURL := p.developerApiEndpoint + p.developerApiPath

	headers := map[string]string{
		sdkconstants.HeaderAuthorization: "Bearer " + token,
		sdkconstants.HeaderUserAgent:     p.userAgent,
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
		return nil, pamAPIError(httpResponse)
	}

	var responseMap map[string]interface{}
	if err := json.Unmarshal(httpResponse.Body, &responseMap); err != nil {
		return nil, sdkerrors.NewCredentialError("ParseError", "failed to parse PAM response", err)
	}

	accessCredential, ok := responseMap[adapterconstants.CloudAccountRoleAccessCredential]
	if !ok {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("PAM response missing %q field: %s", adapterconstants.CloudAccountRoleAccessCredential, summarizeBodyForError(httpResponse.Body)), nil)
	}

	accessCredentialMap, ok := accessCredential.(map[string]interface{})
	if !ok {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("PAM response field %q is not an object: %s", adapterconstants.CloudAccountRoleAccessCredential, summarizeBodyForError(httpResponse.Body)), nil)
	}

	stsToken, ok := accessCredentialMap[adapterconstants.AwsStsToken]
	if !ok {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("PAM response missing %q field: %s", adapterconstants.AwsStsToken, summarizeBodyForError(httpResponse.Body)), nil)
	}

	stsTokenMap, ok := stsToken.(map[string]interface{})
	if !ok {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("PAM response field %q is not an object: %s", adapterconstants.AwsStsToken, summarizeBodyForError(httpResponse.Body)), nil)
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
				summarizeBodyForError(httpResponse.Body)), nil)
	}

	expiration, err := parseUTCDate(expirationStr)
	if err != nil {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("failed to parse expiration date '%s'", expirationStr), err)
	}

	now := cache.GetClock().Now()
	if !expiration.After(now) {
		return nil, sdkerrors.NewCredentialError("StaleCredentialExpired",
			"PAM returned an already-expired AWS credential", nil)
	}

	credential := &domain.AwsStsCredential{
		AccessKeyId:     accessKeyId,
		SecretAccessKey: secretAccessKey,
		SessionToken:    sessionToken,
		Expiration:      expiration,
	}

	// 保留服务端绝对过期时间，预取与 stale 窗口由 Core SDK 统一计算。
	result, err := cache.NewRefreshResultWithExpiration(credential, now, expiration)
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

// summarizeBodyForError reports body size without exposing response contents.
func summarizeBodyForError(body []byte) string {
	if len(body) == 0 {
		return "<empty body>"
	}
	return fmt.Sprintf("<%d-byte body omitted>", len(body))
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

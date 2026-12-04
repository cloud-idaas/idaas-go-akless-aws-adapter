package pam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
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

// String redacts the provider's dependencies and configuration in diagnostics.
func (IDaaSPamAwsCredentialsProvider) String() string {
	return "IDaaSPamAwsCredentialsProvider{redacted}"
}

// GoString redacts the provider in Go-syntax diagnostics.
func (p IDaaSPamAwsCredentialsProvider) GoString() string { return p.String() }

type CredentialsProviderOption func(*credentialsProviderConfig)

type credentialsProviderConfig struct {
	failureMode            *enums.FailureMode
	durationSeconds        *int
	userAgentConfiguration *config.HttpConfiguration
	developerApiEndpoint   string
	idaasInstanceId        string
	oidcTokenProvider      provider.OidcTokenProvider
	credentialProvider     provider.IDaaSCredentialProvider
	credentialSourceSet    bool
	requireHTTPS           bool
	roleArn                string
	connectTimeout         int
	readTimeout            int
}

// WithDeveloperApiEndpoint accepts a host or an HTTP(S) URL. Bare hosts use HTTPS.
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
		c.oidcTokenProvider = nonNilCredential(p)
		c.credentialSourceSet = true
	}
}

// WithCredentialProvider uses a Core credential provider as the PAM bearer-token source.
// An explicit non-nil WithOidcTokenProvider takes precedence in either option order.
func WithCredentialProvider(p provider.IDaaSCredentialProvider) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.credentialProvider = nonNilCredential(p)
		c.credentialSourceSet = true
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

// WithFailureMode controls refresh failures while a cached credential is still valid.
func WithFailureMode(mode enums.FailureMode) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.failureMode = &mode
	}
}

// WithConnectTimeout sets the PAM connection timeout in milliseconds.
func WithConnectTimeout(timeout int) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.connectTimeout = timeout
	}
}

// WithReadTimeout sets the PAM read timeout in milliseconds.
func WithReadTimeout(timeout int) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.readTimeout = timeout
	}
}

// NewIDaaSPamAwsCredentialsProvider creates a provider for an explicit PAM endpoint,
// instance ID and role. Supply the identity with WithCredentialProvider or WithOidcTokenProvider.
func NewIDaaSPamAwsCredentialsProvider(opts ...CredentialsProviderOption) (*IDaaSPamAwsCredentialsProvider, error) {
	return newAwsCredentialsProvider(applyCredentialsProviderOptions(opts))
}

func applyCredentialsProviderOptions(opts []CredentialsProviderOption) *credentialsProviderConfig {
	cfg := &credentialsProviderConfig{
		connectTimeout: defaultConnectTimeout,
		readTimeout:    defaultReadTimeout,
	}
	for _, opt := range opts {
		opt(cfg)
	}
	return cfg
}

func newAwsCredentialsProvider(cfg *credentialsProviderConfig) (*IDaaSPamAwsCredentialsProvider, error) {
	if cfg.failureMode != nil && *cfg.failureMode != enums.FailureModeStrict && *cfg.failureMode != enums.FailureModeLenient {
		return nil, sdkerrors.NewConfigError("InvalidParameter", "failureMode must be STRICT or LENIENT", nil)
	}

	const minDurationSeconds, maxDurationSeconds = 900, 43200
	if cfg.durationSeconds != nil && (*cfg.durationSeconds < minDurationSeconds || *cfg.durationSeconds > maxDurationSeconds) {
		message := fmt.Sprintf("durationSeconds must be between %d and %d, got %d",
			minDurationSeconds, maxDurationSeconds, *cfg.durationSeconds)
		return nil, sdkerrors.NewConfigError("InvalidParameter", message, nil)
	}
	if cfg.roleArn == "" {
		return nil, sdkerrors.NewConfigError("InvalidParameter", "roleArn cannot be empty", nil)
	}
	if cfg.oidcTokenProvider == nil && cfg.credentialProvider != nil {
		cfg.oidcTokenProvider = &oidcTokenAdapter{credProvider: cfg.credentialProvider}
	}
	if cfg.oidcTokenProvider == nil {
		return nil, sdkerrors.NewConfigError("InvalidParameter", "oidcTokenProvider cannot be nil", nil)
	}
	if cfg.idaasInstanceId == "" {
		return nil, sdkerrors.NewConfigError("InvalidParameter", "idaasInstanceId cannot be empty", nil)
	}
	endpoint := normalizeEndpoint(cfg.developerApiEndpoint)
	if endpoint == "" {
		return nil, sdkerrors.NewConfigError("InvalidParameter", "developerApiEndpoint must be an HTTP(S) endpoint with a host", nil)
	}
	if cfg.requireHTTPS && strings.HasPrefix(endpoint, "http://") {
		return nil, sdkerrors.NewConfigError(sdkconstants.InsecureTLSDisallowed, "HTTP PAM endpoint requires allowInsecureEndpoint in Core configuration", nil)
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
		developerApiEndpoint: endpoint,
		developerApiPath:     fmt.Sprintf(adapterconstants.ObtainAccessCredentialPath, cfg.idaasInstanceId),
		httpClient:           sdkhttp.NewDefaultHttpClient(cfg.connectTimeout, cfg.readTimeout),
	}

	p.supplier = cache.NewCachedResultSupplier[*domain.AwsStsCredential](
		p.refreshCredential,
		enums.StaleValueBehaviorRefresh,
	)
	if cfg.failureMode != nil {
		p.supplier.WithTokenPolicy(*cfg.failureMode)
	}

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
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, canceledCredentialRequest(err)
	}
	result, err := p.supplier.GetWithContext(ctx)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, canceledCredentialRequest(ctxErr)
	}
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
		return nil, sdkerrors.NewCredentialError("OidcTokenError", "failed to get OIDC token", safeCredentialCause(err))
	}
	if strings.TrimSpace(token) == "" {
		return nil, sdkerrors.NewCredentialError("OidcTokenError", "OIDC token is empty", nil)
	}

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
		return nil, sdkerrors.NewCredentialError("HttpError", "failed to call PAM API", safeCredentialCause(err))
	}

	if !httpResponse.IsSuccess() {
		return nil, pamAPIError(httpResponse)
	}

	var responseMap map[string]interface{}
	if err := json.Unmarshal(httpResponse.Body, &responseMap); err != nil {
		return nil, sdkerrors.NewCredentialError("ParseError", "failed to parse PAM response", nil)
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

	if accessKeyId == "" || secretAccessKey == "" || sessionToken == "" {
		// 2xx 成功响应的 body 含已下发的真实 AK/SK/Token,绝不能整段回显到 error,否则经上层日志/APM 流出。
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("PAM response has empty credential field(s) [%s/%s/%s]: %s",
				adapterconstants.AwsAccessKeyId, adapterconstants.AwsSecretAccessKey, adapterconstants.AwsSessionToken,
				summarizeBodyForError(httpResponse.Body)), nil)
	}

	expiration, err := credentialExpiration(accessCredentialMap, stsTokenMap)
	if err != nil {
		return nil, err
	}

	now := cache.GetClock().Now()
	if !expiration.After(now) {
		return nil, sdkerrors.NewCredentialError(adapterconstants.ExpiredPamCredential,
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

func canceledCredentialRequest(cause error) error {
	return sdkerrors.NewCacheError(sdkconstants.ClientRequestCanceled, "credential request canceled or deadline exceeded", safeCredentialCause(cause))
}

// safeCredentialCause retains cancellation semantics without exposing upstream diagnostics.
func safeCredentialCause(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return nil
	}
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
	return time.Time{}, errors.New("invalid expiration date")
}

func normalizeEndpoint(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return ""
	}
	return strings.TrimRight(u.String(), "/")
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

// GetOIDCToken returns an empty string.
//
// Deprecated: Obtain an access token directly from the configured Core credential provider.
func (p *IDaaSPamAwsCredentialsProvider) GetOIDCToken() string {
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

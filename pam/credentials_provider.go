package pam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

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
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"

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
	ownedClient          sdkhttp.ResourceCloser
	lifecycle            context.Context
	cancel               context.CancelFunc
	requestGate          *sync.RWMutex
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
	httpClient             sdkhttp.HttpClient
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
	unsafeIgnoreSSLCert    bool
	useEnvProxy            *bool
	useHttpsProxy          *bool
	httpsProxy             *string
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
		c.oidcTokenProvider = nonNilInterface(p)
		c.credentialSourceSet = true
	}
}

// WithCredentialProvider uses a Core credential provider as the PAM bearer-token source.
// An explicit non-nil WithOidcTokenProvider takes precedence in either option order.
func WithCredentialProvider(p provider.IDaaSCredentialProvider) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.credentialProvider = nonNilInterface(p)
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

// WithHttpClient 指定 PAM 请求使用的客户端。客户端由调用方管理，Provider.Close 不会释放其连接。
// 自定义客户端自行控制代理、TLS 和超时；传入 nil（含带类型的 nil）时使用默认客户端。
func WithHttpClient(client sdkhttp.HttpClient) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.httpClient = nonNilInterface(client)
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

// WithUnsafeIgnoreSSLCert configures whether PAM HTTPS requests skip TLS certificate verification.
func WithUnsafeIgnoreSSLCert(ignore bool) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.unsafeIgnoreSSLCert = ignore
	}
}

// WithUseEnvProxy 清除继承的显式代理配置，并指定是否从环境读取 HTTPS_PROXY。
func WithUseEnvProxy(enabled bool) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.useEnvProxy = &enabled
		c.useHttpsProxy = nil
		c.httpsProxy = nil
	}
}

// WithUseHttpsProxy 选择显式代理模式并覆盖环境代理选项。
func WithUseHttpsProxy(enabled bool) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.useEnvProxy = nil
		c.useHttpsProxy = &enabled
	}
}

// WithHttpsProxy 设置显式代理地址，空地址选择直连。
func WithHttpsProxy(proxyURL string) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		enabled := proxyURL != ""
		c.useEnvProxy = nil
		c.useHttpsProxy = &enabled
		c.httpsProxy = &proxyURL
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
	httpClient := cfg.httpClient
	var ownedClient sdkhttp.ResourceCloser
	if httpClient == nil {
		client, err := sdkhttp.NewDefaultHttpClientWithProxy(&config.HttpConfiguration{
			ConnectTimeout:      cfg.connectTimeout,
			ReadTimeout:         cfg.readTimeout,
			UnsafeIgnoreSSLCert: cfg.unsafeIgnoreSSLCert,
		}, &config.ProxyConfiguration{
			UseEnvProxy:   cfg.useEnvProxy,
			UseHttpsProxy: cfg.useHttpsProxy,
			HttpsProxy:    cfg.httpsProxy,
		})
		if err != nil {
			return nil, err
		}
		httpClient = client
		ownedClient = client
	}
	lifecycle, cancel := context.WithCancel(context.Background())
	p := &IDaaSPamAwsCredentialsProvider{
		lifecycle: lifecycle, cancel: cancel,
		userAgent:            userAgent,
		durationSeconds:      cfg.durationSeconds,
		roleArn:              cfg.roleArn,
		oidcTokenProvider:    cfg.oidcTokenProvider,
		connectTimeout:       cfg.connectTimeout,
		readTimeout:          cfg.readTimeout,
		idaasInstanceId:      cfg.idaasInstanceId,
		developerApiEndpoint: endpoint,
		developerApiPath:     fmt.Sprintf(adapterconstants.ObtainAccessCredentialPath, cfg.idaasInstanceId),
		httpClient:           httpClient,
		ownedClient:          ownedClient,
	}

	if ownedClient != nil {
		p.requestGate = new(sync.RWMutex)
	}
	p.supplier = cache.NewCachedResultSupplier[*domain.AwsStsCredential](
		p.refreshCredential,
		enums.StaleValueBehaviorRefresh,
	).WithBaseContext(lifecycle)
	if cfg.failureMode != nil {
		p.supplier.WithTokenPolicy(*cfg.failureMode)
	}

	return p, nil
}

// Close 关闭凭据缓存，并释放 Provider 自建 HTTP 客户端的空闲连接。
func (p *IDaaSPamAwsCredentialsProvider) Close() error {
	if p == nil {
		return nil
	}
	if p.cancel != nil {
		p.cancel()
	}
	if p.requestGate != nil {
		// 阻止新 PAM 调用并等待已进入传输的请求退出。
		p.requestGate.Lock()
		p.requestGate.Unlock()
	}
	if p.ownedClient != nil {
		// 先结束缓存的预取策略，再回收它最后一次请求留下的空闲连接。
		defer p.ownedClient.CloseIdleConnections()
	}
	if p.supplier != nil {
		return p.supplier.Close()
	}
	return nil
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
	if p.lifecycle != nil && p.lifecycle.Err() != nil {
		return nil, canceledCredentialRequest(p.lifecycle.Err())
	}
	result, err := p.supplier.GetWithContextAndCause(ctx)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, canceledCredentialRequest(ctxErr)
	}
	if p.lifecycle != nil && p.lifecycle.Err() != nil {
		return nil, canceledCredentialRequest(p.lifecycle.Err())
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

func (p *IDaaSPamAwsCredentialsProvider) executePam(ctx context.Context, request *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, retry.Metadata, error) {
	// 自建客户端可等待传输退出；外部客户端可能在回调中调用 Close。
	if p.requestGate != nil {
		p.requestGate.RLock()
		defer p.requestGate.RUnlock()
	}
	if err := p.lifecycle.Err(); err != nil {
		return nil, retry.Metadata{}, err
	}
	return sdkhttp.ExecuteContextWithRetryMetadata(p.httpClient, ctx, request)
}

func (p *IDaaSPamAwsCredentialsProvider) refreshCredential(ctx context.Context) (*cache.RefreshResult[*domain.AwsStsCredential], error) {
	if err := ctx.Err(); err != nil {
		return nil, canceledCredentialRequest(err)
	}
	if err := p.lifecycle.Err(); err != nil {
		return nil, canceledCredentialRequest(err)
	}
	token, err := p.oidcTokenProvider.GetOidcTokenWithContext(ctx)
	if lifecycleErr := p.lifecycle.Err(); lifecycleErr != nil {
		return nil, canceledCredentialRequest(lifecycleErr)
	}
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

	httpResponse, retryMetadata, err := p.executePam(ctx, httpRequest)
	if lifecycleErr := p.lifecycle.Err(); lifecycleErr != nil {
		return nil, canceledCredentialRequest(lifecycleErr)
	}
	if err != nil {
		return nil, sdkerrors.WithRetryMetadata(sdkerrors.NewCredentialError("HttpError", "failed to call PAM API", safeCredentialCause(err)), retryMetadata)
	}

	if httpResponse == nil {
		return nil, sdkerrors.NewCredentialError("HttpError", "PAM client returned no response", nil)
	}
	if !httpResponse.IsSuccess() {
		return nil, sdkerrors.WithRetryMetadata(pamAPIError(httpResponse), retryMetadata)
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

var (
	safeErrorCodePattern = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9_.-]{0,127}|[3-5][0-9]{2})$`)
	safeRequestIDPattern = regexp.MustCompile(`^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|(?i:req[_-][a-z0-9_-]{1,124}|(?:req|trace)[_.:-][a-z0-9_.:-]{1,120}|req(?:pre|daily|zdaily)_[a-z0-9_-]{1,119}|[0-7][0-9a-hjkmnp-tv-z]{25}))$`)
)

var safeTransportMessages = map[string]string{
	sdkconstants.ConnectTimeOut:     "Connect Timeout",
	sdkconstants.ReadTimeOut:        "Read Timeout",
	sdkconstants.TlsHandshakeFailed: "TLS handshake or certificate verification failed",
	sdkconstants.ProxyConnectError:  "Proxy connection timed out",
	sdkconstants.ConnectionRefused:  "Connection refused",
	sdkconstants.ConnectError:       "Connection failed",
	sdkconstants.ProxyError:         "Proxy connection or tunnel negotiation failed",
	sdkconstants.DnsLookupFailed:    "DNS resolution failed",
	sdkconstants.ConnectionReset:    "Connection reset by peer",
	sdkconstants.ResponseTruncated:  "Response body truncated",
	sdkconstants.ResponseTooLarge:   "Response body exceeded size limit",
	sdkconstants.InvalidURL:         "Invalid request URL",
}

// safeCredentialCause 仅保留可安全公开的错误分类、请求 ID 和取消原因。
func safeCredentialCause(err error) (result error) {
	defer func() { result = sdkerrors.CopyRetryMetadata(result, err) }()
	const maxNodes = 32
	nodes := []error{err}
	var sentinelCause error
	for i := 0; i < len(nodes); i++ {
		node := nonNilInterface(nodes[i])
		if node == nil {
			continue
		}
		// 保留自定义 Is 的哨兵语义，避免 errors.Is 先递归访问带类型 nil 的子节点。
		matcher, matches := node.(interface{ Is(error) bool })
		switch {
		case node == context.Canceled || (matches && matcher.Is(context.Canceled)):
			sentinelCause = context.Canceled
		case node == context.DeadlineExceeded || (matches && matcher.Is(context.DeadlineExceeded)):
			if sentinelCause == nil {
				sentinelCause = context.DeadlineExceeded
			}
		}
		// 同时支持单层包装和 errors.Join；限制遍历总量以容忍自定义错误中的环。
		if len(nodes) < maxNodes {
			switch wrapped := node.(type) {
			case interface{ Unwrap() []error }:
				children := wrapped.Unwrap()
				nodes = append(nodes, children[:min(len(children), maxNodes-len(nodes))]...)
			case interface{ Unwrap() error }:
				nodes = append(nodes, wrapped.Unwrap())
			}
		}
	}

	// 优先保留 OAuth 协议错误，避免外层包装掩盖状态或反射未经信任的错误码。
	for _, node := range nodes {
		if oauth, ok := node.(*sdkerrors.OAuth2Error); ok && oauth != nil {
			clean := oauth.Sanitized(sentinelCause).WithRequestId(safeRequestID(oauth.RequestId()))
			if clean.HTTPStatus >= 500 {
				return sdkerrors.NewServerError(clean.OAuthCode, "OAuth2 token request failed", clean.HTTPStatus, clean).WithRequestId(clean.RequestId())
			}
			return clean
		}
	}

	var fallback *sdkerrors.CredentialError
	for _, curr := range nodes {
		if nonNilInterface(curr) == nil {
			continue
		}
		if sanitized := sanitizeClassifiedSDKError(curr, sentinelCause); sanitized != nil {
			if credErr, ok := sanitized.(*sdkerrors.CredentialError); ok {
				if fallback == nil {
					fallback = credErr
				}
			} else {
				return sanitized
			}
		}
	}
	if fallback != nil {
		return fallback
	}
	return sentinelCause
}

func sanitizeClassifiedSDKError(err error, sentinelCause error) error {
	safeCode := func(raw string, status int, defaultCode string) string {
		if safeErrorCodePattern.MatchString(raw) {
			return raw
		}
		if status >= 400 && status <= 599 {
			return strconv.Itoa(status)
		}
		return defaultCode
	}
	safeStatus := func(status int) int {
		if status >= 100 && status <= 599 {
			return status
		}
		return 0
	}
	reqID := ""
	if typed, ok := err.(sdkerrors.IDaaSError); ok {
		reqID = safeRequestID(typed.RequestId())
	}

	switch e := err.(type) {
	case *sdkerrors.HttpError:
		if e == nil {
			return nil
		}
		status := safeStatus(e.StatusCode)
		if msg, ok := safeTransportMessages[e.Code]; ok {
			return sdkerrors.NewHttpError(e.Code, msg, status, sentinelCause).WithRequestId(reqID)
		}
		code := safeCode(e.Code, status, "HttpRequestFailed")
		return sdkerrors.NewHttpError(code, "HTTP request failed", status, sentinelCause).WithRequestId(reqID)
	case *sdkerrors.ServerError:
		if e == nil {
			return nil
		}
		status := safeStatus(e.StatusCode)
		return sdkerrors.NewServerError(safeCode(e.Code, status, "ServerError"), "Server request failed", status, sentinelCause).WithRequestId(reqID)
	case *sdkerrors.ClientError:
		if e == nil {
			return nil
		}
		return sdkerrors.NewClientError(safeCode(e.Code, 0, "ClientError"), "Client request failed", sentinelCause).WithRequestId(reqID)
	case *sdkerrors.ConfigError:
		if e == nil {
			return nil
		}
		return sdkerrors.NewConfigError(safeCode(e.Code, 0, "InvalidConfiguration"), "Invalid configuration", sentinelCause).WithRequestId(reqID)
	case *sdkerrors.ConcurrentOperationError:
		if e == nil {
			return nil
		}
		return sdkerrors.NewConcurrentOperationError("Concurrent credential refresh failed", sentinelCause).WithRequestId(reqID)
	case *sdkerrors.CacheError:
		if e == nil {
			return nil
		}
		return sdkerrors.NewCredentialError(safeCode(e.Code, 0, "CacheRefreshFailed"), "Credential cache refresh failed", sentinelCause).WithRequestId(reqID)
	case *sdkerrors.CredentialError:
		if e == nil {
			return nil
		}
		return sdkerrors.NewCredentialError(safeCode(e.Code, 0, "CredentialRequestFailed"), "Credential acquisition failed", sentinelCause).WithRequestId(reqID)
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
	endpoint = strings.Trim(endpoint, " ")
	if strings.IndexFunc(endpoint, unicode.IsControl) >= 0 {
		return ""
	}
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return ""
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return ""
		}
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

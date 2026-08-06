package pam

import (
	"context"
	"encoding/json"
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

	p.supplier = cache.NewCachedResultSupplier(
		p.refreshCredential,
		enums.StaleValueBehaviorRefresh,
		0,
	)

	return p, nil
}

// Retrieve implements aws.CredentialsProvider.
func (p *IDaaSPamAwsCredentialsProvider) Retrieve(ctx context.Context) (aws.Credentials, error) {
	cred, err := p.GetCredentials()
	if err != nil {
		return aws.Credentials{}, err
	}
	return aws.Credentials{
		AccessKeyID:    cred.AccessKeyId,
		SecretAccessKey: cred.SecretAccessKey,
		SessionToken:   cred.SessionToken,
		Source:         "IDaaSPamAwsCredentialsProvider",
		CanExpire:      true,
		Expires:        cred.Expiration,
	}, nil
}

func (p *IDaaSPamAwsCredentialsProvider) GetCredentials() (*domain.AwsStsCredential, error) {
	result, err := p.supplier.Get()
	if err != nil {
		return nil, err
	}
	return result.Value, nil
}

func (p *IDaaSPamAwsCredentialsProvider) refreshCredential() (*cache.RefreshResult[*domain.AwsStsCredential], error) {
	token, err := p.oidcTokenProvider.GetOidcToken()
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

	httpResponse, err := p.httpClient.Execute(httpRequest)
	if err != nil {
		return nil, sdkerrors.NewCredentialError("HttpError", "failed to call PAM API", err)
	}

	if !httpResponse.IsSuccess() {
		return nil, sdkerrors.NewCredentialError("PamApiError",
			fmt.Sprintf("PAM API returned status %d: %s", httpResponse.StatusCode, string(httpResponse.Body)), nil)
	}

	var responseMap map[string]interface{}
	if err := json.Unmarshal(httpResponse.Body, &responseMap); err != nil {
		return nil, sdkerrors.NewCredentialError("ParseError", "failed to parse PAM response", err)
	}

	accessCredential, ok := responseMap[adapterconstants.CloudAccountRoleAccessCredential]
	if !ok {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("error retrieving credentials from PAM result: %s", string(httpResponse.Body)), nil)
	}

	accessCredentialMap, ok := accessCredential.(map[string]interface{})
	if !ok {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("error retrieving credentials from PAM result: %s", string(httpResponse.Body)), nil)
	}

	stsToken, ok := accessCredentialMap[adapterconstants.AwsStsToken]
	if !ok {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("error retrieving credentials from PAM result: %s", string(httpResponse.Body)), nil)
	}

	stsTokenMap, ok := stsToken.(map[string]interface{})
	if !ok {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("error retrieving credentials from PAM result: %s", string(httpResponse.Body)), nil)
	}

	accessKeyId, _ := stsTokenMap[adapterconstants.AwsAccessKeyId].(string)
	secretAccessKey, _ := stsTokenMap[adapterconstants.AwsSecretAccessKey].(string)
	sessionToken, _ := stsTokenMap[adapterconstants.AwsSessionToken].(string)
	expirationStr, _ := stsTokenMap[adapterconstants.AwsExpiration].(string)

	if accessKeyId == "" || secretAccessKey == "" || sessionToken == "" {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("error retrieving credentials from PAM result: %s", string(httpResponse.Body)), nil)
	}

	expiration, err := parseUTCDate(expirationStr)
	if err != nil {
		return nil, sdkerrors.NewCredentialError("ParseError",
			fmt.Sprintf("failed to parse expiration date '%s'", expirationStr), err)
	}

	now := time.Now()
	expiresIn := expiration.Sub(now)
	prefetchTime := now
	if expiresIn > 0 {
		prefetchTime = expiration.Add(-expiresIn / 3)
	}

	credential := &domain.AwsStsCredential{
		AccessKeyId:    accessKeyId,
		SecretAccessKey: secretAccessKey,
		SessionToken:   sessionToken,
		Expiration:     expiration,
	}

	return &cache.RefreshResult[*domain.AwsStsCredential]{
		Value:     credential,
		ExpiresAt: prefetchTime,
	}, nil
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

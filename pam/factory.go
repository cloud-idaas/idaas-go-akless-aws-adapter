package pam

import (
	"context"
	"errors"
	"reflect"

	sdkconstants "github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

type oidcTokenAdapter struct {
	credProvider provider.IDaaSCredentialProvider
}

func (a *oidcTokenAdapter) GetOidcToken() (string, error) {
	return a.GetOidcTokenWithContext(context.Background())
}

// GetOidcTokenWithContext 实现 provider.OidcTokenProvider（v0.1.0-beta.1 新增接口方法），
// ctx 透传到底层凭证获取，支持取消与 deadline。
func (a *oidcTokenAdapter) GetOidcTokenWithContext(ctx context.Context) (string, error) {
	cred, err := a.credProvider.GetCredentialWithContext(ctx)
	if err != nil {
		return "", err
	}
	if nonNilInterface(cred) == nil {
		return "", errors.New("Core credential provider returned no credential")
	}
	return cred.GetAccessToken(), nil
}

// GetAwsCredentialsProvider creates a provider for roleArn using the initialized Core factory.
func GetAwsCredentialsProvider(roleArn string) (*IDaaSPamAwsCredentialsProvider, error) {
	return GetAwsCredentialsProviderWithOptions(roleArn)
}

// GetAwsCredentialsProviderWithOptions uses Core configuration as defaults.
// Options supplied by the caller override the corresponding defaults.
// HTTP requires Core's allowInsecureEndpoint setting. Changing instances requires a credential source for the target instance.
func GetAwsCredentialsProviderWithOptions(roleArn string, options ...CredentialsProviderOption) (*IDaaSPamAwsCredentialsProvider, error) {
	credProvider, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		return nil, err
	}

	coreConfig := factory.GetInstance().GetConfig()
	if coreConfig == nil {
		return nil, sdkerrors.NewConfigError(sdkconstants.IDaaSCredentialProviderFactoryNotInit, "Core factory configuration is unavailable", nil)
	}
	defaults := []CredentialsProviderOption{
		WithDeveloperApiEndpoint(coreConfig.DeveloperApiEndpoint),
		WithIdaasInstanceId(coreConfig.InstanceId),
		WithRoleArn(roleArn),
		WithUserAgentConfiguration(coreConfig.HttpConfiguration),
	}
	if coreConfig.HttpConfiguration != nil {
		if coreConfig.HttpConfiguration.ConnectTimeout > 0 {
			defaults = append(defaults, WithConnectTimeout(coreConfig.HttpConfiguration.ConnectTimeout))
		}
		if coreConfig.HttpConfiguration.ReadTimeout > 0 {
			defaults = append(defaults, WithReadTimeout(coreConfig.HttpConfiguration.ReadTimeout))
		}
	}
	// Share Core's resolved proxy snapshot so Token and PAM STS follow identical routing.
	proxyCfg := factory.GetProxyConfig()
	if proxyCfg != nil {
		if proxyCfg.UseEnvProxy != nil {
			defaults = append(defaults, WithUseEnvProxy(*proxyCfg.UseEnvProxy))
		}
		if proxyCfg.UseHttpsProxy != nil {
			defaults = append(defaults, WithUseHttpsProxy(*proxyCfg.UseHttpsProxy))
		}
		if proxyCfg.HttpsProxy != nil && (proxyCfg.UseHttpsProxy == nil || *proxyCfg.UseHttpsProxy) {
			defaults = append(defaults, WithHttpsProxy(*proxyCfg.HttpsProxy))
		}
	}
	cfg := applyCredentialsProviderOptions(append(defaults, options...))
	cfg.requireHTTPS = !coreConfig.AllowInsecureEndpoint
	if !cfg.credentialSourceSet {
		if coreConfig.InstanceId != "" && cfg.idaasInstanceId != coreConfig.InstanceId {
			return nil, sdkerrors.NewConfigError("InvalidParameter", "changing idaasInstanceId requires a credential source for the target instance", nil)
		}
		cfg.credentialProvider = credProvider
	}
	return newAwsCredentialsProvider(cfg)
}

// 将接口中的带类型 nil 归一化，以便凭据源和 HTTP 客户端使用相同的判空规则。
func nonNilInterface[T any](source T) T {
	value := reflect.ValueOf(source)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		if value.IsNil() {
			var zero T
			return zero
		}
	}
	return source
}

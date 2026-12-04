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
	if nonNilCredential(cred) == nil {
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

// Normalize interfaces containing a typed nil before using a source or its result.
func nonNilCredential[T any](source T) T {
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

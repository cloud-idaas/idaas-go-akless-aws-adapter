package pam

import (
	"context"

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
	return cred.GetAccessToken(), nil
}

func GetAwsCredentialsProvider(roleArn string) (*IDaaSPamAwsCredentialsProvider, error) {
	credProvider, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		return nil, err
	}

	return NewIDaaSPamAwsCredentialsProvider(
		WithOidcTokenProvider(&oidcTokenAdapter{credProvider: credProvider}),
		WithDeveloperApiEndpoint(factory.GetDeveloperApiEndpoint()),
		WithIdaasInstanceId(factory.GetIDaaSInstanceId()),
		WithRoleArn(roleArn),
		WithUserAgentConfiguration(factory.GetHttpConfig()),
	)
}

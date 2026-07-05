package pam

import (
	"context"
	"fmt"
	"sync"

	"github.com/aliyun/idaas-go-core-sdk/provider"
	"github.com/aws/aws-sdk-go-v2/aws"
)

// IDaaSPamAwsCredentialsProvider obtains AWS STS temporary credentials via the IDaaS PAM Developer API.
//
// It implements aws.CredentialsProvider so it can be used directly with all AWS SDK Go v2 service clients.
// Credentials are cached and automatically refreshed when they expire (with a 3-minute proactive buffer).
type IDaaSPamAwsCredentialsProvider struct {
	mu                   sync.Mutex
	idaasCredProvider    provider.IDaaSCredentialProvider
	developerApiEndpoint string
	instanceId           string
	roleArn              string
	cachedCredential     *AwsStsCredential
}

// NewIDaaSPamAwsCredentialsProvider creates a new IDaaSPamAwsCredentialsProvider with explicit configuration.
func NewIDaaSPamAwsCredentialsProvider(
	idaasCredProvider provider.IDaaSCredentialProvider,
	developerApiEndpoint string,
	instanceId string,
	roleArn string,
) *IDaaSPamAwsCredentialsProvider {
	return &IDaaSPamAwsCredentialsProvider{
		idaasCredProvider:    idaasCredProvider,
		developerApiEndpoint: developerApiEndpoint,
		instanceId:           instanceId,
		roleArn:              roleArn,
	}
}

// Retrieve implements aws.CredentialsProvider. It returns cached AWS credentials or refreshes them if expired.
func (p *IDaaSPamAwsCredentialsProvider) Retrieve(ctx context.Context) (aws.Credentials, error) {
	stsCred, err := p.getStsCredential()
	if err != nil {
		return aws.Credentials{}, err
	}

	return aws.Credentials{
		AccessKeyID:     stsCred.AccessKeyId,
		SecretAccessKey: stsCred.SecretAccessKey,
		SessionToken:    stsCred.SessionToken,
		Source:          "IDaaSPamAwsCredentialsProvider",
		CanExpire:       true,
		Expires:         stsCred.ExpirationTime,
	}, nil
}

// GetStsCredential returns the raw AWS STS credential for custom adaptation.
func (p *IDaaSPamAwsCredentialsProvider) GetStsCredential() (*AwsStsCredential, error) {
	return p.getStsCredential()
}

func (p *IDaaSPamAwsCredentialsProvider) getStsCredential() (*AwsStsCredential, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.cachedCredential != nil && !p.cachedCredential.IsExpired() {
		return p.cachedCredential, nil
	}

	idaasCred, err := p.idaasCredProvider.GetCredential()
	if err != nil {
		return nil, fmt.Errorf("failed to get IDaaS access token: %w", err)
	}
	accessToken := idaasCred.GetAccessToken()
	if accessToken == "" {
		return nil, fmt.Errorf("IDaaS access token is empty")
	}

	stsCred, err := ObtainAccessCredential(p.developerApiEndpoint, p.instanceId, p.roleArn, accessToken)
	if err != nil {
		return nil, fmt.Errorf("failed to obtain access credential: %w", err)
	}

	p.cachedCredential = stsCred
	return stsCred, nil
}

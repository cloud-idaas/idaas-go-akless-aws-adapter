package pam

import (
	"github.com/aliyun/idaas-go-core-sdk/factory"
)

// NewAwsCredentialsProvider is a convenience factory that creates an IDaaSPamAwsCredentialsProvider
// using configuration from the IDaaS Core SDK singleton factory.
//
// The factory must be initialized before calling this function
// (e.g., factory.GetInstance().Initialize(cfg)).
//
// Since aws.CredentialsProvider.Retrieve() returns an error, no preflight check is needed —
// configuration errors will surface on the first Retrieve() call.
func NewAwsCredentialsProvider(roleArn string) (*IDaaSPamAwsCredentialsProvider, error) {
	return newPamProvider(roleArn)
}

func newPamProvider(roleArn string) (*IDaaSPamAwsCredentialsProvider, error) {
	f := factory.GetInstance()
	cfg := f.GetConfig()

	credProvider, err := f.CreateCredentialProvider()
	if err != nil {
		return nil, err
	}

	return NewIDaaSPamAwsCredentialsProvider(
		credProvider,
		cfg.DeveloperApiEndpoint,
		cfg.InstanceId,
		roleArn,
	), nil
}

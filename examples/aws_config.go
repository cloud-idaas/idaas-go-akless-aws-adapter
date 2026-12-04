// Package exampleconfig shows how to configure AWS SDK v2 with PAM credentials.
package exampleconfig

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
)

// Load installs the PAM provider directly so it controls credential refresh.
func Load(ctx context.Context, provider aws.CredentialsProvider, region string) (aws.Config, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region), awsconfig.WithCredentialsProvider(provider))
	if err == nil {
		cfg.Credentials = provider
	}
	return cfg, err
}

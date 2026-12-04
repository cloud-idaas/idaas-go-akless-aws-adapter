package exampleconfig

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/cloud-idaas/idaas-go-akless-aws-adapter/examples/internal/rotationtest"
)

func TestAWSConfigUsesPAMRefreshPolicy(t *testing.T) {
	rotationtest.Check(t, func(ctx context.Context, provider aws.CredentialsProvider) (aws.CredentialsProvider, error) {
		cfg, err := Load(ctx, provider, "us-east-1")
		return cfg.Credentials, err
	})
}

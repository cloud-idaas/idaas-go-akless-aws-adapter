package main

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/cloud-idaas/idaas-go-akless-aws-adapter/examples/internal/rotationtest"
)

func TestS3ClientUsesPAMRefreshPolicy(t *testing.T) {
	rotationtest.Check(t, func(ctx context.Context, provider aws.CredentialsProvider) (aws.CredentialsProvider, error) {
		client, err := newS3Client(ctx, provider, "us-east-1")
		if err != nil {
			return nil, err
		}
		return client.Options().Credentials, nil
	})
}

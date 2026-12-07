// Sample: Use IDaaS PAM AKless authentication to access Amazon S3.
//
// Prerequisites:
// 1. Configure idaas-go-core-sdk (config file with scope "urn:cloud:idaas:pam|.all")
// 2. Ensure the PAM role has AWS S3 permissions
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	exampleconfig "github.com/cloud-idaas/idaas-go-akless-aws-adapter/examples"
	"github.com/cloud-idaas/idaas-go-akless-aws-adapter/pam"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

func newS3Client(ctx context.Context, provider aws.CredentialsProvider, region string) (*s3.Client, error) {
	cfg, err := exampleconfig.Load(ctx, provider, region)
	if err != nil {
		return nil, err
	}
	return s3.NewFromConfig(cfg), nil
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	// 1. Initialize IDaaS Core SDK
	if err := factory.Init(); err != nil {
		return fmt.Errorf("Failed to initialize IDaaS: %w", err)
	}

	// 2. Create AWS credentials provider via factory
	// Omit WithDurationSeconds (or use GetAwsCredentialsProvider) for the PAM default.
	awsProvider, err := pam.GetAwsCredentialsProviderWithOptions("your-role-arn", pam.WithDurationSeconds(1800))
	if err != nil {
		return fmt.Errorf("Failed to create AWS credentials provider: %w", err)
	}
	defer func() {
		if err := awsProvider.Close(); err != nil {
			log.Printf("Close AWS credentials provider: %v", err)
		}
	}()

	// 3. Create the S3 client with IDaaS credentials.
	ctx := context.Background()
	s3Client, err := newS3Client(ctx, awsProvider, "us-east-1")
	if err != nil {
		return fmt.Errorf("Failed to load AWS config: %w", err)
	}

	// 4. List buckets.
	output, err := s3Client.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		return fmt.Errorf("Failed to list buckets: %w", err)
	}

	fmt.Println("=== S3 Buckets ===")
	for _, bucket := range output.Buckets {
		fmt.Printf("  %s (created: %s)\n", *bucket.Name, bucket.CreationDate)
	}
	fmt.Printf("Total: %d buckets\n", len(output.Buckets))
	return nil
}

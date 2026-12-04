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
	idaasconfig "github.com/cloud-idaas/idaas-go-core-sdk/config"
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
	// 1. Initialize IDaaS Core SDK
	idaasCfg, err := idaasconfig.NewConfigReader().LoadWithPriority("")
	if err != nil {
		log.Fatalf("Failed to load IDaaS config: %v", err)
	}
	if err := factory.InitWithConfig(idaasCfg); err != nil {
		log.Fatalf("Failed to initialize IDaaS: %v", err)
	}

	// 2. Create AWS credentials provider via factory
	// Omit WithDurationSeconds (or use GetAwsCredentialsProvider) for the PAM default.
	awsProvider, err := pam.GetAwsCredentialsProviderWithOptions("your-role-arn", pam.WithDurationSeconds(1800))
	if err != nil {
		log.Fatalf("Failed to create AWS credentials provider: %v", err)
	}

	// 3. Create the S3 client with IDaaS credentials.
	ctx := context.Background()
	s3Client, err := newS3Client(ctx, awsProvider, "us-east-1")
	if err != nil {
		log.Fatalf("Failed to load AWS config: %v", err)
	}

	// 4. List buckets.
	output, err := s3Client.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		log.Fatalf("Failed to list buckets: %v", err)
	}

	fmt.Println("=== S3 Buckets ===")
	for _, bucket := range output.Buckets {
		fmt.Printf("  %s (created: %s)\n", *bucket.Name, bucket.CreationDate)
	}
	fmt.Printf("Total: %d buckets\n", len(output.Buckets))
}

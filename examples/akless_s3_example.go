//go:build ignore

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

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/cloud-idaas/idaas-go-akless-aws-adapter/pam"
	idaasconfig "github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

func main() {
	// 1. Initialize IDaaS Core SDK
	idaasCfg, err := idaasconfig.NewConfigReader().LoadWithPriority("")
	if err != nil {
		log.Fatalf("Failed to load IDaaS config: %v", err)
	}
	if err := factory.GetInstance().Initialize(idaasCfg); err != nil {
		log.Fatalf("Failed to initialize IDaaS: %v", err)
	}

	// 2. Create AWS credentials provider via factory
	// Omit WithDurationSeconds (or use GetAwsCredentialsProvider) for the PAM default.
	awsProvider, err := pam.GetAwsCredentialsProviderWithOptions("your-role-arn", pam.WithDurationSeconds(1800))
	if err != nil {
		log.Fatalf("Failed to create AWS credentials provider: %v", err)
	}

	// 3. Create AWS SDK config with IDaaS credentials
	awsCfg, err := awsconfig.LoadDefaultConfig(context.TODO(),
		awsconfig.WithCredentialsProvider(awsProvider),
		awsconfig.WithRegion("us-east-1"),
	)
	if err != nil {
		log.Fatalf("Failed to load AWS config: %v", err)
	}

	// 4. Create S3 client and list buckets
	s3Client := s3.NewFromConfig(awsCfg)
	output, err := s3Client.ListBuckets(context.TODO(), &s3.ListBucketsInput{})
	if err != nil {
		log.Fatalf("Failed to list buckets: %v", err)
	}

	fmt.Println("=== S3 Buckets ===")
	for _, bucket := range output.Buckets {
		fmt.Printf("  %s (created: %s)\n", *bucket.Name, bucket.CreationDate)
	}
	fmt.Printf("Total: %d buckets\n", len(output.Buckets))
}

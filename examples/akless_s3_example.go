//go:build ignore

package main

import (
	"context"
	"fmt"
	"log"

	"github.com/aliyun/idaas-go-akless-aws-adapter/pam"
	"github.com/aliyun/idaas-go-core-sdk/factory"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Sample: Use IDaaS PAM AKless authentication to access Amazon S3.
//
// Prerequisites:
// 1. Configure idaas-go-core-sdk (config file with scope "urn:cloud:idaas:pam|.all")
// 2. Ensure the PAM role has AWS S3 permissions
func main() {
	// 1. Initialize IDaaS Core SDK
	f := factory.GetInstance()
	if err := f.Initialize(nil); err != nil {
		log.Fatalf("Failed to initialize IDaaS: %v", err)
	}

	// 2. Create AWS credentials provider via factory
	awsProvider, err := pam.NewAwsCredentialsProvider("your-role-arn")
	if err != nil {
		log.Fatalf("Failed to create AWS credentials provider: %v", err)
	}

	// 3. Create AWS SDK config with IDaaS credentials
	cfg, err := config.LoadDefaultConfig(context.TODO(),
		config.WithCredentialsProvider(awsProvider),
		config.WithRegion("us-east-1"),
	)
	if err != nil {
		log.Fatalf("Failed to load AWS config: %v", err)
	}

	// 4. Create S3 client and list buckets
	s3Client := s3.NewFromConfig(cfg)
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

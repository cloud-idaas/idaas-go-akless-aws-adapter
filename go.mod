module github.com/aliyun/idaas-go-akless-aws-adapter

go 1.25.0

require (
	github.com/aliyun/idaas-go-core-sdk v0.0.0
	github.com/aws/aws-sdk-go-v2 v1.36.3
	github.com/aws/aws-sdk-go-v2/config v1.29.14
	github.com/aws/aws-sdk-go-v2/service/s3 v1.79.3
)

replace github.com/aliyun/idaas-go-core-sdk => ../idaas-go-core-sdk

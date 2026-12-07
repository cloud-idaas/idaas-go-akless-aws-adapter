package constants

const (
	CloudAccountRoleAccessCredential = "cloudAccountRoleAccessCredential"
	AwsStsToken                      = "awsStsToken"
	AwsAccessKeyId                   = "accessKeyId"
	AwsSecretAccessKey               = "secretAccessKey"
	AwsSessionToken                  = "sessionToken"
	AwsExpiration                    = "expiration"
)

// AccessCredentialExpiresAt 是 PAM 返回的角色凭据外层到期时间字段。
const AccessCredentialExpiresAt = "accessCredentialExpiresAt"

// ExpiredPamCredential identifies an already-expired credential returned by PAM.
const ExpiredPamCredential = "ExpiredPamCredential"

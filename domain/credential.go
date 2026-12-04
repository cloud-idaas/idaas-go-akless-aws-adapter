package domain

import "time"

type AwsStsCredential struct {
	AccessKeyId     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
}

func (c *AwsStsCredential) GetAccessKeyId() string {
	return c.AccessKeyId
}

func (c *AwsStsCredential) GetSecretAccessKey() string {
	return c.SecretAccessKey
}

func (c *AwsStsCredential) GetSessionToken() string {
	return c.SessionToken
}

func (c *AwsStsCredential) GetExpiration() time.Time {
	return c.Expiration
}

// String omits the credential fields from formatted diagnostics.
func (AwsStsCredential) String() string { return "AwsStsCredential{redacted}" }

// GoString also redacts Go-syntax formatting.
func (c AwsStsCredential) GoString() string { return c.String() }

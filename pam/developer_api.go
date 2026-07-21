package pam

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var httpClient = &http.Client{Timeout: 15 * time.Second}

const (
	// ObtainAccessCredentialPathTemplate Developer API path for obtaining cloud account role access credentials.
	ObtainAccessCredentialPathTemplate = "/v2/%s/cloudAccountRoles/_/actions/obtainAccessCredential"
	// QueryParamRoleExternalId query parameter key for the role ARN.
	QueryParamRoleExternalId = "cloudAccountRoleExternalId"
)

// AwsStsCredential represents AWS STS temporary credentials obtained from the PAM Developer API.
type AwsStsCredential struct {
	AccessKeyId    string    `json:"accessKeyId"`
	SecretAccessKey string    `json:"secretAccessKey"`
	SessionToken   string    `json:"sessionToken"`
	Expiration     string    `json:"expiration"`
	ExpirationTime time.Time `json:"-"`
}

// IsExpired returns true if the credential has expired or will expire within 3 minutes.
func (s *AwsStsCredential) IsExpired() bool {
	return time.Now().After(s.ExpirationTime.Add(-3 * time.Minute))
}

// developerApiResponse is the top-level JSON response from the PAM Developer API.
type developerApiResponse struct {
	CloudAccountRoleAccessCredential *cloudAccountRoleAccessCredential `json:"cloudAccountRoleAccessCredential"`
}

type cloudAccountRoleAccessCredential struct {
	AwsStsToken *AwsStsCredential `json:"awsStsToken"`
}

// ObtainAccessCredential calls the IDaaS PAM Developer API to obtain AWS STS temporary credentials.
//
// Request: GET {endpoint}/v2/{instanceId}/cloudAccountRoles/_/actions/obtainAccessCredential?cloudAccountRoleExternalId={roleArn}
// Header: Authorization: Bearer {accessToken}
func ObtainAccessCredential(ctx context.Context, developerApiEndpoint, instanceId, roleArn, accessToken string) (*AwsStsCredential, error) {
	endpoint := normalizeEndpoint(developerApiEndpoint)
	path := fmt.Sprintf(ObtainAccessCredentialPathTemplate, instanceId)
	requestUrl := fmt.Sprintf("%s%s?%s=%s", endpoint, path, QueryParamRoleExternalId, url.QueryEscape(roleArn))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestUrl, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to call Developer API: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Developer API returned HTTP %d: %s", resp.StatusCode, string(body))
	}

	var apiResp developerApiResponse
	if err := json.Unmarshal(body, &apiResp); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w, body: %s", err, string(body))
	}

	if apiResp.CloudAccountRoleAccessCredential == nil || apiResp.CloudAccountRoleAccessCredential.AwsStsToken == nil {
		return nil, fmt.Errorf("response does not contain AWS STS credentials, body: %s", string(body))
	}

	stsCred := apiResp.CloudAccountRoleAccessCredential.AwsStsToken

	expTime, err := time.Parse(time.RFC3339, stsCred.Expiration)
	if err != nil {
		expTime, err = time.Parse("2006-01-02T15:04:05Z", stsCred.Expiration)
		if err != nil {
			return nil, fmt.Errorf("failed to parse expiration time '%s': %w", stsCred.Expiration, err)
		}
	}
	stsCred.ExpirationTime = expTime

	return stsCred, nil
}

// normalizeEndpoint trims whitespace, removes trailing slashes, and auto-prepends "https://" if no scheme is present.
func normalizeEndpoint(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	endpoint = strings.TrimRight(endpoint, "/")
	if endpoint == "" {
		return endpoint
	}
	lower := strings.ToLower(endpoint)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		endpoint = "https://" + endpoint
	}
	return endpoint
}

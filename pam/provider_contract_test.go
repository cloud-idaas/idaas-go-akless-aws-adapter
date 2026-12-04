package pam

import (
	"context"
	"errors"
	"testing"
	"time"

	sdkconstants "github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkdomain "github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestCanceledCallerWithFreshCredentials(t *testing.T) {
	for _, mode := range []enums.FailureMode{enums.FailureModeStrict, enums.FailureModeLenient} {
		t.Run(string(mode), func(t *testing.T) {
			p, h, _ := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
				return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, time.Now().Add(time.Hour).Format(time.RFC3339))}, nil
			}, WithFailureMode(mode))
			if _, err := p.GetCredentials(); err != nil {
				t.Fatal(err)
			}
			canceled, cancel := context.WithCancel(context.Background())
			cancel()
			expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			defer stop()
			for _, ctx := range []context.Context{canceled, expired} {
				value, err := p.GetCredentialsWithContext(ctx)
				var cacheErr *sdkerrors.CacheError
				if value != nil || !errors.Is(err, ctx.Err()) || !errors.As(err, &cacheErr) || cacheErr.Code != sdkconstants.ClientRequestCanceled {
					t.Fatalf("canceled read must return the caller's context error, got %T", err)
				}
			}
			if h.callCount() != 1 {
				t.Fatal("a canceled caller triggered a credential refresh")
			}
		})
	}
}

func TestCoreCredentialSourceOption(t *testing.T) {
	core := &fakeIDaaSCredentialProvider{cred: &fakeCredential{accessToken: "core-fixture"}}
	oidc := &fakeOidcTokenProvider{token: "oidc-fixture"}
	base := []CredentialsProviderOption{WithRoleArn("role"), WithIdaasInstanceId("instance"), WithDeveloperApiEndpoint("example.test")}
	for _, tc := range []struct {
		name string
		opts []CredentialsProviderOption
		want string
	}{
		{"core only", []CredentialsProviderOption{WithCredentialProvider(core)}, "core-fixture"},
		{"core last", []CredentialsProviderOption{WithOidcTokenProvider(oidc), WithCredentialProvider(core)}, "oidc-fixture"},
		{"nil oidc falls back to core", []CredentialsProviderOption{WithCredentialProvider(core), WithOidcTokenProvider(nil)}, "core-fixture"},
		{"oidc last", []CredentialsProviderOption{WithCredentialProvider(core), WithOidcTokenProvider(oidc)}, "oidc-fixture"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := NewIDaaSPamAwsCredentialsProvider(append(base, tc.opts...)...)
			if err != nil {
				t.Fatal(err)
			}
			token, err := p.oidcTokenProvider.GetOidcTokenWithContext(context.Background())
			if err != nil || token != tc.want {
				t.Fatal("the selected source did not supply the bearer token")
			}
		})
	}
	_, err := NewIDaaSPamAwsCredentialsProvider(append(base, WithCredentialProvider(nil))...)
	var configErr *sdkerrors.ConfigError
	if !errors.As(err, &configErr) || configErr.Code != "InvalidParameter" {
		t.Fatalf("missing source must fail during construction, got %T", err)
	}
	p, err := NewIDaaSPamAwsCredentialsProvider(append(base, WithCredentialProvider(&fakeIDaaSCredentialProvider{}))...)
	if err != nil {
		t.Fatal(err)
	}
	if token, err := p.oidcTokenProvider.GetOidcToken(); err == nil || token != "" {
		t.Fatal("a missing Core credential must fail without a bearer token")
	}
}

func TestBlankOIDCNeverCallsPAM(t *testing.T) {
	for _, token := range []string{"", " \t\n"} {
		p, h, oidc := newTestProvider(t, nil)
		oidc.token = token
		value, err := p.Retrieve(context.Background())
		var credErr *sdkerrors.CredentialError
		if value.HasKeys() || !errors.As(err, &credErr) || credErr.Code != "OidcTokenError" || h.callCount() != 0 {
			t.Fatalf("invalid OIDC token reached PAM or returned an unexpected error type %T", err)
		}
	}
}

func TestEndpointValidationBeforeAuthentication(t *testing.T) {
	base := []CredentialsProviderOption{WithRoleArn("role"), WithIdaasInstanceId("instance"), WithOidcTokenProvider(&fakeOidcTokenProvider{})}
	for _, endpoint := range []string{" ", "https://", "http:///", "ftp://example.test", "https://u@example.test", "https://example.test?q=1", "https://example.test/#fragment"} {
		_, err := NewIDaaSPamAwsCredentialsProvider(append(base, WithDeveloperApiEndpoint(endpoint))...)
		var cfgErr *sdkerrors.ConfigError
		if !errors.As(err, &cfgErr) || cfgErr.Code != "InvalidParameter" {
			t.Fatalf("invalid endpoint must be rejected during construction, got %T", err)
		}
	}
	for endpoint, want := range map[string]string{" example.test:8443/api/ ": "https://example.test:8443/api", "http://127.0.0.1:1234/": "http://127.0.0.1:1234"} {
		p, err := NewIDaaSPamAwsCredentialsProvider(append(base, WithDeveloperApiEndpoint(endpoint))...)
		if err != nil || p.GetDeveloperApiEndpoint() != want {
			t.Fatal("valid endpoint was not normalized correctly")
		}
	}
}

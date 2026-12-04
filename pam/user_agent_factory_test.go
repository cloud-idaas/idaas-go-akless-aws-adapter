package pam

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	corehttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
)

func TestAdapterFactoryUserAgent(t *testing.T) {
	enabled, disabled := true, false
	for _, tc := range []struct {
		name string
		hc   *config.HttpConfiguration
	}{
		{"default", nil},
		{"alias", &config.HttpConfiguration{
			UserAgentHostnameEnabled: &enabled, UserAgentHostname: "adapter-host-alias",
			UserAgentApplicationName: "adapter-test-app", UserAgentApplicationVersion: "app-version-7",
			UserAgentDeploymentEnvironment: "test-deployment",
		}},
		{"disabled", &config.HttpConfiguration{
			UserAgentHostnameEnabled: &disabled, UserAgentHostname: "must-not-be-sent",
			UserAgentApplicationName: "adapter-test-app", UserAgentApplicationVersion: "app-version-7",
			UserAgentDeploymentEnvironment: "test-deployment",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factory.Reset()
			t.Cleanup(factory.Reset)
			var mu sync.Mutex
			var tokenUA, pamUA string
			tokenCalls, pamCalls := 0, 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/token" {
					tokenCalls++
					tokenUA = r.UserAgent()
					fmt.Fprint(w, `{"access_token":"synthetic-adapter-ua-token","token_type":"Bearer","expires_in":300,"scope":"urn:cloud:idaas:pam|.all"}`)
					return
				}
				pamCalls++
				pamUA = r.UserAgent()
				if r.Method != http.MethodGet || r.URL.Query().Get("cloudAccountRoleExternalId") != "adapter-ua-role" {
					t.Error("adapter PAM request method or role changed")
				}
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"code":"credential_not_found","message":"synthetic UA test"}`)
			}))
			t.Cleanup(srv.Close)
			t.Setenv("IDAAS_ADAPTER_UA_TEST_SECRET", "synthetic-adapter-ua-secret")
			cfg := &config.IDaaSClientConfig{
				ClientId: "app_ua_test", InstanceId: "idaas_ua_test",
				IssuerEndpoint: srv.URL, TokenEndpoint: srv.URL + "/token", DeveloperApiEndpoint: srv.URL,
				Scope: "urn:cloud:idaas:pam|.all", AllowInsecureEndpoint: true,
				HttpConfiguration: tc.hc,
				AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
					IdentityType:           enums.AuthenticationIdentityClient,
					AuthnMethod:            enums.TokenAuthnMethodClientSecretBasic,
					ClientSecretEnvVarName: "IDAAS_ADAPTER_UA_TEST_SECRET",
				},
			}
			if err := factory.InitWithConfig(cfg); err != nil {
				t.Fatalf("Core initialization: %v", err)
			}
			explicit := &fakeIDaaSCredentialProvider{cred: &fakeCredential{accessToken: "explicit-fixture"}}
			custom, err := GetAwsCredentialsProviderWithOptions("adapter-ua-role", WithCredentialProvider(explicit))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = custom.supplier.Close() })
			if token, err := custom.oidcTokenProvider.GetOidcToken(); err != nil || token != "explicit-fixture" {
				t.Fatal("the factory did not honor the explicit Core credential source")
			}
			p, err := GetAwsCredentialsProvider("adapter-ua-role")
			if err != nil {
				t.Fatalf("adapter construction: %v", err)
			}
			t.Cleanup(func() { _ = p.supplier.Close() })
			if _, err := p.GetCredentialsWithContext(context.Background()); err == nil {
				t.Fatal("expected synthetic PAM 404")
			}
			want, err := corehttp.BuildUserAgentWithConfiguration(tc.hc)
			if err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if tokenCalls != 1 || pamCalls != 1 {
				t.Fatalf("request counts token=%d PAM=%d, want 1 each", tokenCalls, pamCalls)
			}
			if tokenUA != want {
				t.Error("Core Token request must retain its configured UA")
			}
			if pamUA != want+" idaas-go-akless-aws-adapter/0.0.0-dev" {
				t.Error("PAM UA must equal configured Core UA plus the adapter repository and its own version")
			}
			if strings.Count(pamUA, "idaas-go-akless-aws-adapter/") != 1 || strings.Count(pamUA, "idaas-go-core-sdk/") != 1 {
				t.Error("each participating SDK must appear exactly once")
			}
			if strings.Contains(pamUA, "idaas-go-pam-client-sdk/") {
				t.Error("direct adapter calls must not claim the unused PAM Client SDK")
			}
			for _, secret := range []string{"synthetic-adapter-ua-secret", "synthetic-adapter-ua-token"} {
				if strings.Contains(pamUA, secret) || strings.Contains(tokenUA, secret) {
					t.Error("UA contains authentication material")
				}
			}
		})
	}
}

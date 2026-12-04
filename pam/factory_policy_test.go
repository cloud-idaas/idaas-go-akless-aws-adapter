package pam

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

type emptyCoreCredential struct {
	provider.IDaaSCredentialProvider
	result credential.IDaaSCredential
}

func (s emptyCoreCredential) GetCredentialWithContext(context.Context) (credential.IDaaSCredential, error) {
	return s.result, nil
}

func TestEmptyCoreResultFailsBeforePAM(t *testing.T) {
	for _, result := range []credential.IDaaSCredential{nil, (*fakeCredential)(nil)} {
		source := &oidcTokenAdapter{credProvider: emptyCoreCredential{result: result}}
		if token, err := source.GetOidcTokenWithContext(context.Background()); token != "" || err == nil {
			t.Fatal("empty Core credential returned a bearer token or no error")
		}
	}
}

type factoryPolicyHTTP struct{ sdkhttp.HttpClient }

func (factoryPolicyHTTP) ExecuteContext(_ context.Context, req *domain.HttpRequest) (*domain.HttpResponse, error) {
	if req.URL != "https://issuer.example.test/token" {
		return nil, errors.New("unexpected request during factory construction")
	}
	return &domain.HttpResponse{StatusCode: 200, Body: []byte(`{"access_token":"fixture","token_type":"Bearer","expires_in":3600}`)}, nil
}

func TestFactoryEndpointAndCredentialSourcePolicy(t *testing.T) {
	t.Setenv("PAM_FACTORY_POLICY_SECRET", "fixture")
	for _, allowHTTP := range []bool{false, true} {
		factory.Reset()
		t.Cleanup(factory.Reset)
		factory.GetInstance().WithHttpClient(factoryPolicyHTTP{})
		err := factory.InitWithConfig(&config.IDaaSClientConfig{
			ClientId: "app", InstanceId: "current", Scope: "urn:cloud:idaas:pam|.all",
			IssuerEndpoint: "https://issuer.example.test", TokenEndpoint: "https://issuer.example.test/token",
			DeveloperApiEndpoint: "https://pam.example.test", AllowInsecureEndpoint: allowHTTP,
			AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
				AuthnMethod: enums.TokenAuthnMethodClientSecretPost, IdentityType: enums.AuthenticationIdentityClient,
				ClientSecretEnvVarName: "PAM_FACTORY_POLICY_SECRET",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		active, err := factory.GetIDaaSCredentialProvider()
		if err != nil {
			t.Fatal(err)
		}
		oidc := &fakeOidcTokenProvider{token: "from-oidc"}
		core := &fakeIDaaSCredentialProvider{cred: &fakeCredential{accessToken: "from-core"}}
		for _, tc := range []struct {
			name      string
			options   []CredentialsProviderOption
			wantToken string
		}{
			{"inherit", nil, "fixture"},
			{"switch without source", []CredentialsProviderOption{WithIdaasInstanceId("other")}, ""},
			{"explicit shared provider", []CredentialsProviderOption{WithIdaasInstanceId("other"), WithCredentialProvider(active)}, "fixture"},
			{"explicit nil OIDC", []CredentialsProviderOption{WithOidcTokenProvider(nil)}, ""},
			{"explicit nil Core", []CredentialsProviderOption{WithCredentialProvider(nil)}, ""},
			{"switch with typed nil", []CredentialsProviderOption{WithIdaasInstanceId("other"), WithOidcTokenProvider((*fakeOidcTokenProvider)(nil))}, ""},
			{"switch using Core", []CredentialsProviderOption{WithIdaasInstanceId("other"), WithCredentialProvider(core), WithOidcTokenProvider(nil)}, "from-core"},
			{"switch using OIDC", []CredentialsProviderOption{WithIdaasInstanceId("other"), WithOidcTokenProvider(oidc), WithCredentialProvider(core)}, "from-oidc"},
			{"OIDC takes precedence", []CredentialsProviderOption{WithCredentialProvider(core), WithOidcTokenProvider(oidc)}, "from-oidc"},
		} {
			p, err := GetAwsCredentialsProviderWithOptions("role", tc.options...)
			if tc.wantToken == "" {
				var cfgErr *sdkerrors.ConfigError
				if p != nil || !errors.As(err, &cfgErr) || cfgErr.ErrorCode() != "InvalidParameter" {
					t.Fatalf("%s: expected configuration error, got %T", tc.name, err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			token, err := p.oidcTokenProvider.GetOidcTokenWithContext(context.Background())
			if err != nil || token != tc.wantToken {
				t.Fatalf("%s: wrong credential source", tc.name)
			}
			p.supplier.Close()
		}
		p, err := GetAwsCredentialsProviderWithOptions("role", WithDeveloperApiEndpoint(" HTTP://localhost:8080 "))
		if allowHTTP {
			if err != nil || !strings.EqualFold(p.GetDeveloperApiEndpoint(), "http://localhost:8080") {
				t.Fatalf("Core HTTP opt-in not preserved: %v", err)
			}
			p.supplier.Close()
		} else {
			var cfgErr *sdkerrors.ConfigError
			if p != nil || !errors.As(err, &cfgErr) || cfgErr.ErrorCode() != constants.InsecureTLSDisallowed {
				t.Fatalf("expected TLS configuration error, got %T", err)
			}
		}
	}
}

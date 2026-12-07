package pam

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	sdkconstants "github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkdomain "github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

func boolPtr(v bool) *bool {
	return &v
}

func strPtr(v string) *string {
	return &v
}

func startAWSTestConnectProxy(
	t *testing.T,
	allowed map[string]string,
	rejectLabel string,
	proxyPass string,
	tunnels *[]string,
	tunnelsMu *sync.Mutex,
) *httptest.Server {
	t.Helper()
	var connMu sync.Mutex
	conns := make(map[net.Conn]struct{})
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if proxyPass != "" {
			wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("proxy-user:"+proxyPass))
			if r.Header.Get("Proxy-Authorization") != wantAuth {
				w.WriteHeader(http.StatusProxyAuthRequired)
				return
			}
		}
		label, ok := allowed[r.Host]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		tunnelsMu.Lock()
		*tunnels = append(*tunnels, label)
		tunnelsMu.Unlock()
		if label == rejectLabel {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		upstream, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		connMu.Lock()
		conns[conn], conns[upstream] = struct{}{}, struct{}{}
		connMu.Unlock()
		defer func() {
			connMu.Lock()
			delete(conns, conn)
			delete(conns, upstream)
			connMu.Unlock()
		}()
		_, _ = brw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = brw.Flush()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.Copy(upstream, brw)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(conn, upstream)
		_ = conn.Close()
		<-done
	}))
	t.Cleanup(func() {
		connMu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		connMu.Unlock()
		proxy.Close()
	})
	return proxy
}

func TestAWSFactoryInheritsHttpConfigurationAndAllowsOverrides(t *testing.T) {
	t.Setenv("AWS_FACTORY_SECRET", "fixture-secret")
	factory.Reset()
	t.Cleanup(factory.Reset)

	factory.GetInstance().WithHttpClient(factoryPolicyHTTP{})
	err := factory.InitWithConfigAndProxy(&config.IDaaSClientConfig{
		ClientId:             "app",
		InstanceId:           "inst",
		Scope:                "urn:cloud:idaas:pam|.all",
		IssuerEndpoint:       "https://issuer.example.test",
		TokenEndpoint:        "https://issuer.example.test/token",
		DeveloperApiEndpoint: "https://pam.example.test",
		AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
			AuthnMethod:            enums.TokenAuthnMethodClientSecretPost,
			IdentityType:           enums.AuthenticationIdentityClient,
			ClientSecretEnvVarName: "AWS_FACTORY_SECRET",
		},
		HttpConfiguration: &config.HttpConfiguration{
			ConnectTimeout:      2500,
			ReadTimeout:         3500,
			UnsafeIgnoreSSLCert: true,
		},
	}, &config.ProxyConfiguration{UseEnvProxy: boolPtr(true)})
	if err != nil {
		t.Fatalf("InitWithConfig failed: %v", err)
	}

	inherited, err := GetAwsCredentialsProvider("arn:aws:iam::123456789012:role/test")
	if err != nil {
		t.Fatalf("GetAwsCredentialsProvider failed: %v", err)
	}
	defer inherited.Close()
	if verifier, ok := inherited.httpClient.(interface{ RequireVerifiedTLS() error }); !ok || verifier.RequireVerifiedTLS() != nil {
		t.Fatal("PAM 默认客户端必须独立校验证书")
	}
	if inherited.GetConnectTimeout() != 2500 || inherited.GetReadTimeout() != 3500 {
		t.Fatalf("timeouts not inherited: connect=%d read=%d", inherited.GetConnectTimeout(), inherited.GetReadTimeout())
	}

	shared := &sharedPamClient{}
	injected, err := GetAwsCredentialsProviderWithOptions("role", WithHttpClient(shared))
	if err != nil {
		t.Fatal(err)
	}
	if injected.httpClient != shared {
		t.Fatal("工厂未使用注入的 PAM 客户端")
	}
	if err := injected.Close(); err != nil {
		t.Fatal(err)
	}
	if shared.closed {
		t.Fatal("工厂创建的 Provider 关闭了共享客户端")
	}

	overridden, err := GetAwsCredentialsProviderWithOptions(
		"arn:aws:iam::123456789012:role/test",
		WithConnectTimeout(4000),
		WithReadTimeout(6000),
		WithUnsafeIgnoreSSLCert(false),
		WithUseEnvProxy(false),
		WithUseHttpsProxy(false),
		WithHttpsProxy(""),
	)
	if err != nil {
		t.Fatalf("GetAwsCredentialsProviderWithOptions failed: %v", err)
	}
	defer overridden.Close()
	if overridden.GetConnectTimeout() != 4000 || overridden.GetReadTimeout() != 6000 {
		t.Fatalf("explicit timeouts did not override Core config: connect=%d read=%d", overridden.GetConnectTimeout(), overridden.GetReadTimeout())
	}
}

func TestAWSPublicChain_ProxyRoutingPrecedenceAndFrozenSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name             string
		httpCfg          *config.HttpConfiguration
		proxyCfg         *config.ProxyConfiguration
		envUseHttpsProxy string
		explicitProxyURL bool
		mutateEnvAfter   bool
		options          []CredentialsProviderOption
		wantTunnels      []string
	}{
		{
			name:             "explicit_address_overrides_inherited_direct",
			httpCfg:          &config.HttpConfiguration{UnsafeIgnoreSSLCert: true},
			proxyCfg:         &config.ProxyConfiguration{UseEnvProxy: boolPtr(false)},
			explicitProxyURL: true,
			wantTunnels:      []string{"PAM"},
		},
		{
			name:             "explicit_address_and_enable_proxy_only_pam",
			httpCfg:          &config.HttpConfiguration{UnsafeIgnoreSSLCert: true},
			proxyCfg:         &config.ProxyConfiguration{UseEnvProxy: boolPtr(false)},
			explicitProxyURL: true,
			options:          []CredentialsProviderOption{WithUseHttpsProxy(true)},
			wantTunnels:      []string{"PAM"},
		},
		{
			name: "proxy_disabled",
			httpCfg: &config.HttpConfiguration{
				ConnectTimeout: 2000, ReadTimeout: 3000, UnsafeIgnoreSSLCert: true,
			},
			proxyCfg:    &config.ProxyConfiguration{UseEnvProxy: boolPtr(false)},
			wantTunnels: nil,
		},
		{
			name: "use_env_proxy_enabled_both",
			httpCfg: &config.HttpConfiguration{
				ConnectTimeout: 2000, ReadTimeout: 3000, UnsafeIgnoreSSLCert: true,
			},
			proxyCfg:    &config.ProxyConfiguration{UseEnvProxy: boolPtr(true)},
			wantTunnels: []string{"Token", "PAM"},
		},
		{
			name: "file_proxy_overrides_env_false",
			httpCfg: &config.HttpConfiguration{
				ConnectTimeout: 2000, ReadTimeout: 3000, UnsafeIgnoreSSLCert: true,
			},
			proxyCfg:         &config.ProxyConfiguration{UseHttpsProxy: boolPtr(true)},
			envUseHttpsProxy: "false",
			wantTunnels:      []string{"Token", "PAM"},
		},
		{
			name: "factory_option_disables_inherited_file_proxy",
			httpCfg: &config.HttpConfiguration{
				ConnectTimeout: 2000, ReadTimeout: 3000, UnsafeIgnoreSSLCert: true,
			},
			proxyCfg:    &config.ProxyConfiguration{UseHttpsProxy: boolPtr(true)},
			options:     []CredentialsProviderOption{WithUseEnvProxy(false)},
			wantTunnels: []string{"Token"},
		},
		{
			name: "env_switch_true_frozen_before_mutation",
			httpCfg: &config.HttpConfiguration{
				ConnectTimeout: 2000, ReadTimeout: 3000, UnsafeIgnoreSSLCert: true,
			},
			proxyCfg:         &config.ProxyConfiguration{},
			envUseHttpsProxy: "true",
			mutateEnvAfter:   true,
			wantTunnels:      []string{"Token", "PAM"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factory.Reset()
			t.Cleanup(factory.Reset)

			expiration := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			var originsMu sync.Mutex
			var origins []string

			tokenSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				originsMu.Lock()
				origins = append(origins, "Token")
				originsMu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"chain-token","token_type":"Bearer","expires_in":3600}`)
			}))
			tokenSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
			t.Cleanup(tokenSrv.Close)

			pamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				originsMu.Lock()
				origins = append(origins, "PAM")
				originsMu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(stsResponseBody(t, expiration))
			}))
			pamSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
			t.Cleanup(pamSrv.Close)

			tokenURL := strings.Replace(tokenSrv.URL, "127.0.0.1", "localhost", 1)
			tokenPort := strings.Split(tokenSrv.Listener.Addr().String(), ":")[1]
			pamAddr := pamSrv.Listener.Addr().String()
			allowed := map[string]string{
				"localhost:" + tokenPort: "Token",
				pamAddr:                  "PAM",
			}

			var tunnelsMu sync.Mutex
			var tunnels []string
			proxy := startAWSTestConnectProxy(t, allowed, "", "proxy-pass", &tunnels, &tunnelsMu)
			proxyURL, _ := url.Parse(proxy.URL)
			proxyURL.User = url.UserPassword("proxy-user", "proxy-pass")

			if tc.proxyCfg.UseHttpsProxy != nil && *tc.proxyCfg.UseHttpsProxy {
				tc.proxyCfg.HttpsProxy = strPtr(proxyURL.String())
			}

			t.Setenv("IDAAS_USE_HTTPS_PROXY", tc.envUseHttpsProxy)
			t.Setenv("https_proxy", "")
			t.Setenv("no_proxy", "")
			t.Setenv("HTTPS_PROXY", proxyURL.String())
			t.Setenv("NO_PROXY", "*")
			t.Setenv("USE_HTTPS_PROXY", "invalid")
			t.Setenv("AWS_CHAIN_SECRET", "chain-secret")

			err := factory.InitWithConfigAndProxy(&config.IDaaSClientConfig{
				ClientId:             "app",
				InstanceId:           "inst",
				Scope:                "urn:cloud:idaas:pam|.all",
				IssuerEndpoint:       tokenURL,
				TokenEndpoint:        tokenURL + "/token",
				DeveloperApiEndpoint: pamSrv.URL,
				AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
					AuthnMethod:            enums.TokenAuthnMethodClientSecretBasic,
					IdentityType:           enums.AuthenticationIdentityClient,
					ClientSecretEnvVarName: "AWS_CHAIN_SECRET",
				},
				HttpConfiguration: tc.httpCfg,
			}, tc.proxyCfg)
			if err != nil {
				t.Fatalf("InitWithConfig failed: %v", err)
			}

			if tc.mutateEnvAfter {
				t.Setenv("IDAAS_USE_HTTPS_PROXY", "false")
				t.Setenv("HTTPS_PROXY", "http://mutated-invalid.invalid:9999")
				t.Setenv("NO_PROXY", "*")
			}

			if tc.explicitProxyURL {
				tc.options = append(tc.options, WithHttpsProxy(proxyURL.String()))
			}
			p, err := GetAwsCredentialsProviderWithOptions("arn:aws:iam::123456789012:role/test", append([]CredentialsProviderOption{WithUnsafeIgnoreSSLCert(true)}, tc.options...)...)
			if err != nil {
				t.Fatalf("GetAwsCredentialsProvider failed: %v", err)
			}
			defer p.Close()

			cred, err := p.GetCredentials()
			if err != nil || cred.SessionToken != "test-session-token" {
				t.Fatalf("unexpected STS result: cred=%v err=%v", cred, err)
			}

			if strings.Join(origins, ",") != "Token,PAM" {
				t.Fatalf("origins = %v, want [Token PAM]", origins)
			}
			if strings.Join(tunnels, ",") != strings.Join(tc.wantTunnels, ",") {
				t.Fatalf("tunnels = %v, want %v", tunnels, tc.wantTunnels)
			}
		})
	}
}

func TestAWSPublicChain_PreservesClassifiedSanitizedDiagnostics(t *testing.T) {
	const secret = "synthetic-aws-secret-never-expose"
	const proxySecret = "synthetic-aws-proxy-secret-never-expose"
	const requestID = "01234567-89ab-cdef-0123-456789abcdef"

	for _, tc := range []struct {
		name     string
		stage    string
		kind     string
		wantCode string
	}{
		{name: "token_proxy_407", stage: "Token", kind: "proxy407", wantCode: sdkconstants.ProxyError},
		{name: "pam_proxy_407", stage: "PAM", kind: "proxy407", wantCode: sdkconstants.ProxyError},
		{name: "token_tls_error", stage: "Token", kind: "tls", wantCode: sdkconstants.TlsHandshakeFailed},
		{name: "pam_tls_error", stage: "PAM", kind: "tls", wantCode: sdkconstants.TlsHandshakeFailed},
		{name: "token_401_oauth", stage: "Token", kind: "oauth401", wantCode: "invalid_client"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factory.Reset()
			t.Cleanup(factory.Reset)

			var tokenCalls, pamCalls int32
			expiration := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

			tokenSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&tokenCalls, 1)
				if tc.stage == "Token" && tc.kind == "oauth401" {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("X-Request-Id", requestID)
					w.WriteHeader(http.StatusUnauthorized)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"error":             "invalid_client",
						"error_description": secret,
					})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`)
			}))
			tokenSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
			t.Cleanup(tokenSrv.Close)

			pamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&pamCalls, 1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(stsResponseBody(t, expiration))
			}))
			pamSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
			t.Cleanup(pamSrv.Close)

			tokenURL := strings.Replace(tokenSrv.URL, "127.0.0.1", "localhost", 1)
			tokenPort := strings.Split(tokenSrv.Listener.Addr().String(), ":")[1]
			pamAddr := pamSrv.Listener.Addr().String()
			allowed := map[string]string{
				"localhost:" + tokenPort: "Token",
				pamAddr:                  "PAM",
			}

			var tunnelsMu sync.Mutex
			var tunnels []string
			rejectStage := ""
			if tc.kind == "proxy407" {
				rejectStage = tc.stage
			}
			proxy := startAWSTestConnectProxy(t, allowed, rejectStage, proxySecret, &tunnels, &tunnelsMu)
			proxyURL, _ := url.Parse(proxy.URL)
			proxyURL.User = url.UserPassword("proxy-user", proxySecret)

			t.Setenv("IDAAS_USE_HTTPS_PROXY", "")
			t.Setenv("https_proxy", "")
			t.Setenv("no_proxy", "")
			t.Setenv("HTTPS_PROXY", proxyURL.String())
			t.Setenv("NO_PROXY", "")
			t.Setenv("AWS_DIAG_SECRET", secret)

			unsafeTLS := tc.kind != "tls"
			if tc.stage == "PAM" && tc.kind == "tls" {
				unsafeTLS = true
			}

			proxyConfig := &config.ProxyConfiguration{UseEnvProxy: boolPtr(tc.kind == "proxy407")}
			cfg := &config.IDaaSClientConfig{
				ClientId:             "app",
				InstanceId:           "inst",
				Scope:                "urn:cloud:idaas:pam|.all",
				IssuerEndpoint:       tokenURL,
				TokenEndpoint:        tokenURL + "/token",
				DeveloperApiEndpoint: pamSrv.URL,
				AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
					AuthnMethod:            enums.TokenAuthnMethodClientSecretPost,
					IdentityType:           enums.AuthenticationIdentityClient,
					ClientSecretEnvVarName: "AWS_DIAG_SECRET",
				},
				HttpConfiguration: &config.HttpConfiguration{
					ConnectTimeout:      2000,
					ReadTimeout:         2000,
					UnsafeIgnoreSSLCert: unsafeTLS,
				},
			}

			var err error
			if tc.stage == "Token" {
				err = factory.InitWithConfigAndProxy(cfg, proxyConfig)
			} else {
				if initErr := factory.InitWithConfigAndProxy(cfg, proxyConfig); initErr != nil {
					t.Fatalf("InitWithConfig failed: %v", initErr)
				}
				opts := []CredentialsProviderOption{WithUnsafeIgnoreSSLCert(unsafeTLS)}
				if tc.kind == "tls" {
					opts = append(opts, WithUnsafeIgnoreSSLCert(false))
				}
				p, createErr := GetAwsCredentialsProviderWithOptions("arn:aws:iam::123456789012:role/test", opts...)
				if createErr != nil {
					t.Fatalf("GetAwsCredentialsProviderWithOptions failed: %v", createErr)
				}
				defer p.Close()
				_, err = p.GetCredentials()
			}

			if err == nil {
				t.Fatalf("expected failure with code %s, got nil", tc.wantCode)
			}
			if !sdkerrors.HasCode(err, tc.wantCode) {
				t.Fatalf("expected error code %s, got %v", tc.wantCode, err)
			}
			for cause := err; cause != nil; cause = errors.Unwrap(cause) {
				rendered := fmt.Sprintf("%+v", cause)
				if strings.Contains(rendered, secret) || strings.Contains(rendered, proxySecret) {
					t.Fatalf("error chain leaked secret: %s", rendered)
				}
			}
			if tc.kind == "oauth401" && sdkerrors.RequestIdOf(err) != requestID {
				t.Fatalf("requestId = %q, want %q", sdkerrors.RequestIdOf(err), requestID)
			}
			if tc.stage == "Token" && atomic.LoadInt32(&tokenCalls) > 1 {
				t.Fatalf("token call retried unexpectedly: %d", tokenCalls)
			}
			if tc.stage == "PAM" && atomic.LoadInt32(&pamCalls) > 1 {
				t.Fatalf("PAM call retried unexpectedly: %d", pamCalls)
			}
		})
	}

	// 非法代理开关应在构造时返回错误，空 Provider 可安全关闭。
	t.Setenv("IDAAS_USE_HTTPS_PROXY", "invalid")
	if _, err := NewIDaaSPamAwsCredentialsProvider(
		WithDeveloperApiEndpoint("https://pam.example.test"),
		WithIdaasInstanceId("inst"),
		WithRoleArn("arn:aws:iam::123456789012:role/test"),
		WithOidcTokenProvider(&fakeOidcTokenProvider{token: "tok"}),
	); !sdkerrors.HasCode(err, sdkconstants.InvalidProxyConfiguration) {
		t.Fatalf("expected InvalidProxyConfiguration, got %v", err)
	}
	var nilProvider *IDaaSPamAwsCredentialsProvider
	if err := nilProvider.Close(); err != nil {
		t.Fatalf("nilProvider.Close returned error: %v", err)
	}
}

func TestAWSSafeCredentialCause_CoversClassifiedSDKErrorTypes(t *testing.T) {
	const reqID = "01234567-89ab-cdef-0123-456789abcdef"
	const secret = "aws-secret-material"

	cases := []error{
		sdkerrors.NewOAuth2Error(500, "server_error", secret, "", nil).WithRequestId(reqID),
		sdkerrors.NewServerError("InternalError", secret, 502, nil).WithRequestId(reqID),
		sdkerrors.NewClientError("BadRequest", secret, nil).WithRequestId(reqID),
		sdkerrors.NewConfigError("InvalidConfig", secret, nil).WithRequestId(reqID),
		sdkerrors.NewConcurrentOperationError(secret, nil).WithRequestId(reqID),
		sdkerrors.NewCacheError("CacheErr", secret, nil),
		sdkerrors.NewCredentialError("CredErr", secret, context.DeadlineExceeded).WithRequestId(reqID),
	}
	for _, input := range cases {
		cause := safeCredentialCause(input)
		if cause == nil {
			t.Fatalf("expected non-nil cause for %T", input)
		}
		if strings.Contains(fmt.Sprintf("%+v", cause), secret) {
			t.Fatalf("cause leaked secret for %T: %+v", input, cause)
		}
	}
	if safeCredentialCause(nil) != nil {
		t.Fatal("safeCredentialCause(nil) must return nil")
	}
	if !errors.Is(safeCredentialCause(errors.New("plain")), error(nil)) {
		t.Fatal("expected nil for unclassified error")
	}
}

func TestOAuthErrorWithoutStatusPreservesRequestID(t *testing.T) {
	for _, id := range []string{"reqpre_abc123", "reqdaily_abc123", "reqzdaily_abc123", strings.Repeat("a", 40)} {
		source := sdkerrors.NewOAuth2Error(0, "server_error", "private description", "", nil).WithRequestId(id)
		safe, ok := safeCredentialCause(source).(*sdkerrors.OAuth2Error)
		if !ok || safe.HTTPStatus != 0 || safe.RequestId() != id || safe.OAuthCode != "server_error" || safe.OAuthDescription != "" {
			t.Fatalf("状态缺失时未保留安全的 OAuth 诊断信息：%T", safe)
		}
	}
}

func TestJoinedCredentialCause(t *testing.T) {
	var typedNil *sdkerrors.HttpError
	source := errors.Join(typedNil, sdkerrors.NewHttpError(sdkconstants.ProxyError, "private", 0, nil), context.Canceled)
	safe := safeCredentialCause(source)
	if !sdkerrors.HasCode(safe, sdkconstants.ProxyError) || !errors.Is(safe, context.Canceled) || strings.Contains(safe.Error(), "private") {
		t.Fatalf("组合错误未保留安全诊断：%v", safe)
	}
}

func TestSanitizedOAuthTypeAndCode(t *testing.T) {
	for _, status := range []int{401, 503} {
		const opaque = "OpaqueExampleValue123"
		source := sdkerrors.NewOAuth2Error(status, opaque, "details", "body", nil).WithRequestId("req-example")
		var err error = source
		if status >= 500 {
			err = sdkerrors.NewServerError("upstream", "upstream", status, source)
		}
		safe := safeCredentialCause(err)
		var oauth *sdkerrors.OAuth2Error
		if !errors.As(safe, &oauth) || oauth.HTTPStatus != status || oauth.OAuthCode != sdkconstants.OAuth2Failed || oauth.OAuthDescription != "" || oauth.RawBody != "" || oauth.RequestId() != "req-example" || strings.Contains(safe.Error(), opaque) {
			t.Fatalf("OAuth 脱敏结果异常：%v", safe)
		}
	}
}

func TestPAMPortAndRequestIDValidation(t *testing.T) {
	for _, endpoint := range []string{"https://host:/path", "https://[::1]:", "https://host:65536", "https://host:00"} {
		if normalizeEndpoint(endpoint) != "" {
			t.Fatalf("未拒绝非法端口：%s", endpoint)
		}
	}
	for _, id := range []string{"TRACE:abc", "01ARZ3NDEKTSV4RRFFQ69G5FAV", "req-" + strings.Repeat("x", 124)} {
		response := &sdkdomain.HttpResponse{StatusCode: 403, Headers: map[string][]string{"X-IDaaS-Request-ID": {"非法", id}}}
		if got := sdkerrors.RequestIdOf(pamAPIError(response)); got != id {
			t.Fatalf("未保留后续有效请求 ID：%q", got)
		}
	}
}

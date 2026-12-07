package pam

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	adapterconstants "github.com/cloud-idaas/idaas-go-akless-aws-adapter/constants"
	"github.com/cloud-idaas/idaas-go-akless-aws-adapter/domain"
	sdkcache "github.com/cloud-idaas/idaas-go-core-sdk/cache"
	sdkconstants "github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkcredential "github.com/cloud-idaas/idaas-go-core-sdk/credential"
	sdkdomain "github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

// ---- 接口契约编译期断言（防止 v0.x 升级再次悄悄破坏实现） ----

var (
	_ aws.CredentialsProvider          = (*IDaaSPamAwsCredentialsProvider)(nil)
	_ provider.OidcTokenProvider       = (*oidcTokenAdapter)(nil)
	_ provider.OidcTokenProvider       = (*fakeOidcTokenProvider)(nil)
	_ sdkhttp.HttpClient               = (*fakeHttpClient)(nil)
	_ provider.IDaaSCredentialProvider = (*fakeIDaaSCredentialProvider)(nil)
	_ sdkcache.Clock                   = (*fakeClock)(nil)
)

// ---- test doubles ----

type testContextKey struct{}

func TestOptionalDurationSeconds(t *testing.T) {
	body := stsResponseBody(t, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	for _, tt := range []struct {
		name   string
		option CredentialsProviderOption
		want   string
	}{
		{"omitted", nil, ""},
		{"minimum", WithDurationSeconds(900), "900"},
		{"explicit-hour", WithDurationSeconds(3600), "3600"},
		{"maximum", WithDurationSeconds(43200), "43200"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				query := r.URL.Query()
				if query.Has("durationSeconds") != (tt.want != "") || query.Get("durationSeconds") != tt.want {
					t.Errorf("durationSeconds = %v, want %q", query["durationSeconds"], tt.want)
				}
				_, _ = w.Write(body)
			}))
			defer server.Close()
			opts := []CredentialsProviderOption{
				WithDeveloperApiEndpoint(server.URL), WithIdaasInstanceId("instance"),
				WithRoleArn("role"), WithOidcTokenProvider(&fakeOidcTokenProvider{token: "oidc"}),
			}
			if tt.option != nil {
				opts = append(opts, tt.option)
			}
			p, err := NewIDaaSPamAwsCredentialsProvider(opts...)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.GetCredentials(); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, seconds := range []int{0, 899, 43201} {
		_, err := NewIDaaSPamAwsCredentialsProvider(
			WithDeveloperApiEndpoint("https://example.test"), WithIdaasInstanceId("instance"),
			WithRoleArn("role"), WithOidcTokenProvider(&fakeOidcTokenProvider{}), WithDurationSeconds(seconds),
		)
		if err == nil {
			t.Errorf("accepted invalid duration %d", seconds)
		}
	}
}

type fakeOidcTokenProvider struct {
	mu       sync.Mutex
	token    string
	err      error
	calls    int
	lastCtxK string
	ctxKey   testContextKey
}

func (f *fakeOidcTokenProvider) GetOidcToken() (string, error) {
	return f.GetOidcTokenWithContext(context.Background())
}

func (f *fakeOidcTokenProvider) GetOidcTokenWithContext(ctx context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if v, ok := ctx.Value(f.ctxKey).(string); ok {
		f.lastCtxK = v
	}
	return f.token, f.err
}

func (f *fakeOidcTokenProvider) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type fakeHttpClient struct {
	mu      sync.Mutex
	calls   int
	next    func(callNo int, ctx context.Context, req *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error)
	lastReq *sdkdomain.HttpRequest
}

func (f *fakeHttpClient) Execute(req *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
	return f.ExecuteContext(context.Background(), req)
}

func (f *fakeHttpClient) ExecuteContext(ctx context.Context, req *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
	f.mu.Lock()
	f.calls++
	n := f.calls
	f.lastReq = req
	fn := f.next
	f.mu.Unlock()
	if fn == nil {
		return nil, errors.New("fakeHttpClient: no response function configured")
	}
	return fn(n, ctx, req)
}

func (f *fakeHttpClient) Get(url string, headers map[string]string) (*sdkdomain.HttpResponse, error) {
	return f.Execute(&sdkdomain.HttpRequest{URL: url, Headers: headers})
}

func (f *fakeHttpClient) Post(url string, headers map[string]string, body interface{}) (*sdkdomain.HttpResponse, error) {
	return f.Execute(&sdkdomain.HttpRequest{URL: url, Headers: headers})
}

func (f *fakeHttpClient) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type fakeCredential struct {
	accessToken string
}

func (c *fakeCredential) GetAccessToken() string  { return c.accessToken }
func (c *fakeCredential) GetTokenType() string    { return "Bearer" }
func (c *fakeCredential) GetExpiresIn() int64     { return 3600 }
func (c *fakeCredential) GetScope() string        { return "urn:cloud:idaas:pam|.all" }
func (c *fakeCredential) GetRefreshToken() string { return "" }
func (c *fakeCredential) String() string          { return "fakeCredential(redacted)" }

type fakeIDaaSCredentialProvider struct {
	mu       sync.Mutex
	cred     sdkcredential.IDaaSCredential
	err      error
	calls    int
	lastCtxK string
	ctxKey   testContextKey
}

func (f *fakeIDaaSCredentialProvider) GetCredential() (sdkcredential.IDaaSCredential, error) {
	return f.GetCredentialWithContext(context.Background())
}

func (f *fakeIDaaSCredentialProvider) GetCredentialWithContext(ctx context.Context) (sdkcredential.IDaaSCredential, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if v, ok := ctx.Value(f.ctxKey).(string); ok {
		f.lastCtxK = v
	}
	return f.cred, f.err
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// ---- helpers ----

func stsResponseBody(t *testing.T, expiration string) []byte {
	t.Helper()
	body := map[string]interface{}{
		adapterconstants.CloudAccountRoleAccessCredential: map[string]interface{}{
			adapterconstants.AwsStsToken: map[string]interface{}{
				adapterconstants.AwsAccessKeyId:     "AKIATESTTESTTEST",
				adapterconstants.AwsSecretAccessKey: "test-secret",
				adapterconstants.AwsSessionToken:    "test-session-token",
				adapterconstants.AwsExpiration:      expiration,
			},
		},
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal fake PAM response: %v", err)
	}
	return b
}

func newTestProvider(t *testing.T, httpFn func(callNo int, ctx context.Context, req *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error), options ...CredentialsProviderOption) (*IDaaSPamAwsCredentialsProvider, *fakeHttpClient, *fakeOidcTokenProvider) {
	t.Helper()
	hc := &fakeHttpClient{next: httpFn}
	defaults := []CredentialsProviderOption{
		WithHttpClient(hc),
		WithRoleArn("arn:aws:iam::123456789012:role/test-role"),
		WithIdaasInstanceId("eiam_inst_test"),
		WithDeveloperApiEndpoint("https://developerapi.example.com"),
		WithOidcTokenProvider(&fakeOidcTokenProvider{token: "test-oidc-token"}),
	}
	p, err := NewIDaaSPamAwsCredentialsProvider(append(defaults, options...)...)
	if err != nil {
		t.Fatalf("NewIDaaSPamAwsCredentialsProvider: %v", err)
	}
	oidc := p.oidcTokenProvider.(*fakeOidcTokenProvider)
	return p, hc, oidc
}

// ---- tests ----

func TestNewProviderValidation(t *testing.T) {
	valid := []CredentialsProviderOption{
		WithRoleArn("role"),
		WithIdaasInstanceId("inst"),
		WithDeveloperApiEndpoint("https://api.example.com"),
		WithOidcTokenProvider(&fakeOidcTokenProvider{token: "tok"}),
	}
	for _, tc := range []struct {
		name    string
		dropIdx int // -1 表示不删除
		extra   CredentialsProviderOption
	}{
		{name: "empty roleArn", dropIdx: 0, extra: WithRoleArn("")},
		{name: "empty instanceId", dropIdx: 1, extra: WithIdaasInstanceId("")},
		{name: "empty endpoint", dropIdx: 2, extra: WithDeveloperApiEndpoint("")},
		{name: "nil oidc provider", dropIdx: 3, extra: WithOidcTokenProvider(nil)},
	} {
		opts := []CredentialsProviderOption{}
		for i, o := range valid {
			if i == tc.dropIdx {
				opts = append(opts, tc.extra)
			} else {
				opts = append(opts, o)
			}
		}
		_, err := NewIDaaSPamAwsCredentialsProvider(opts...)
		var configErr *sdkerrors.ConfigError
		if !errors.As(err, &configErr) || configErr.Code != "InvalidParameter" {
			t.Errorf("%s: expected InvalidParameter ConfigError, got %T", tc.name, err)
		}
	}
}

func TestGetCredentialsSuccessAndCaching(t *testing.T) {
	expiration := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	p, hc, oidc := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, expiration)}, nil
	})

	cred, err := p.GetCredentials()
	if err != nil {
		t.Fatalf("GetCredentials: %v", err)
	}
	if cred.AccessKeyId != "AKIATESTTESTTEST" || cred.SecretAccessKey != "test-secret" || cred.SessionToken != "test-session-token" {
		t.Fatalf("unexpected credential: %+v", cred)
	}

	// 第二次读取应命中缓存：不再触发 HTTP 与 OIDC 获取
	if _, err := p.GetCredentials(); err != nil {
		t.Fatalf("GetCredentials (cached): %v", err)
	}
	if hc.callCount() != 1 {
		t.Errorf("expected 1 HTTP call, got %d", hc.callCount())
	}
	if oidc.callCount() != 1 {
		t.Errorf("expected 1 OIDC call, got %d", oidc.callCount())
	}
	if p.GetOIDCToken() != "" {
		t.Fatal("provider exposed the PAM bearer token after refresh")
	}

	// 请求内容校验：Authorization 头与查询参数
	hc.mu.Lock()
	req := hc.lastReq
	hc.mu.Unlock()
	if req == nil {
		t.Fatal("no request recorded")
	}
	if got := req.Headers[sdkconstants.HeaderAuthorization]; got != "Bearer test-oidc-token" {
		t.Error("unexpected Authorization header")
	}
	if got := req.QueryParams.Get(adapterconstants.CloudAccountRoleExternalId); got != "arn:aws:iam::123456789012:role/test-role" {
		t.Errorf("cloudAccountRoleExternalId = %q", got)
	}
	if !strings.Contains(req.URL, "/v2/eiam_inst_test/cloudAccountRoles/_/actions/obtainAccessCredential") {
		t.Errorf("unexpected URL path: %s", req.URL)
	}
}

func TestRetrieveImplementsAwsCredentialsProvider(t *testing.T) {
	exp := time.Now().UTC().Add(time.Hour)
	p, _, _ := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, exp.Format(time.RFC3339Nano))}, nil
	})

	awsCred, err := p.Retrieve(context.Background())
	if err != nil {
		t.Fatalf("Retrieve: %v", err)
	}
	// Preserve the exact expiration supplied by PAM, including fractional seconds.
	wantExp := exp
	if awsCred.AccessKeyID != "AKIATESTTESTTEST" || !awsCred.CanExpire || !awsCred.Expires.Equal(wantExp) {
		t.Fatalf("unexpected AWS credential metadata (Expires %v, want %v)", awsCred.Expires, wantExp)
	}
	if awsCred.Source != "IDaaSPamAwsCredentialsProvider" {
		t.Errorf("Source = %q", awsCred.Source)
	}
}

func TestGetCredentialsWithContextCancel(t *testing.T) {
	p, hc, oidc := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		t.Error("HTTP must not be called after ctx cancellation")
		return nil, errors.New("unreachable")
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.GetCredentialsWithContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if hc.callCount() != 0 || oidc.callCount() != 0 {
		t.Errorf("expected no side-effect calls, got http=%d oidc=%d", hc.callCount(), oidc.callCount())
	}
}

func TestRefreshErrorsPropagate(t *testing.T) {
	cases := []struct {
		name  string
		resp  *sdkdomain.HttpResponse
		httpE error
	}{
		{"http transport error", nil, errors.New("dial fail")},
		{"non-2xx status", &sdkdomain.HttpResponse{StatusCode: 500, Body: []byte(`{"error":"boom"}`)}, nil},
		{"invalid json", &sdkdomain.HttpResponse{StatusCode: 200, Body: []byte(`not-json`)}, nil},
		{"missing access credential", &sdkdomain.HttpResponse{StatusCode: 200, Body: []byte(`{}`)}, nil},
		{"empty key id", &sdkdomain.HttpResponse{StatusCode: 200, Body: func() []byte {
			b, _ := json.Marshal(map[string]interface{}{
				adapterconstants.CloudAccountRoleAccessCredential: map[string]interface{}{
					adapterconstants.AwsStsToken: map[string]interface{}{
						adapterconstants.AwsAccessKeyId:     "",
						adapterconstants.AwsSecretAccessKey: "s",
						adapterconstants.AwsSessionToken:    "t",
						adapterconstants.AwsExpiration:      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
					},
				},
			})
			return b
		}()}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, _, _ := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
				return tc.resp, tc.httpE
			})
			if _, err := p.GetCredentials(); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

func TestOidcTokenProviderErrorPropagates(t *testing.T) {
	p, err := NewIDaaSPamAwsCredentialsProvider(
		WithRoleArn("role"),
		WithIdaasInstanceId("inst"),
		WithDeveloperApiEndpoint("https://api.example.com"),
		WithOidcTokenProvider(&fakeOidcTokenProvider{err: errors.New("no token")}),
	)
	if err != nil {
		t.Fatal(err)
	}
	p.httpClient = &fakeHttpClient{}
	if _, err := p.GetCredentials(); err == nil {
		t.Fatal("expected error from OIDC provider, got nil")
	}
}

// Cache clock injection is process-wide; these tests must not run in parallel.
func TestStaleFallbackAfterExpiryIsRejected(t *testing.T) {
	fc := &fakeClock{now: time.Now().UTC().Truncate(time.Second)}
	saved := sdkcache.GetClock()
	sdkcache.SetClock(fc)
	defer sdkcache.SetClock(saved)
	expiration := fc.Now().Add(time.Hour).Format(time.RFC3339)
	p, hc, oidc := newTestProvider(t, func(n int, _ context.Context, _ *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		if n == 1 {
			return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, expiration)}, nil
		}
		return nil, errors.New("PAM down")
	})
	if _, err := p.GetCredentials(); err != nil {
		t.Fatal(err)
	}
	fc.advance(2 * time.Hour)
	cred, err := p.GetCredentials()
	if cred != nil || err == nil {
		t.Fatal("expired cache must return nil credential and an error")
	}
	if hc.callCount() != 2 || oidc.callCount() != 2 {
		t.Fatal("expected one refresh attempt after expiry")
	}
}

func TestAlreadyExpiredCredentialIsRejected(t *testing.T) {
	past := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	p, _, _ := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, past)}, nil
	})
	for i := 0; i < 2; i++ {
		cred, err := p.GetCredentials()
		var expired *sdkerrors.CredentialError
		if cred != nil || !errors.As(err, &expired) || expired.Code != adapterconstants.ExpiredPamCredential {
			t.Fatalf("already-expired PAM response returned %T: %v", err, err)
		}
	}
}

func TestOidcTokenAdapterImplementsContextAPI(t *testing.T) {
	cred := &fakeCredential{accessToken: "adapter-token"}
	fp := &fakeIDaaSCredentialProvider{cred: cred}
	adapter := &oidcTokenAdapter{credProvider: fp}

	ctx := context.WithValue(context.Background(), fp.ctxKey, "marker")
	tok, err := adapter.GetOidcTokenWithContext(ctx)
	if err != nil || tok != "adapter-token" {
		t.Fatalf("GetOidcTokenWithContext = (%q, %v)", tok, err)
	}
	fp.mu.Lock()
	got := fp.lastCtxK
	fp.mu.Unlock()
	if got != "marker" {
		t.Errorf("ctx not propagated to GetCredentialWithContext (recorded %q)", got)
	}

	if tok, err := adapter.GetOidcToken(); err != nil || tok != "adapter-token" {
		t.Fatalf("GetOidcToken = (%q, %v)", tok, err)
	}
}

func TestParseUTCDateFormats(t *testing.T) {
	for _, s := range []string{
		"2026-10-27T10:00:00Z",
		"2026-10-27T10:00:00+00:00",
		"2026-10-27 10:00:00",
	} {
		if _, err := parseUTCDate(s); err != nil {
			t.Errorf("parseUTCDate(%q): %v", s, err)
		}
	}
	if _, err := parseUTCDate("garbage"); err == nil {
		t.Error("expected parse error for garbage input")
	}
}

func TestNormalizeEndpoint(t *testing.T) {
	cases := map[string]string{
		"api.example.com":           "https://api.example.com",
		" api.example.com ":         "https://api.example.com",
		"api.example.com:0":         "",
		"\thttps://api.example.com": "",
		"https://api.example.com\n": "",
		"https://api.example.com/":  "https://api.example.com",
		"http://api.example.com":    "http://api.example.com",
		"":                          "",
	}
	for in, want := range cases {
		if got := normalizeEndpoint(in); got != want {
			t.Errorf("normalizeEndpoint(%q) = %q, want %q", in, got, want)
		}
	}
}

// 防回归：RefreshResult 应携带 SDK 三时点模型（Prefetch < Stale < ExpiresAt）且
// ExpiresAt 为真实过期时间（beta.1 语义），而不是旧代码的手工预取点。
func TestRefreshResultThreeTimepoints(t *testing.T) {
	exp := time.Now().UTC().Add(time.Hour)
	p, _, _ := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, exp.Format(time.RFC3339Nano))}, nil
	})
	res, err := p.refreshCredential(context.Background())
	if err != nil {
		t.Fatalf("refreshCredential: %v", err)
	}
	if !res.ExpiresAt.Equal(exp) {
		t.Errorf("ExpiresAt = %v, want exact deadline %v", res.ExpiresAt, exp)
	}

	if !(res.PrefetchTime.Before(res.StaleTime) && res.StaleTime.Before(res.ExpiresAt)) {
		t.Errorf("timepoints out of order: prefetch=%v stale=%v expires=%v",
			res.PrefetchTime, res.StaleTime, res.ExpiresAt)
	}
	var _ *domain.AwsStsCredential = res.Value
}

// 并发场景:N 个 goroutine 同时取凭证,Core SDK 的 CachedResultSupplier 应通过
// singleflight 去重,使 PAM HTTP 与 OIDC 各只被调用 1 次,且所有 goroutine 拿到同一凭证。
// 防回归:若 adapter 层后续加了与 SDK inflight 去重冲突的 ad-hoc 锁,或 refreshFunc
// 闭包捕获了可变状态,本测试会以 HTTP/OIDC 调用数 > 1 暴露问题。
func TestConcurrentGetCredentialsDedup(t *testing.T) {
	expiration := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	gate := make(chan struct{})
	startedCh := make(chan struct{}, 1)
	p, hc, oidc := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		select {
		case startedCh <- struct{}{}:
		default:
		}
		// 阻塞首个请求,让余下 goroutine 有时间在 singleflight 上排队而非各自命中缓存。
		<-gate
		return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, expiration)}, nil
	})

	const n = 100
	var wg sync.WaitGroup
	start := make(chan struct{})
	creds := make([]*domain.AwsStsCredential, n)
	errs := make([]error, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			<-start
			c, err := p.GetCredentials()
			creds[i] = c
			errs[i] = err
		}(i)
	}
	close(start)
	<-startedCh
	// 等余下 goroutine 在 inflight singleflight 上排队。
	time.Sleep(50 * time.Millisecond)
	close(gate)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d error: %v", i, err)
		}
		if creds[i] == nil || creds[i].AccessKeyId != "AKIATESTTESTTEST" {
			t.Fatalf("goroutine %d got bad credential: %+v", i, creds[i])
		}
	}
	if hc.callCount() != 1 {
		t.Errorf("expected singleflight to dedup HTTP to 1 call, got %d", hc.callCount())
	}
	if oidc.callCount() != 1 {
		t.Errorf("expected OIDC to be called once, got %d", oidc.callCount())
	}
}

func TestRetrieveRejectsExpiredCredentialWhenRefreshUnavailable(t *testing.T) {
	fc := &fakeClock{now: time.Now().UTC().Truncate(time.Second)}
	previous := sdkcache.GetClock()
	sdkcache.SetClock(fc)
	defer sdkcache.SetClock(previous)
	expiration := fc.Now().Add(time.Hour).Format(time.RFC3339)
	p, _, _ := newTestProvider(t, func(n int, _ context.Context, _ *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		if n == 1 {
			return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, expiration)}, nil
		}
		return nil, errors.New("PAM down")
	})
	if _, err := p.GetCredentials(); err != nil {
		t.Fatal(err)
	}
	fc.advance(2 * time.Hour)
	credential, err := p.Retrieve(context.Background())
	if err == nil {
		t.Fatal("Retrieve must reject expired cache")
	}
	if credential.AccessKeyID != "" || credential.SecretAccessKey != "" || credential.SessionToken != "" || credential.CanExpire {
		t.Fatal("Retrieve returned a nonzero credential on error")
	}
}

type sharedPamClient struct {
	fakeHttpClient
	closed bool
}

func (c *sharedPamClient) CloseIdleConnections() { c.closed = true }

func TestWithHttpClientOwnership(t *testing.T) {
	opts := []CredentialsProviderOption{
		WithRoleArn("role"), WithIdaasInstanceId("instance"),
		WithDeveloperApiEndpoint("https://pam.example.test"),
		WithOidcTokenProvider(&fakeOidcTokenProvider{token: "fixture"}),
	}
	for _, option := range []CredentialsProviderOption{WithHttpClient(nil), WithHttpClient((*sharedPamClient)(nil))} {
		p, err := NewIDaaSPamAwsCredentialsProvider(append(opts, option)...)
		if err != nil {
			t.Fatal(err)
		}
		if client, ok := p.httpClient.(*sdkhttp.DefaultHttpClient); !ok || p.ownedClient != client {
			t.Fatal("nil 客户端应回退到 Provider 管理的默认客户端")
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	}
	shared := &sharedPamClient{}
	body := stsResponseBody(t, time.Now().UTC().Add(time.Hour).Format(time.RFC3339))
	shared.next = func(_ int, _ context.Context, _ *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		return &sdkdomain.HttpResponse{StatusCode: 200, Body: body}, nil
	}
	for i := 0; i < 2; i++ {
		p, err := NewIDaaSPamAwsCredentialsProvider(append(opts, WithHttpClient(shared))...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Retrieve(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		if err := p.Close(); err != nil {
			t.Fatalf("重复关闭失败：%v", err)
		}
		if shared.closed {
			t.Fatal("Provider 关闭了调用方持有的 HTTP 客户端")
		}
	}
	if shared.callCount() != 2 {
		t.Fatalf("共享客户端请求次数 = %d", shared.callCount())
	}
}

func TestInjectedHTTPClientReturningNoResponse(t *testing.T) {
	p, _, _ := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		return nil, nil
	})
	defer p.Close()
	if _, err := p.GetCredentials(); !sdkerrors.HasCode(err, "HttpError") {
		t.Fatalf("自定义客户端返回空响应，应得到 HttpError，实际为 %v", err)
	}
}

type pausedOidcSource struct{ started, release chan struct{} }

func (s *pausedOidcSource) GetOidcToken() (string, error) {
	return s.GetOidcTokenWithContext(context.Background())
}
func (s *pausedOidcSource) GetOidcTokenWithContext(context.Context) (string, error) {
	close(s.started)
	<-s.release
	return "fixture", nil
}

func TestClosePreventsPAMAfterPendingOIDC(t *testing.T) {
	source := &pausedOidcSource{make(chan struct{}), make(chan struct{})}
	client := &fakeHttpClient{}
	p, err := NewIDaaSPamAwsCredentialsProvider(WithDeveloperApiEndpoint("https://pam.invalid"), WithIdaasInstanceId("inst"), WithRoleArn("role"), WithOidcTokenProvider(source), WithHttpClient(client))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := p.refreshCredential(context.Background()); done <- err }()
	<-source.started
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.refreshCredential(context.Background()); !errors.Is(err, context.Canceled) || !sdkerrors.HasCode(err, sdkconstants.ClientRequestCanceled) {
		t.Fatalf("关闭后刷新分类错误：%v", err)
	}
	close(source.release)
	if err := <-done; !errors.Is(err, context.Canceled) || client.calls != 0 {
		t.Fatalf("关闭后仍调用 PAM：%v，次数 %d", err, client.calls)
	}
}

func TestCloseCancelsOwnedPAMTransport(t *testing.T) {
	started, released := make(chan struct{}), make(chan struct{})
	canceled := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
			close(canceled)
		case <-released:
		}
	}))
	defer server.Close()
	defer close(released)
	p, err := NewIDaaSPamAwsCredentialsProvider(WithDeveloperApiEndpoint(server.URL), WithIdaasInstanceId("instance"), WithRoleArn("role"), WithOidcTokenProvider(&fakeOidcTokenProvider{token: "fixture"}))
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := p.GetCredentials(); result <- err }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("PAM 请求未到达服务器")
	}
	closed := make(chan error, 1)
	go func() { closed <- p.Close() }()
	for _, done := range []chan error{closed, result} {
		select {
		case err := <-done:
			if done == closed && err != nil || done == result && !sdkerrors.HasCode(err, sdkconstants.ClientRequestCanceled) {
				t.Fatalf("关闭或取值返回意外结果：%v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("关闭未及时取消在途请求")
		}
	}
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("服务端未观察到请求取消")
	}
}

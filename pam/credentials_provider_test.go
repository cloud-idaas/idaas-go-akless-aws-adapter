package pam

import (
	"context"
	"encoding/json"
	"errors"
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

type fakeOidcTokenProvider struct {
	mu       sync.Mutex
	token    string
	err      error
	calls    int
	lastCtxK string
	ctxKey   struct{}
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
	ctxKey   struct{}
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

func newTestProvider(t *testing.T, httpFn func(callNo int, ctx context.Context, req *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error)) (*IDaaSPamAwsCredentialsProvider, *fakeHttpClient, *fakeOidcTokenProvider) {
	t.Helper()
	p, err := NewIDaaSPamAwsCredentialsProvider(
		WithRoleArn("arn:aws:iam::123456789012:role/test-role"),
		WithIdaasInstanceId("eiam_inst_test"),
		WithDeveloperApiEndpoint("https://developerapi.example.com"),
		WithOidcTokenProvider(&fakeOidcTokenProvider{token: "test-oidc-token"}),
	)
	if err != nil {
		t.Fatalf("NewIDaaSPamAwsCredentialsProvider: %v", err)
	}
	hc := &fakeHttpClient{next: httpFn}
	p.httpClient = hc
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
		if _, err := NewIDaaSPamAwsCredentialsProvider(opts...); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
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

	// 请求内容校验：Authorization 头与查询参数
	hc.mu.Lock()
	req := hc.lastReq
	hc.mu.Unlock()
	if req == nil {
		t.Fatal("no request recorded")
	}
	if got := req.Headers[sdkconstants.HeaderAuthorization]; got != "Bearer test-oidc-token" {
		t.Errorf("Authorization header = %q", got)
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
		return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, exp.Format(time.RFC3339))}, nil
	})

	awsCred, err := p.Retrieve(context.Background())
	if err != nil {
		t.Fatalf("Retrieve: %v", err)
	}
	// 响应经 RFC3339 秒级序列化往返，比较前向零值截断对齐
	wantExp := exp.UTC().Truncate(time.Second)
	if awsCred.AccessKeyID != "AKIATESTTESTTEST" || !awsCred.CanExpire || !awsCred.Expires.Equal(wantExp) {
		t.Fatalf("unexpected aws.Credentials: %+v (want Expires %v)", awsCred, wantExp)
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

// 过期凭证命中 beta.1 的 ErrStaleCredentialReturned 降级信号时，
// GetCredentials 保持旧行为：静默返回缓存值（不向 AWS SDK 传播错误）。
//
// NOTE: 本测试通过 sdkcache.SetClock 注入全局时钟，不可 t.Parallel()——
// 并行测试会互相踩全局时钟状态。
func TestStaleFallbackAfterExpiryServesCachedValue(t *testing.T) {
	fc := &fakeClock{now: time.Now()}
	saved := sdkcache.GetClock()
	sdkcache.SetClock(fc)
	defer sdkcache.SetClock(saved)

	expiration := fc.now.Add(time.Hour).Format(time.RFC3339)
	var mu sync.Mutex
	var failures int
	p, hc, oidc := newTestProvider(t, func(callNo int, ctx context.Context, req *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		mu.Lock()
		failures++
		n := failures
		mu.Unlock()
		if n == 1 {
			return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, expiration)}, nil
		}
		return nil, errors.New("PAM down")
	})

	first, err := p.GetCredentials()
	if err != nil {
		t.Fatalf("first GetCredentials: %v", err)
	}

	// 时钟拨到凭证过期之后：Refresh 语义触发同步刷新；刷新失败 → 降级返回旧值且 err==nil
	fc.advance(2 * time.Hour)
	second, err := p.GetCredentials()
	if err != nil {
		t.Fatalf("expected silent stale fallback, got err: %v", err)
	}
	if second.AccessKeyId != first.AccessKeyId {
		t.Fatalf("stale fallback returned different credential: %+v vs %+v", second, first)
	}
	if hc.callCount() != 2 || oidc.callCount() != 2 {
		t.Errorf("expected re-refresh attempt, got http=%d oidc=%d", hc.callCount(), oidc.callCount())
	}
}

// 已过期(expiresIn<=0)的凭证不被长期缓存：下一次读取会再次触发刷新。
func TestAlreadyExpiredCredentialRefetches(t *testing.T) {
	past := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	p, hc, _ := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, past)}, nil
	})
	if _, err := p.GetCredentials(); err != nil {
		t.Fatalf("GetCredentials #1: %v", err)
	}
	if _, err := p.GetCredentials(); err != nil {
		t.Fatalf("GetCredentials #2: %v", err)
	}
	if hc.callCount() < 2 {
		t.Fatalf("expired credential should not be cached, http calls = %d", hc.callCount())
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
		"api.example.com":          "https://api.example.com",
		"https://api.example.com/": "https://api.example.com",
		"http://api.example.com":   "http://api.example.com",
		"":                         "",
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
		return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, exp.Format(time.RFC3339))}, nil
	})
	res, err := p.refreshCredential(context.Background())
	if err != nil {
		t.Fatalf("refreshCredential: %v", err)
	}
	// ExpiresAt 必须回到真实过期时间：允许 NewRefreshResult 整秒换算带来的 <=1s 漂移
	drift := res.ExpiresAt.Sub(exp.UTC())
	if drift > time.Second || drift < -time.Second {
		t.Errorf("ExpiresAt = %v, want %v (drift %v exceeds 1s)", res.ExpiresAt, exp.UTC(), drift)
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

// Retrieve 在拿到已过期凭证(且刷新不可用)时,不得把它当作 CanExpire:true 的可用凭证
// 交还 AWS SDK——否则 aws.CredentialsCache 会因 Expired()==true 紧循环重调 Retrieve,
// 而 Core SDK 处于 staleRetryBackoff 退避、每次回同一过期值,空耗 PAM 配额。
// 应直接返回错误 + 零值 aws.Credentials。
//
// 构造:第一次刷新返回 Expiration 已过去的凭证(expiresIn<=0 → ExpiresAt=now);
// 第二次( Retrieve 触发)刷新失败 → 降级返回过期 stale 值或硬错误。
// 无论哪条路径,Retrieve 都应返回 err!=nil 且零值凭证,而非过期可用凭证。
func TestRetrieveRejectsExpiredCredentialWhenRefreshUnavailable(t *testing.T) {
	past := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	var mu sync.Mutex
	var n int
	p, _, _ := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		mu.Lock()
		n++
		c := n
		mu.Unlock()
		if c == 1 {
			return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, past)}, nil
		}
		return nil, errors.New("PAM down")
	})

	// 第一次:返回已过期凭证,缓存 ExpiresAt=now。
	if _, err := p.GetCredentials(); err != nil {
		t.Fatalf("first GetCredentials: %v", err)
	}
	// 等缓存 ExpiresAt(now)真实过期。
	time.Sleep(20 * time.Millisecond)

	awsCred, err := p.Retrieve(context.Background())
	if err == nil {
		t.Fatalf("expected Retrieve to reject expired credential, got %+v", awsCred)
	}
	if awsCred.AccessKeyID != "" || awsCred.SecretAccessKey != "" || awsCred.SessionToken != "" || awsCred.CanExpire {
		t.Errorf("expected zeroed aws.Credentials on error, got %+v", awsCred)
	}
}

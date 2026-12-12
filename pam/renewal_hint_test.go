package pam

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

func TestRenewalClosedHTTPGateReturnsNoSnapshot(t *testing.T) {
	transport := &renewalHintClient{metadata: retry.Snapshot(503, map[string][]string{"Retry-After": {"120"}})}
	p, err := NewIDaaSPamAwsCredentialsProvider(
		WithOidcTokenProvider(&fakeOidcTokenProvider{token: "synthetic"}),
		WithDeveloperApiEndpoint("https://pam.invalid"), WithIdaasInstanceId("test-instance"),
		WithRoleArn("test-role"), WithHttpClient(transport))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	// Model closure after credential resolution but before transport admission.
	response, metadata, err := p.executePam(context.Background(), &domain.HttpRequest{})
	if response != nil || metadata != (retry.Metadata{}) || !errors.Is(err, context.Canceled) || transport.calls != 0 {
		t.Fatal("closed HTTP phase admitted a call or exposed an unrelated response hint")
	}
}

type renewalHintClient struct {
	sdkhttp.HttpClient
	response *domain.HttpResponse
	metadata retry.Metadata
	calls    int
	err      error
}

func (c *renewalHintClient) ExecuteContextWithRetryMetadata(context.Context, *domain.HttpRequest) (*domain.HttpResponse, retry.Metadata, error) {
	c.calls++
	return c.response, c.metadata, c.err
}

func TestRenewalResponseHintSurvivesProjectionAndCooldown(t *testing.T) {
	for _, status := range []int{429, 503} {
		for _, body := range [][]byte{nil, []byte("not json"), {0xff}} {
			metadata := retry.Snapshot(status, map[string][]string{"Retry-After": {"120"}})
			transport := &renewalHintClient{response: &domain.HttpResponse{StatusCode: status, Headers: map[string][]string{"Retry-After": {"0"}}, Body: body}, metadata: metadata}
			p, err := NewIDaaSPamAwsCredentialsProvider(
				WithOidcTokenProvider(&fakeOidcTokenProvider{token: "synthetic"}),
				WithDeveloperApiEndpoint("https://pam.invalid"),
				WithIdaasInstanceId("test-instance"), WithRoleArn("test-role"), WithHttpClient(transport))
			if err != nil {
				t.Fatal(err)
			}
			supplier := cache.NewCachedResultSupplier(p.refreshCredential, enums.StaleValueBehaviorBlock).WithSafeBackoffDiagnostics()
			_, err = supplier.GetWithContextAndCause(context.Background())
			if err == nil {
				t.Fatal("expected response failure")
			}
			got := retry.FromError(safeCredentialCause(err))
			before, valid := got.NotBefore()
			want, _ := metadata.NotBefore()
			if !valid || before != want || got.HTTPStatus() != status {
				t.Fatalf("hint lost: %+v", got)
			}
			_, err = supplier.GetWithContextAndCause(context.Background())
			if err == nil || transport.calls != 1 {
				t.Fatalf("cooldown bypass: calls=%d err=%v", transport.calls, err)
			}
			before, valid = retry.FromError(safeCredentialCause(err)).NotBefore()
			if !valid || before != want {
				t.Fatal("cooldown copy moved or lost deadline")
			}
			_ = supplier.Close()
			_ = p.Close()
		}
	}
}

func TestRenewalOptionalTransportErrorHints_GR15(t *testing.T) {
	old := retry.Snapshot(503, map[string][]string{"Retry-After": {"240"}})
	for _, status := range []int{429, 503} {
		for _, missing := range []bool{false, true} {
			var headers map[string][]string
			if !missing {
				headers = map[string][]string{"Retry-After": {"120"}}
			}
			metadata := retry.Snapshot(status, headers)
			for i, input := range []error{
				sdkerrors.NewHttpError("ReadTimeOut", "safe", status, nil), io.ErrUnexpectedEOF,
				sdkerrors.NewCacheError("Remote", "safe", nil),
				sdkerrors.WithRetryMetadata(sdkerrors.NewHttpError("OldResponse", "safe", 503, nil), old),
			} {
				t.Run(fmt.Sprintf("%d/missing=%v/error=%d", status, missing, i), func(t *testing.T) {
					transport := &renewalHintClient{metadata: metadata, err: input}
					wrapped, err := sdkhttp.WithUserAgentConfiguration(transport, nil)
					if err != nil {
						t.Fatal(err)
					}
					p, err := NewIDaaSPamAwsCredentialsProvider(
						WithOidcTokenProvider(&fakeOidcTokenProvider{token: "synthetic"}),
						WithDeveloperApiEndpoint("https://pam.invalid"), WithIdaasInstanceId("test-instance"), WithRoleArn("test-role"), WithHttpClient(wrapped))
					if err != nil {
						t.Fatal(err)
					}
					defer p.Close()
					supplier := cache.NewCachedResultSupplier(p.refreshCredential, enums.StaleValueBehaviorBlock).WithSafeBackoffDiagnostics()
					defer supplier.Close()
					for j := 0; j < 2; j++ {
						_, err = supplier.GetWithContextAndCause(context.Background())
						if err == nil || retry.FromError(safeCredentialCause(err)) != metadata {
							t.Fatalf("sideband lost: %v", err)
						}
					}
					if transport.calls != 1 {
						t.Fatal("failed flight bypassed cooldown")
					}
					if !missing {
						before, _ := retry.FromError(safeCredentialCause(err)).NotBefore()
						want, _ := metadata.NotBefore()
						if before != want {
							t.Fatal("received deadline moved")
						}
					}
				})
			}
		}
	}
	// Zero sideband preserves the existing error snapshot.
	transport := &renewalHintClient{err: sdkerrors.WithRetryMetadata(sdkerrors.NewHttpError("HTTP", "safe", 503, nil), old)}
	p, err := NewIDaaSPamAwsCredentialsProvider(WithOidcTokenProvider(&fakeOidcTokenProvider{token: "synthetic"}), WithDeveloperApiEndpoint("https://pam.invalid"), WithIdaasInstanceId("test-instance"), WithRoleArn("test-role"), WithHttpClient(transport))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	_, err = p.refreshCredential(context.Background())
	if retry.FromError(err) != old {
		t.Fatal("zero sideband erased existing hint")
	}
}

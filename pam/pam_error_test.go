package pam

import (
	"context"
	"errors"
	sdkdomain "github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"strings"
	"testing"
)

func TestPamErrorContract(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		status                        int
		body, code, header, requestID string
	}{
		{"oauth denial", 403, `{"error":"access_denied","error_description":"DO-NOT-LOG-SECRET"}`, "access_denied", "x-idaas-request-id", "req-denied"},
		{"service failure", 503, `{"code":"ServiceUnavailable","message":"DO-NOT-LOG-SECRET"}`, "ServiceUnavailable", "X-IDaaS-Request-ID", "req-retry"},
		{"malformed", 502, `DO-NOT-LOG-SECRET`, "PamApiError", "X-Request-Id", "req-gateway"},
		{"missing code", 400, `{"message":"DO-NOT-LOG-SECRET","requestId":"req-body"}`, "PamApiError", "", "req-body"},
		{"empty header", 401, `{"error":"invalid_token","request_id":"req-body"}`, "invalid_token", "X-IDaaS-Request-ID", ""},
		{"empty body", 500, ``, "PamApiError", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := &sdkdomain.HttpResponse{StatusCode: tc.status, Body: []byte(tc.body), Headers: map[string][]string{}}
			if tc.header != "" {
				response.Headers[tc.header] = []string{tc.requestID}
			}
			err := getPamFailure(t, response)
			wantID := tc.requestID
			if tc.name == "empty header" {
				wantID = "req-body"
			}
			if tc.status >= 500 {
				var typed *sdkerrors.ServerError
				if !errors.As(err, &typed) {
					t.Fatalf("want ServerError, got %T", err)
				}
				if typed.ErrorCode() != tc.code || typed.StatusCode != tc.status || typed.RequestId() != wantID {
					t.Fatalf("wrong server error metadata: %v", err)
				}
			} else {
				var typed *sdkerrors.ClientError
				if !errors.As(err, &typed) {
					t.Fatalf("want ClientError, got %T", err)
				}
				if typed.ErrorCode() != tc.code || typed.RequestId() != wantID {
					t.Fatalf("wrong client error metadata: %v", err)
				}
			}
			if strings.Contains(err.Error(), "DO-NOT-LOG-SECRET") {
				t.Fatal("error leaked response contents")
			}
		})
	}
}

func getPamFailure(t *testing.T, response *sdkdomain.HttpResponse) error {
	p, _, _ := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		return response, nil
	})
	credential, err := p.GetCredentialsWithContext(context.Background())
	if credential != nil || err == nil {
		t.Fatal("PAM error must not return credentials")
	}
	return err
}

func TestPamErrorRejectsUnsafeMetadata(t *testing.T) {
	response := &sdkdomain.HttpResponse{StatusCode: 403, Body: []byte(`{"error":"invalid code"}`),
		Headers: map[string][]string{"X-IDaaS-Request-ID": {"req-good\ninjected"}}}
	err := getPamFailure(t, response)
	if !sdkerrors.HasCode(err, "PamApiError") || sdkerrors.RequestIdOf(err) != "" {
		t.Fatalf("错误码或请求 ID 未经校验：%v", err)
	}
}

func TestPamErrorKeepsValidFallbackID(t *testing.T) {
	response := &sdkdomain.HttpResponse{
		StatusCode: 403,
		Headers: map[string][]string{
			"X-IDaaS-Request-ID": {"invalid id"},
			"X-Request-Id":       {"req-valid"},
		},
	}
	if got := sdkerrors.RequestIdOf(getPamFailure(t, response)); got != "req-valid" {
		t.Fatalf("未保留合法的请求 ID，实际值为 %q", got)
	}
}

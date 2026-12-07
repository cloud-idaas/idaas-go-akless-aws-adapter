package pam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	sdkcache "github.com/cloud-idaas/idaas-go-core-sdk/cache"
	sdkdomain "github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestCredentialErrorBoundary(t *testing.T) {
	const marker = "synthetic-diagnostic-marker"
	for _, source := range []string{"oidc", "http", "json"} {
		for _, sentinel := range []error{nil, context.Canceled, context.DeadlineExceeded} {
			if source == "json" && sentinel != nil {
				continue
			}
			t.Run(fmt.Sprintf("%s/%v", source, sentinel), func(t *testing.T) {
				var upstream error = errors.New(marker)
				if sentinel != nil {
					upstream = fmt.Errorf("%s: %w", marker, sentinel)
				}
				p, _, oidc := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
					if source == "json" {
						return &sdkdomain.HttpResponse{StatusCode: 200, Body: []byte(marker)}, nil
					}
					return nil, upstream
				})
				if source == "oidc" {
					oidc.err = upstream
				}
				value, err := p.GetCredentials()
				if value != nil || err == nil || strings.Contains(err.Error(), marker) ||
					errors.Unwrap(err) != sentinel || (sentinel != nil && !errors.Is(err, sentinel)) {
					t.Fatalf("unexpected %s error boundary: error type %T", source, err)
				}
			})
		}
	}
}

func TestProviderFormatting(t *testing.T) {
	const marker = "synthetic-provider-configuration"
	p := &IDaaSPamAwsCredentialsProvider{developerApiEndpoint: marker}
	for _, value := range []interface{}{p, *p} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if got := fmt.Sprintf(format, value); strings.Contains(got, marker) {
				t.Fatalf("provider format %s exposed its configuration", format)
			}
		}
	}
}

func TestPAMCredentialExpiration(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	early, late := start.Add(time.Hour), start.Add(2*time.Hour)
	const marker = "invalid-date-test-marker"
	for _, tc := range []struct {
		name   string
		parent interface{}
		text   interface{}
		want   time.Time
	}{
		{name: "token only", text: late.Format(time.RFC3339), want: late},
		{name: "parent only", parent: early.Unix(), want: early},
		{name: "parent first", parent: early.Unix(), text: late.Format(time.RFC3339), want: early},
		{name: "token first", parent: late.Unix(), text: early.Format(time.RFC3339), want: early},
		{name: "malformed text", text: marker, parent: early.Unix()},
		{name: "malformed parent", text: late.Format(time.RFC3339), parent: marker},
		{name: "no deadline"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var envelope map[string]map[string]interface{}
			if err := json.Unmarshal(stsResponseBody(t, ""), &envelope); err != nil {
				t.Fatal(err)
			}
			parent := envelope["cloudAccountRoleAccessCredential"]
			token := parent["awsStsToken"].(map[string]interface{})
			delete(token, "expiration")
			if tc.text != nil {
				token["expiration"] = tc.text
			}
			if tc.parent != nil {
				parent["accessCredentialExpiresAt"] = tc.parent
			}
			body, err := json.Marshal(envelope)
			if err != nil {
				t.Fatal(err)
			}
			response := &sdkdomain.HttpResponse{StatusCode: 200, Body: body}
			p, _, _ := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
				return response, nil
			})
			cred, err := p.GetCredentials()
			if tc.want.IsZero() {
				var parseError *sdkerrors.CredentialError
				if cred != nil || !errors.As(err, &parseError) || parseError.Code != "ParseError" ||
					strings.Contains(err.Error(), marker) || errors.Unwrap(err) != nil {
					t.Fatalf("expected sanitized ParseError, got %T", err)
				}
				return
			}
			if err != nil || cred == nil || !cred.Expiration.Equal(tc.want) {
				t.Fatalf("credential deadline did not match %v (error type %T)", tc.want, err)
			}
		})
	}
}

func TestExplicitFailureMode(t *testing.T) {
	for _, mode := range []enums.FailureMode{enums.FailureModeStrict, enums.FailureModeLenient} {
		t.Run(string(mode), func(t *testing.T) {
			start := time.Now().UTC().Truncate(time.Second)
			clock := &fakeClock{now: start}
			previous := sdkcache.GetClock()
			sdkcache.SetClock(clock)
			t.Cleanup(func() { sdkcache.SetClock(previous) })
			expiration := start.Add(time.Hour).Format(time.RFC3339)
			p, client, _ := newTestProvider(t, func(n int, _ context.Context, _ *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
				if n == 1 {
					return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, expiration)}, nil
				}
				return &sdkdomain.HttpResponse{StatusCode: 503, Headers: map[string][]string{"X-IDaaS-Request-ID": {"req-refresh"}}}, nil
			}, WithFailureMode(mode))
			if _, err := p.GetCredentials(); err != nil {
				t.Fatal(err)
			}
			clock.advance(59 * time.Minute)
			cred, err := p.GetCredentials()
			if client.callCount() != 2 {
				t.Fatal("expected an awaited refresh")
			}
			if mode == enums.FailureModeStrict {
				var serverError *sdkerrors.ServerError
				if cred != nil || !errors.As(err, &serverError) || serverError.StatusCode != 503 {
					t.Fatalf("STRICT must return the refresh error, got %T", err)
				}
			} else if cred == nil || err != nil {
				t.Fatal("LENIENT must fall back to the still-valid credential")
			}
			clock.advance(time.Minute)
			if cred, err = p.GetCredentials(); cred != nil || err == nil {
				t.Fatal("a credential must not be delivered at hard expiry")
			}
			var refreshErr *sdkerrors.ServerError
			if !errors.As(err, &refreshErr) || refreshErr.StatusCode != 503 || sdkerrors.RequestIdOf(err) != "req-refresh" {
				t.Fatalf("凭据过期后丢失刷新失败原因：%v", err)
			}
		})
	}
	for _, invalid := range []enums.FailureMode{"", "INVALID"} {
		_, err := NewIDaaSPamAwsCredentialsProvider(WithFailureMode(invalid))
		var configError *sdkerrors.ConfigError
		if !errors.As(err, &configError) || configError.Code != "InvalidParameter" {
			t.Fatalf("invalid failure mode should produce ConfigError, got %T", err)
		}
	}
}

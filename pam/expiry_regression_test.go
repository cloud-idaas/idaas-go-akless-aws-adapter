package pam

import (
	"context"
	"errors"
	sdkcache "github.com/cloud-idaas/idaas-go-core-sdk/cache"
	sdkdomain "github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"testing"
	"time"
)

func TestCredentialExpiryBoundaries(t *testing.T) {
	for _, entry := range []string{"GetCredentials", "GetCredentialsWithContext", "Retrieve"} {
		for _, invalidRefresh := range []bool{false, true} {
			t.Run(entry+map[bool]string{false: "/outage", true: "/expired response"}[invalidRefresh], func(t *testing.T) {
				fc := &fakeClock{now: time.Now().UTC().Truncate(time.Second)}
				previous := sdkcache.GetClock()
				sdkcache.SetClock(fc)
				defer sdkcache.SetClock(previous)
				expiration := fc.Now().Add(time.Hour)
				p, hc, _ := newTestProvider(t, func(n int, _ context.Context, _ *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
					if n == 1 {
						return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, expiration.Format(time.RFC3339))}, nil
					}
					if invalidRefresh {
						return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, fc.Now().Add(-time.Minute).Format(time.RFC3339))}, nil
					}
					return nil, errors.New("PAM unavailable")
				})
				read := func() error {
					switch entry {
					case "GetCredentials":
						c, e := p.GetCredentials()
						if e != nil && c != nil {
							t.Fatal("non-nil credential on error")
						}
						return e
					case "GetCredentialsWithContext":
						c, e := p.GetCredentialsWithContext(context.Background())
						if e != nil && c != nil {
							t.Fatal("non-nil credential on error")
						}
						return e
					default:
						c, e := p.Retrieve(context.Background())
						if e != nil && (c.AccessKeyID != "" || c.SecretAccessKey != "" || c.SessionToken != "") {
							t.Fatal("nonzero credential on error")
						}
						return e
					}
				}
				if err := read(); err != nil {
					t.Fatal(err)
				}
				fc.advance(59 * time.Minute)
				if err := read(); err != nil {
					t.Fatalf("still-valid cache must survive failed refresh: %v", err)
				}
				if hc.callCount() < 2 {
					t.Fatal("test did not attempt refresh")
				}
				fc.advance(time.Minute)
				if err := read(); err == nil {
					t.Fatal("credential at its exact expiration must be rejected")
				}
			})
		}
	}
}

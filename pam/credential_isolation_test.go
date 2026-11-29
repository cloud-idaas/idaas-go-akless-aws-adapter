package pam

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-akless-aws-adapter/domain"
	sdkcache "github.com/cloud-idaas/idaas-go-core-sdk/cache"
	sdkdomain "github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestCredentialGettersReturnIndependentCopies(t *testing.T) {
	for _, entry := range []string{"GetCredentials", "GetCredentialsWithContext"} {
		t.Run(entry, func(t *testing.T) {
			expiration := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
			p, hc, _ := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
				return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, expiration)}, nil
			})
			t.Cleanup(func() { _ = p.supplier.Close() })
			read := func() (*domain.AwsStsCredential, error) {
				if entry == "GetCredentials" {
					return p.GetCredentials()
				}
				return p.GetCredentialsWithContext(context.Background())
			}
			first, err := read()
			if err != nil {
				t.Fatal(err)
			}
			want := *first
			first.AccessKeyId = "caller-local-id"
			first.SecretAccessKey = "caller-local-key"
			first.SessionToken = "caller-local-token"
			first.Expiration = first.Expiration.Add(24 * time.Hour)

			second, err := read()
			if err != nil {
				t.Fatal(err)
			}
			if *second != want {
				t.Fatal("modifying a Getter result changed the cached credential")
			}
			if hc.callCount() != 1 {
				t.Fatal("unchanged credentials should come from cache without another PAM request")
			}
			credential, err := p.Retrieve(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if credential.AccessKeyID != want.AccessKeyId || credential.SecretAccessKey != want.SecretAccessKey ||
				credential.SessionToken != want.SessionToken || !credential.Expires.Equal(want.Expiration) {
				t.Fatal("modifying a Getter result changed subsequent Retrieve output")
			}
		})
	}
}

// The injected cache clock is process-wide; do not run these cases in parallel.
func TestCredentialMutationCannotExtendCachedExpiration(t *testing.T) {
	for _, entry := range []string{"GetCredentials", "GetCredentialsWithContext"} {
		t.Run(entry, func(t *testing.T) {
			clock := &fakeClock{now: time.Now().UTC().Truncate(time.Second)}
			previous := sdkcache.GetClock()
			sdkcache.SetClock(clock)
			defer sdkcache.SetClock(previous)
			expiration := clock.Now().Add(time.Hour)
			p, hc, _ := newTestProvider(t, func(n int, _ context.Context, _ *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
				if n == 1 {
					return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, expiration.Format(time.RFC3339))}, nil
				}
				return nil, errors.New("PAM unavailable")
			})
			defer p.supplier.Close()
			read := func() (*domain.AwsStsCredential, error) {
				if entry == "GetCredentials" {
					return p.GetCredentials()
				}
				return p.GetCredentialsWithContext(context.Background())
			}
			first, err := read()
			if err != nil {
				t.Fatal(err)
			}
			first.Expiration = expiration.Add(24 * time.Hour)
			clock.advance(2 * time.Hour)

			credential, err := read()
			var expired *sdkerrors.CredentialError
			if credential != nil || !errors.As(err, &expired) || expired.ErrorCode() != "StaleCredentialExpired" {
				t.Fatal("changing a returned expiration bypassed the Getter expiry check")
			}
			if hc.callCount() != 2 {
				t.Fatal("the expired-cache path must attempt a PAM refresh")
			}
			awsCredential, err := p.Retrieve(context.Background())
			if err == nil || awsCredential.AccessKeyID != "" || awsCredential.SecretAccessKey != "" ||
				awsCredential.SessionToken != "" || awsCredential.CanExpire {
				t.Fatal("changing a returned expiration bypassed the Retrieve expiry check")
			}
		})
	}
}

func TestCredentialCopiesCanBeModifiedConcurrently(t *testing.T) {
	expiration := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	p, hc, _ := newTestProvider(t, func(int, context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
		return &sdkdomain.HttpResponse{StatusCode: 200, Body: stsResponseBody(t, expiration)}, nil
	})
	t.Cleanup(func() { _ = p.supplier.Close() })
	initial, err := p.GetCredentials()
	if err != nil {
		t.Fatal(err)
	}
	want := *initial
	var workers sync.WaitGroup
	for i := 0; i < 32; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			credential, err := p.GetCredentialsWithContext(context.Background())
			if err != nil {
				t.Error(err)
				return
			}
			credential.AccessKeyId = "caller-local-id"
			credential.SecretAccessKey = "caller-local-key"
			credential.SessionToken = "caller-local-token"
			credential.Expiration = time.Time{}
		}()
	}
	workers.Wait()
	actual, err := p.GetCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if *actual != want || hc.callCount() != 1 {
		t.Fatal("concurrent modification of Getter results changed the cache")
	}
}

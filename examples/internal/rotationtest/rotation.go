// Package rotationtest checks a credential consumer against a local PAM fixture.
package rotationtest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/cloud-idaas/idaas-go-akless-aws-adapter/pam"
	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

type exampleClock struct{ seconds atomic.Int64 }

func (c *exampleClock) Now() time.Time { return time.Unix(c.seconds.Load(), 0).UTC() }

type exampleOIDC struct{}

func (exampleOIDC) GetOidcToken() (string, error)                           { return "fixture", nil }
func (exampleOIDC) GetOidcTokenWithContext(context.Context) (string, error) { return "fixture", nil }

// Check exercises credential rotation and a strict refresh failure on the same consumer.
func Check(t *testing.T, consumer func(context.Context, aws.CredentialsProvider) (aws.CredentialsProvider, error)) {
	t.Helper()
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "credentials"))

	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			// At the stale read the first credential is still valid on the AWS SDK's wall clock.
			clock := &exampleClock{}
			clock.seconds.Store(time.Now().Add(-59 * time.Minute).Unix())
			previous := cache.GetClock()
			cache.SetClock(clock)
			t.Cleanup(func() { cache.SetClock(previous) })

			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				n := calls.Add(1)
				if n > 1 && status != http.StatusOK {
					w.WriteHeader(status)
					return
				}
				fmt.Fprintf(w, `{"cloudAccountRoleAccessCredential":{"awsStsToken":{"accessKeyId":"fixture-%d","secretAccessKey":"fixture","sessionToken":"fixture","expiration":%q}}}`,
					n, clock.Now().Add(time.Hour).Format(time.RFC3339))
			}))
			t.Cleanup(server.Close)
			p, err := pam.NewIDaaSPamAwsCredentialsProvider(
				pam.WithDeveloperApiEndpoint(server.URL), pam.WithIdaasInstanceId("instance"),
				pam.WithRoleArn("role"), pam.WithOidcTokenProvider(exampleOIDC{}),
				pam.WithFailureMode(enums.FailureModeStrict),
			)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := p.Close(); err != nil {
					t.Errorf("关闭凭证提供器失败：%v", err)
				}
			})
			ctx := context.Background()
			credentials, err := consumer(ctx, p)
			if err != nil {
				t.Fatal(err)
			}
			first, err := credentials.Retrieve(ctx)
			if err != nil || !first.HasKeys() {
				t.Fatal("first credential was unavailable")
			}
			clock.seconds.Add(59 * 60)
			next, err := credentials.Retrieve(ctx)
			if calls.Load() != 2 {
				t.Fatal("the consumer skipped the PAM refresh before hard expiration")
			}
			if status == http.StatusOK {
				if err != nil || !next.HasKeys() || first.AccessKeyID == next.AccessKeyID {
					t.Fatal("the consumer did not receive rotated credentials")
				}
			} else {
				var serverErr *sdkerrors.ServerError
				if next.HasKeys() || !errors.As(err, &serverErr) || serverErr.StatusCode != status {
					t.Fatalf("STRICT must propagate the PAM error, got %T", err)
				}
			}
		})
	}
}

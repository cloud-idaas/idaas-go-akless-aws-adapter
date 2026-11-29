package pam

import (
	"encoding/json"
	"fmt"
	"strings"

	sdkdomain "github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// pamAPIError preserves classification and request ID without echoing response contents.
func pamAPIError(response *sdkdomain.HttpResponse) error {
	code := "PamApiError"
	var payload sdkdomain.ErrResponse
	if err := json.Unmarshal(response.Body, &payload); err == nil && payload.GetErrorCode() != "" {
		code = payload.GetErrorCode()
	}
	requestID := response.RequestId()
	for name, values := range response.Headers {
		if strings.EqualFold(name, "X-IDaaS-Request-ID") && len(values) > 0 && values[0] != "" {
			requestID = values[0]
			break
		}
	}
	message := fmt.Sprintf("PAM API returned status %d", response.StatusCode)
	if response.StatusCode >= 500 {
		return sdkerrors.NewServerError(code, message, response.StatusCode, nil).WithRequestId(requestID)
	}
	return sdkerrors.NewClientError(code, message, nil).WithRequestId(requestID)
}

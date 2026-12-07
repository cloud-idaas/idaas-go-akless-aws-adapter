package pam

import (
	"encoding/json"
	"fmt"

	sdkdomain "github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func safeRequestID(value string) string {
	if safeRequestIDPattern.MatchString(value) {
		return value
	}
	return ""
}

// pamAPIError preserves classification and request ID without echoing response contents.
func pamAPIError(response *sdkdomain.HttpResponse) error {
	code := "PamApiError"
	var payload sdkdomain.ErrResponse
	if err := json.Unmarshal(response.Body, &payload); err == nil && safeErrorCodePattern.MatchString(payload.GetErrorCode()) {
		code = payload.GetErrorCode()
	}
	requestID := response.RequestIdMatching(safeRequestIDPattern.MatchString, "X-IDaaS-Request-ID")
	message := fmt.Sprintf("PAM API returned status %d", response.StatusCode)
	if response.StatusCode >= 500 {
		return sdkerrors.NewServerError(code, message, response.StatusCode, nil).WithRequestId(requestID)
	}
	return sdkerrors.NewClientError(code, message, nil).WithRequestId(requestID)
}

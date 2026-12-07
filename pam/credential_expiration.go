package pam

import (
	"math"
	"time"

	adapterconstants "github.com/cloud-idaas/idaas-go-akless-aws-adapter/constants"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// credentialExpiration uses the earliest supplied deadline and rejects malformed fields.
func credentialExpiration(parent, token map[string]interface{}) (time.Time, error) {
	var earliest time.Time
	hasDeadline := false
	if raw, ok := token[adapterconstants.AwsExpiration]; ok {
		text, valid := raw.(string)
		if !valid {
			return time.Time{}, sdkerrors.NewCredentialError("ParseError", "invalid expiration", nil)
		}
		parsed, err := parseUTCDate(text)
		if err != nil {
			return time.Time{}, sdkerrors.NewCredentialError("ParseError", "invalid expiration", nil)
		}
		earliest = parsed
		hasDeadline = true
	}
	if raw, ok := parent[adapterconstants.AccessCredentialExpiresAt]; ok {
		seconds, valid := raw.(float64)
		if !valid || seconds != math.Trunc(seconds) || seconds < -62135596800 || seconds > 253402300799 {
			return time.Time{}, sdkerrors.NewCredentialError("ParseError", "invalid accessCredentialExpiresAt", nil)
		}
		deadline := time.Unix(int64(seconds), 0).UTC()
		if !hasDeadline || deadline.Before(earliest) {
			earliest = deadline
		}
		hasDeadline = true
	}
	if !hasDeadline {
		return time.Time{}, sdkerrors.NewCredentialError("ParseError", "PAM response has no expiration", nil)
	}
	return earliest, nil
}

package fastcert

import (
	"fmt"
	"slices"
	"strings"
)

// ResolveOrderProfile selects an advertised ACME issuance profile. In auto
// mode, prefer shortlived for IP SANs and tlsserver for DNS certificates.
// CAs without profile advertisements retain their default in auto mode;
// explicitly requested profiles always require an advertisement.
// This decision is pure and can be checked before submitting an order.
func ResolveOrderProfile(requested string, hasIP bool, advertised []string) (string, error) {
	requested = strings.ToLower(strings.TrimSpace(requested))
	automatic := requested == "" || requested == ProfileAuto
	profile := requested
	if automatic {
		switch {
		case hasIP:
			profile = ProfileShortlived
		case slices.Contains(advertised, ProfileTLSServer):
			profile = ProfileTLSServer
		default:
			return "", nil
		}
	}
	if slices.Contains(advertised, profile) {
		return profile, nil
	}
	if len(advertised) == 0 {
		if automatic {
			return "", nil
		}
		return "", &DiagnosticError{Detail: fmt.Sprintf("ACME directory does not advertise profiles (cannot enforce %s)", requested), Err: ErrValidation}
	}
	if hasIP && profile == ProfileShortlived {
		return "", &DiagnosticError{Detail: "ACME CA does not support shortlived profile required for IP certificates", Err: ErrValidation}
	}
	return "", &DiagnosticError{Detail: fmt.Sprintf("ACME CA does not support profile %q", requested), Err: ErrValidation}
}

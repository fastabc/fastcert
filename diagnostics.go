package fastcert

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/fastabc/fastkit/netx/ssrf"
	"github.com/fastabc/fastkit/objstore"
)

// DiagnosticError wraps a safe, operator-facing classification detail that is
// explicitly vetted for persistence and UI presentation without leaking arbitrary raw errors.
type DiagnosticError struct {
	Detail string
	Err    error
}

func (e *DiagnosticError) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail != "" {
		return e.Detail
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return "fastcert diagnostic error"
}

func (e *DiagnosticError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// CAProblem carries the ACME RFC 8555 problem classification plus a bounded, sanitized detail summary.
type CAProblem struct {
	Kind       string
	Detail     string
	Status     int
	RetryAfter time.Duration
}

func (p *CAProblem) Error() string {
	if p == nil {
		return "fastcert: CA rejected request"
	}
	if d := SanitizeDiagnosticDetail(p.Detail); d != "" {
		return "fastcert: CA rejected request (" + p.Kind + "): " + d
	}
	if p.Kind != "" {
		return "fastcert: CA rejected request (" + p.Kind + ")"
	}
	return "fastcert: CA rejected request"
}

var (
	bearerAuthPattern     = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[^\s,;"']+`)
	secretKeyValuePattern = regexp.MustCompile(`(?i)\b(authorization|token|secret[_a-z0-9]*|api[_-]?key|password|passwd|hmac|private[_-]?key|access[_-]?key[_a-z0-9]*)\b\s*[:=]\s*[^\s,;"']+`)
	longBase64Token       = regexp.MustCompile(`[A-Za-z0-9+/_-]{48,}=*`)
	urlQueryPattern       = regexp.MustCompile(`https?://[^\s"']+\?[^\s"']+`)
	pemHeaderPattern      = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-----[\s\S]*`)
)

// SanitizeDiagnosticDetail normalizes whitespace, strips potential credentials, tokens,
// PEM blocks, and query strings, and bounds length so diagnostic logs stay safe and actionable.
func SanitizeDiagnosticDetail(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = pemHeaderPattern.ReplaceAllString(s, "[redacted-pem]")
	s = bearerAuthPattern.ReplaceAllString(s, "$1 [redacted]")
	s = secretKeyValuePattern.ReplaceAllString(s, "$1=[redacted]")
	s = urlQueryPattern.ReplaceAllStringFunc(s, func(u string) string {
		if idx := strings.IndexByte(u, '?'); idx > 0 {
			return u[:idx] + "?[redacted]"
		}
		return u
	})
	s = longBase64Token.ReplaceAllString(s, "[redacted]")
	var b strings.Builder
	b.Grow(min(len(s), 280))
	prevSpace := false
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		if r == ' ' {
			if prevSpace || b.Len() == 0 {
				continue
			}
			prevSpace = true
		} else {
			prevSpace = false
		}
		if b.Len() >= 277 {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// FailureDetail extracts only allowlisted, sanitized diagnostic details (CA RFC 8555 problems,
// explicit DiagnosticError values, and structured network/DNS failure classes) without ever
// persisting arbitrary raw error strings from unknown drivers or adapters.
func FailureDetail(err error) string {
	if err == nil {
		return ""
	}
	var problem *CAProblem
	if errors.As(err, &problem) && problem != nil {
		if d := SanitizeDiagnosticDetail(problem.Detail); d != "" {
			return d
		}
		if problem.Kind != "" {
			return "CA error: " + problem.Kind
		}
	}
	var diag *DiagnosticError
	if errors.As(err, &diag) && diag != nil {
		return SanitizeDiagnosticDetail(diag.Detail)
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "operation timed out"
	case errors.Is(err, context.Canceled):
		return "operation cancelled"
	case errors.Is(err, ssrf.ErrBlockedDestination):
		return "outbound destination blocked by SSRF policy"
	case errors.Is(err, ssrf.ErrRedirectBlocked):
		return "CA HTTP redirect blocked"
	case errors.Is(err, ErrDNSUnavailable):
		return "DNS-01 provider is not enabled or missing credentials"
	case errors.Is(err, ErrSystemClockInvalid):
		return "system clock appears invalid (before 2024)"
	case errors.Is(err, ErrOrderUnconfirmed):
		return "previous ACME order outcome is unconfirmed; reset or reconcile before retrying"
	case errors.Is(err, objstore.ErrFenceRejected):
		return "storage lease fence rejected"
	case errors.Is(err, objstore.ErrReadOnly):
		return "storage is read-only"
	case errors.Is(err, objstore.ErrTransactionTooLarge):
		return "storage transaction exceeded backend change limit"
	case errors.Is(err, ErrCommitPending):
		return "storage commit durability is uncertain; reconcile before retrying"
	case errors.Is(err, ErrConflict):
		return "concurrent state conflict"
	case errors.Is(err, ErrForbidden):
		return "operation forbidden"
	case errors.Is(err, ErrCandidateNeedsReview):
		return "previous candidate requires explicit reset before new issuance"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		netKind := opErr.Net
		if netKind == "" {
			netKind = "network"
		}
		if opErr.Timeout() {
			return "network timeout (" + netKind + " " + opErr.Op + ")"
		}
		return "network error (" + netKind + " " + opErr.Op + ")"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return "DNS lookup timed out"
		}
		if dnsErr.IsNotFound {
			return "DNS host or record not found"
		}
		return "DNS lookup failed"
	}
	return ""
}

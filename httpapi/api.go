// Package httpapi provides an embeddable pure net/http certificate management
// API and SSE run stream handler with pluggable authentication, step-up, and audit hooks.
package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
	"github.com/fastabc/fastkit/httpx"
	"github.com/fastabc/fastkit/jsonx"
)

const maxRequestBytes int64 = 128 << 10

// ErrStepUpRequired may be returned by StepUpHook when an otherwise authorized
// request needs fresh proof. ErrStepUpTOTPRequired signals that fresh TOTP MFA
// verification is specifically required (e.g. fastiam.ErrStepUpTOTPRequired).
// A bad proof, ordinary permission denial, or nil hook must return ErrForbidden
// instead and never advertise a usable challenge.
var (
	ErrStepUpRequired     = errors.New("fastcert httpapi: fresh step-up proof required")
	ErrStepUpTOTPRequired = errors.New("fastcert httpapi: fresh TOTP step-up proof required")
)

// Config wires Manager and optional security hooks into the HTTP handler.
// Security audit events are emitted through Manager's configured fastcert.AuditHook
// (via fastcert.WithAuditHook).
type Config struct {
	Manager  *fastcert.Manager
	AuthHook func(r *http.Request, action string) error
	// StepUpHook must approve private-key export and key-bearing publish targets.
	// A nil hook denies those actions with HTTP 403.
	StepUpHook func(r *http.Request, action string) error
	ActorFunc  func(r *http.Request) string
	// PublishTargets are optional, immutable, host-owned deployment destinations.
	PublishTargets []PublishTarget
}

type api struct {
	cfg     Config
	targets map[string]PublishTarget
}

// NewHandler returns a stdlib http.Handler exposing fastcert management routes.
func NewHandler(cfg Config) http.Handler {
	a := &api{cfg: cfg, targets: normalizePublishTargets(cfg.PublishTargets)}
	mux := http.NewServeMux()

	for _, route := range registry {
		mux.HandleFunc(route.Method+" "+route.Path, func(w http.ResponseWriter, r *http.Request) {
			if a.authorize(w, r, route.Action, route.RequiresStepUp) {
				route.serve(a, w, r)
			}
		})
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Auth-dependent metadata, errors and downloads must not be cached.
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if cfg.Manager == nil {
			writeError(w, errors.New("manager unavailable"))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (a *api) authorize(w http.ResponseWriter, r *http.Request, action string, requireStepUp bool) bool {
	if a.cfg.AuthHook != nil {
		if err := a.cfg.AuthHook(r, action); err != nil {
			writeError(w, err)
			return false
		}
	}
	if requireStepUp {
		if a.cfg.StepUpHook == nil {
			writeError(w, fastcert.ErrForbidden)
			return false
		}
		if err := a.cfg.StepUpHook(r, action); err != nil {
			if errors.Is(err, ErrStepUpTOTPRequired) {
				details := map[string]any{"action": action, "method": "totp"}
				if targetID := r.PathValue("id"); targetID != "" {
					details["target_id"] = targetID
				}
				_ = httpx.WriteJSON(w, http.StatusForbidden, map[string]any{
					"code":    "STEP_UP_TOTP_REQUIRED",
					"error":   "fresh TOTP step-up proof required",
					"details": details,
				})
				return false
			}
			if errors.Is(err, ErrStepUpRequired) {
				details := map[string]any{"action": action, "method": "any"}
				if targetID := r.PathValue("id"); targetID != "" {
					details["target_id"] = targetID
				}
				_ = httpx.WriteJSON(w, http.StatusForbidden, map[string]any{
					"code":    "STEP_UP_REQUIRED",
					"error":   "fresh step-up proof required",
					"details": details,
				})
				return false
			}
			writeError(w, err)
			return false
		}
	}
	return true
}

func (a *api) actor(r *http.Request) string {
	if a.cfg.ActorFunc != nil {
		return a.cfg.ActorFunc(r)
	}
	return ""
}

func writeError(w http.ResponseWriter, err error) {
	status, code, msg, details := classifyAPIError(err)
	if msg == "" {
		msg = http.StatusText(status)
	}
	response := map[string]any{"code": code, "error": msg}
	if len(details) > 0 {
		response["details"] = details
	}
	_ = httpx.WriteJSON(w, status, response)
}

func classifyAPIError(err error) (status int, code, msg string, details map[string]any) {
	status = http.StatusInternalServerError
	code = "INTERNAL_ERROR"
	msg = presentation.Diagnostic(fastcert.FailureDetail(err))

	var inUse *fastcert.CredentialInUseError
	if errors.As(err, &inUse) && inUse != nil {
		return http.StatusConflict, "CREDENTIAL_IN_USE",
			"DNS credential is still referenced by managed certificates",
			map[string]any{
				"referencing_cert_count": len(inUse.CertIDs),
				"count":                  len(inUse.CertIDs),
				"cert_ids":               inUse.CertIDs,
			}
	}

	switch {
	case errors.Is(err, fastcert.ErrNotFound):
		status, code = http.StatusNotFound, "NOT_FOUND"
	case errors.Is(err, fastcert.ErrDNSUnavailable):
		status, code = http.StatusBadRequest, "DNS_UNAVAILABLE"
	case errors.Is(err, fastcert.ErrChallengeUnavailable):
		status, code = http.StatusBadRequest, "CHALLENGE_UNAVAILABLE"
	case errors.Is(err, fastcert.ErrValidation):
		status, code = http.StatusBadRequest, "VALIDATION_ERROR"
	case errors.Is(err, fastcert.ErrPreconditionFailed):
		status, code = http.StatusPreconditionFailed, "CONFIG_VERSION_MISMATCH"
	case errors.Is(err, fastcert.ErrCandidateNeedsReview):
		status, code = http.StatusConflict, "CANDIDATE_NEEDS_REVIEW"
		msg = "candidate requires review; reset the exact latest failed operation before requesting a new order"
	case errors.Is(err, fastcert.ErrRenewalNotDue):
		status, code = http.StatusConflict, "RENEWAL_NOT_DUE"
		msg = "renewal is not due"
	case errors.Is(err, fastcert.ErrOrderUnconfirmed):
		status, code = http.StatusConflict, "ORDER_UNCONFIRMED"
	case errors.Is(err, fastcert.ErrConflict):
		status, code = http.StatusConflict, "CONFLICT"
	case errors.Is(err, fastcert.ErrUnauthorized):
		status, code = http.StatusUnauthorized, "UNAUTHORIZED"
	case errors.Is(err, fastcert.ErrForbidden):
		status, code = http.StatusForbidden, "FORBIDDEN"
	case errors.Is(err, fastcert.ErrCommitPending):
		status, code = http.StatusServiceUnavailable, "COMMIT_PENDING"
		msg = "commit outcome requires reconciliation before retrying"
	case errors.Is(err, fastcert.ErrManagerClosed):
		status, code = http.StatusServiceUnavailable, "MANAGER_CLOSED"
	}
	return status, code, msg, nil
}

var strictRequestJSONOpts = httpx.WithJSONOptions(jsonx.Options{
	RequireObject:         true,
	RejectNull:            true,
	DuplicateKeys:         jsonx.StructFold,
	DisallowUnknownFields: true,
	MaxDepth:              32,
})

// Strict JSON: exactly one object, bounded even for chunked requests, reject
// duplicate struct field aliases and unknown storage/runtime fields. Empty
// issue requests are the only optional body; explicit null remains invalid.
func decodeBody(w http.ResponseWriter, r *http.Request, dst any, optional bool) bool {
	var err error
	if optional {
		err = httpx.DecodeOptionalJSON(w, r, maxRequestBytes, dst, strictRequestJSONOpts)
	} else {
		err = httpx.DecodeJSON(w, r, maxRequestBytes, dst, strictRequestJSONOpts)
	}
	if err == nil {
		return true
	}
	if errors.Is(err, httpx.ErrBodyTooLarge) {
		_ = httpx.WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"code": "REQUEST_TOO_LARGE", "error": "request body too large"})
		return false
	}
	_ = httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"code": "INVALID_REQUEST_BODY", "error": "invalid request body"})
	return false
}

func setETag(w http.ResponseWriter, version string) { w.Header().Set("ETag", `"`+version+`"`) }

// Require one exact strong ETag. Weak, wildcards and lists cannot select the
// configuration instance originally read by the editor.
func expectedVersion(w http.ResponseWriter, r *http.Request) (string, bool) {
	values := r.Header.Values("If-Match")
	if len(values) == 0 {
		_ = httpx.WriteJSON(w, http.StatusPreconditionRequired, map[string]string{"code": "PRECONDITION_REQUIRED", "error": "If-Match is required"})
		return "", false
	}
	if len(values) == 1 {
		v := strings.TrimSpace(values[0])
		if len(v) > 2 && len(v) <= 258 && v[0] == '"' && v[len(v)-1] == '"' {
			version := v[1 : len(v)-1]
			valid := true
			for _, c := range version {
				if c < 0x21 || c > 0x7e || c == '"' || c == '\\' || c == ',' {
					valid = false
					break
				}
			}
			if valid {
				return version, true
			}
		}
	}
	_ = httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"code": "INVALID_IF_MATCH", "error": "invalid If-Match"})
	return "", false
}

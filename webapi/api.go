// Package webapi provides an embeddable pure net/http certificate management
// API and SSE run stream handler with pluggable authentication, step-up, and audit hooks.
package webapi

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
	ErrStepUpRequired     = errors.New("fastcert webapi: fresh step-up proof required")
	ErrStepUpTOTPRequired = errors.New("fastcert webapi: fresh TOTP step-up proof required")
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

	mux.HandleFunc("GET /certificates", a.listCertificates)
	mux.HandleFunc("POST /certificates", a.createCertificate)
	mux.HandleFunc("POST /certificates/renew-due", a.renewDue)
	mux.HandleFunc("POST /certificates/preflight", a.preflight)
	mux.HandleFunc("GET /certificates/{id}", a.getCertificate)
	mux.HandleFunc("PUT /certificates/{id}", a.updateCertificate)
	mux.HandleFunc("DELETE /certificates/{id}", a.deleteCertificate)
	mux.HandleFunc("POST /certificates/{id}/issue", a.startRun)
	mux.HandleFunc("POST /certificates/{id}/cancel", a.cancelRun)
	mux.HandleFunc("POST /certificates/{id}/reset", a.resetCertificate)
	mux.HandleFunc("GET /certificates/{id}/bundle", a.getBundle)
	mux.HandleFunc("GET /certificates/{id}/versions", a.listBundleVersions)
	mux.HandleFunc("GET /certificates/{id}/versions/{generation}/bundle", a.getBundleVersion)
	mux.HandleFunc("POST /certificates/{id}/versions/{generation}/rollback", a.rollbackBundleVersion)
	mux.HandleFunc("POST /certificates/{id}/export-key", a.exportKey)
	mux.HandleFunc("GET /certificates/{id}/publish-targets", a.listPublishTargets)
	mux.HandleFunc("POST /certificates/{id}/publish", a.publish)
	mux.HandleFunc("GET /certificates/{id}/runs/{runId}", a.getRun)
	mux.HandleFunc("GET /certificates/{id}/runs", a.listRuns)
	mux.HandleFunc("GET /certificates/{id}/runs/{runId}/events", a.streamEvents)

	mux.HandleFunc("GET /dns/providers", a.listDNSProviders)
	mux.HandleFunc("GET /dns/credentials", a.listDNSCredentials)
	mux.HandleFunc("POST /dns/credentials", a.createDNSCredential)
	mux.HandleFunc("PUT /dns/credentials/{id}", a.updateDNSCredential)
	mux.HandleFunc("DELETE /dns/credentials/{id}", a.deleteDNSCredential)

	mux.HandleFunc("GET /settings", a.getSettings)
	mux.HandleFunc("PUT /settings", a.updateSettings)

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
				_ = httpx.WriteJSON(w, http.StatusForbidden, map[string]string{"code": "STEP_UP_TOTP_REQUIRED", "error": "fresh TOTP step-up proof required"})
				return false
			}
			if errors.Is(err, ErrStepUpRequired) {
				_ = httpx.WriteJSON(w, http.StatusForbidden, map[string]string{"code": "STEP_UP_REQUIRED", "error": "fresh step-up proof required"})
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
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, fastcert.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, fastcert.ErrValidation), errors.Is(err, fastcert.ErrDNSUnavailable), errors.Is(err, fastcert.ErrChallengeUnavailable):
		status = http.StatusBadRequest
	case errors.Is(err, fastcert.ErrPreconditionFailed):
		status = http.StatusPreconditionFailed
	case errors.Is(err, fastcert.ErrConflict), errors.Is(err, fastcert.ErrOrderUnconfirmed), errors.Is(err, fastcert.ErrCandidateNeedsReview), errors.Is(err, fastcert.ErrRenewalNotDue):
		status = http.StatusConflict
	case errors.Is(err, fastcert.ErrUnauthorized):
		status = http.StatusUnauthorized
	case errors.Is(err, fastcert.ErrForbidden):
		status = http.StatusForbidden
	case errors.Is(err, fastcert.ErrCommitPending), errors.Is(err, fastcert.ErrManagerClosed):
		status = http.StatusServiceUnavailable
	}
	msg := presentation.Diagnostic(fastcert.FailureDetail(err))
	code := ""
	switch {
	case errors.Is(err, fastcert.ErrCandidateNeedsReview):
		code = "CANDIDATE_NEEDS_REVIEW"
		msg = "candidate requires review; reset the exact latest failed operation before requesting a new order"
	case errors.Is(err, fastcert.ErrRenewalNotDue):
		code = "RENEWAL_NOT_DUE"
		msg = "renewal is not due"
	case errors.Is(err, fastcert.ErrOrderUnconfirmed):
		code = "ORDER_UNCONFIRMED"
	case errors.Is(err, fastcert.ErrPreconditionFailed):
		code = "CONFIG_VERSION_MISMATCH"
	case errors.Is(err, fastcert.ErrCommitPending):
		code = "COMMIT_PENDING"
		msg = "commit outcome requires reconciliation before retrying"
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	response := map[string]string{"error": msg}
	if code != "" {
		response["code"] = code
	}
	_ = httpx.WriteJSON(w, status, response)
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
		_ = httpx.WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
		return false
	}
	_ = httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
	return false
}

func setETag(w http.ResponseWriter, version string) { w.Header().Set("ETag", `"`+version+`"`) }

// Require one exact strong ETag. Weak, wildcards and lists cannot select the
// configuration instance originally read by the editor.
func expectedVersion(w http.ResponseWriter, r *http.Request) (string, bool) {
	values := r.Header.Values("If-Match")
	if len(values) == 0 {
		_ = httpx.WriteJSON(w, http.StatusPreconditionRequired, map[string]string{"error": "If-Match is required"})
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
	_ = httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid If-Match"})
	return "", false
}

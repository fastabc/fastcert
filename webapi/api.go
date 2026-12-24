// Package webapi provides an embeddable pure net/http certificate management
// API and SSE run stream handler with pluggable authentication, step-up, and audit hooks.
package webapi

import (
	"errors"
	"net/http"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/httpx"
)

const maxRequestBytes int64 = 128 << 10

// Config wires Manager and optional security hooks into the HTTP handler.
type Config struct {
	Manager  *fastcert.Manager
	AuthHook func(r *http.Request, action string) error
	// StepUpHook must approve private-key export. A nil hook denies export with HTTP 403.
	StepUpHook func(r *http.Request, action string) error
	ActorFunc  func(r *http.Request) string
	AuditHook  fastcert.AuditHook
}

type api struct {
	cfg Config
}

// NewHandler returns a stdlib http.Handler exposing fastcert management routes.
func NewHandler(cfg Config) http.Handler {
	a := &api{cfg: cfg}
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
	mux.HandleFunc("POST /certificates/{id}/export-key", a.exportKey)
	mux.HandleFunc("GET /certificates/{id}/runs/{runId}", a.getRun)
	mux.HandleFunc("GET /certificates/{id}/runs", a.listRuns)
	mux.HandleFunc("GET /certificates/{id}/runs/{runId}/events", a.streamEvents)

	mux.HandleFunc("GET /dns/providers", a.listDNSProviders)
	mux.HandleFunc("GET /dns/credentials", a.listDNSCredentials)
	mux.HandleFunc("POST /dns/credentials", a.saveDNSCredential)
	mux.HandleFunc("DELETE /dns/credentials/{id}", a.deleteDNSCredential)

	mux.HandleFunc("GET /settings", a.getSettings)
	mux.HandleFunc("PUT /settings", a.updateSettings)

	return mux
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
	case errors.Is(err, fastcert.ErrValidation):
		status = http.StatusBadRequest
	case errors.Is(err, fastcert.ErrConflict), errors.Is(err, fastcert.ErrOrderUnconfirmed):
		status = http.StatusConflict
	case errors.Is(err, fastcert.ErrUnauthorized):
		status = http.StatusUnauthorized
	case errors.Is(err, fastcert.ErrForbidden):
		status = http.StatusForbidden
	}
	msg := fastcert.FailureDetail(err)
	if msg == "" {
		msg = http.StatusText(status)
	}
	_ = httpx.WriteJSON(w, status, map[string]string{"error": msg})
}

package webapi

import (
	"net/http"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/httpx"
)

func (a *api) listCertificates(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.list", false) {
		return
	}
	list, err := a.cfg.Manager.List(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, list)
}

func (a *api) createCertificate(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.write", false) {
		return
	}
	var rec fastcert.CertificateRecord
	if err := httpx.DecodeJSON(w, r, maxRequestBytes, &rec); err != nil {
		_ = httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	saved, err := a.cfg.Manager.Configure(r.Context(), rec)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusCreated, saved)
}

func (a *api) getCertificate(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.read", false) {
		return
	}
	rec, err := a.cfg.Manager.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, rec)
}

func (a *api) updateCertificate(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.write", false) {
		return
	}
	var rec fastcert.CertificateRecord
	if err := httpx.DecodeJSON(w, r, maxRequestBytes, &rec); err != nil {
		_ = httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	rec.ID = r.PathValue("id")
	saved, err := a.cfg.Manager.Configure(r.Context(), rec)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, saved)
}

func (a *api) deleteCertificate(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.delete", false) {
		return
	}
	if err := a.cfg.Manager.Delete(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) issueCertificate(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.issue", false) {
		return
	}
	var opts fastcert.IssueOptions
	if err := httpx.DecodeOptionalJSON(w, r, maxRequestBytes, &opts); err != nil {
		_ = httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if opts.Trigger == "" {
		opts.Trigger = "api"
	}
	op, err := a.cfg.Manager.Issue(r.Context(), r.PathValue("id"), opts)
	if err != nil {
		if op.OperationID != "" {
			_ = httpx.WriteJSON(w, http.StatusConflict, op)
			return
		}
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, op)
}

func (a *api) cancelRun(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.cancel", false) {
		return
	}
	var body struct {
		RunID string `json:"run_id"`
	}
	if err := httpx.DecodeJSON(w, r, maxRequestBytes, &body); err != nil {
		_ = httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	ok := a.cfg.Manager.Broker().Cancel(r.PathValue("id"), body.RunID)
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]bool{"cancelled": ok})
}

func (a *api) resetCertificate(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.reset", false) {
		return
	}
	if err := a.cfg.Manager.Reset(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) getBundle(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.read", false) {
		return
	}
	bundle, err := a.cfg.Manager.GetBundle(r.Context(), r.PathValue("id"), false)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, bundle)
}

func (a *api) exportKey(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.export_key", true) {
		return
	}
	id := r.PathValue("id")
	actor := a.actor(r)
	if a.cfg.AuditHook != nil {
		if err := a.cfg.AuditHook(r.Context(), fastcert.AuditEvent{
			Action:     "webapi.export_key",
			CertID:     id,
			Actor:      actor,
			Outcome:    "requested",
			OccurredAt: time.Now().UTC(),
		}); err != nil {
			writeError(w, fastcert.ErrForbidden)
			return
		}
	}
	keyPEM, err := a.cfg.Manager.ExportKey(r.Context(), id, actor)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(keyPEM)
}

func (a *api) renewDue(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.issue", false) {
		return
	}
	count, err := a.cfg.Manager.RenewDue(r.Context())
	if err != nil {
		_ = httpx.WriteJSON(w, http.StatusOK, map[string]any{"renewed": count, "error": fastcert.FailureDetail(err)})
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]int{"renewed": count})
}

func (a *api) preflight(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.preflight", false) {
		return
	}
	var rec fastcert.CertificateRecord
	if err := httpx.DecodeJSON(w, r, maxRequestBytes, &rec); err != nil {
		_ = httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	items, err := a.cfg.Manager.Preflight(r.Context(), rec)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, items)
}

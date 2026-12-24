package webapi

import (
	"errors"
	"net/http"
	"net/url"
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
	views := make([]certificateView, 0, len(list))
	for _, rec := range list {
		views = append(views, publicCertificateRecord(rec))
	}
	_ = httpx.WriteJSON(w, http.StatusOK, views)
}

func (a *api) createCertificate(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.write", false) {
		return
	}
	var rec certificateInput
	if err := httpx.DecodeJSON(w, r, maxRequestBytes, &rec); err != nil {
		_ = httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	eab, err := rec.EAB.replacement()
	if err != nil {
		writeError(w, err)
		return
	}
	if !a.allowEAB(w, r, rec.ID, "certificates.eab.write", rec.EAB) {
		return
	}
	saved, err := a.cfg.Manager.ConfigureWithEAB(r.Context(), rec.model(), eab)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusCreated, publicCertificateRecord(saved))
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
	_ = httpx.WriteJSON(w, http.StatusOK, publicCertificateRecord(rec))
}

func (a *api) updateCertificate(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.write", false) {
		return
	}
	var rec certificateInput
	if err := httpx.DecodeJSON(w, r, maxRequestBytes, &rec); err != nil {
		_ = httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	rec.ID = r.PathValue("id")
	eab, err := rec.EAB.replacement()
	if err != nil {
		writeError(w, err)
		return
	}
	if !a.allowEAB(w, r, rec.ID, "certificates.eab.write", rec.EAB) {
		return
	}
	saved, err := a.cfg.Manager.ConfigureWithEAB(r.Context(), rec.model(), eab)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, publicCertificateRecord(saved))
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

// startRun acknowledges only after IssueAsync has committed the operation. Closing
// the HTTP request doesn't cancel issuance; the manager owns cancellation and shutdown.
func (a *api) startRun(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.issue", false) {
		return
	}
	var opts fastcert.IssueOptions
	if err := httpx.DecodeOptionalJSON(w, r, maxRequestBytes, &opts); err != nil {
		_ = httpx.WriteJSON(w, 400, map[string]string{"error": "invalid request body"})
		return
	}
	if opts.Trigger == "" {
		opts.Trigger = "api"
	}
	certID := r.PathValue("id")
	id, err := a.cfg.Manager.IssueAsync(r.Context(), certID, opts)
	if err != nil {
		if errors.Is(err, fastcert.ErrConflict) || errors.Is(err, fastcert.ErrOrderUnconfirmed) {
			// A second manager or an already-running local flight may hold the fence.
			// Only report an operation that is confirmed in this certificate's ledger.
			if record, e := a.cfg.Manager.Get(r.Context(), certID); e == nil && record.LastRunID != "" {
				if op, e := a.cfg.Manager.GetRun(r.Context(), record.LastRunID); e == nil && op.CertID == certID && (!terminal(op.State) || op.State == fastcert.StateUnknown) {
					w.Header().Set("Location", "./runs/"+url.PathEscape(op.OperationID))
					_ = httpx.WriteJSON(w, http.StatusConflict, map[string]string{"error": fastcert.FailureDetail(err), "operation_id": op.OperationID, "state": op.State})
					return
				}
			}
		}
		writeError(w, err)
		return
	}
	w.Header().Set("Location", "./runs/"+url.PathEscape(id))
	_ = httpx.WriteJSON(w, http.StatusAccepted, map[string]string{"operation_id": id})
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

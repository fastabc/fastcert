package webapi

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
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
	activities, err := a.cfg.Manager.LatestActivities(r.Context(), list)
	if err != nil {
		writeError(w, err)
		return
	}
	views := make([]presentation.Certificate, 0, len(list))
	for i, rec := range list {
		views = append(views, a.observedCertificate(r, rec, activities[i]))
	}
	_ = httpx.WriteJSON(w, http.StatusOK, views)
}

func (a *api) createCertificate(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.write", false) {
		return
	}
	var rec certificateInput
	if !decodeBody(w, r, &rec, false) {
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
	saved, err := a.cfg.Manager.CreateCertificate(r.Context(), rec.model(), eab)
	if err != nil {
		writeError(w, err)
		return
	}
	setETag(w, saved.ConfigVersion)
	_ = httpx.WriteJSON(w, http.StatusCreated, a.certificateView(r, saved))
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
	setETag(w, rec.ConfigVersion)
	_ = httpx.WriteJSON(w, http.StatusOK, a.certificateView(r, rec))
}

func (a *api) updateCertificate(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.write", false) {
		return
	}
	version, ok := expectedVersion(w, r)
	if !ok {
		return
	}
	old, err := a.cfg.Manager.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	if old.ConfigVersion != version {
		writeError(w, fastcert.ErrPreconditionFailed)
		return
	}
	rec := certificateInputFrom(old)
	if !decodeBody(w, r, &rec, false) {
		return
	}
	if rec.ID != old.ID {
		writeError(w, fastcert.ErrValidation)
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
	model := rec.model()
	model.Deploy = old.Deploy
	saved, err := a.cfg.Manager.UpdateCertificate(r.Context(), model, eab, version)
	if err != nil {
		writeError(w, err)
		return
	}
	setETag(w, saved.ConfigVersion)
	_ = httpx.WriteJSON(w, http.StatusOK, a.certificateView(r, saved))
}

func (a *api) deleteCertificate(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.delete", false) {
		return
	}
	version, ok := expectedVersion(w, r)
	if !ok {
		return
	}
	if err := a.cfg.Manager.DeleteCertificate(r.Context(), r.PathValue("id"), version); err != nil {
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
	var body struct {
		Force   bool   `json:"force"`
		Trigger string `json:"trigger,omitempty"`
		Purpose string `json:"purpose,omitempty"`
	}
	if !decodeBody(w, r, &body, true) {
		return
	}
	// Trigger is local provenance, not caller identity. Accept only existing API purposes.
	if body.Purpose != "" && body.Purpose != "issue" && body.Purpose != "renew" {
		writeError(w, fastcert.ErrValidation)
		return
	}
	opts := fastcert.IssueOptions{Force: body.Force, Trigger: "api", Purpose: body.Purpose}
	certID := r.PathValue("id")
	id, err := a.cfg.Manager.IssueAsync(r.Context(), certID, opts)
	if err != nil {
		if errors.Is(err, fastcert.ErrConflict) || errors.Is(err, fastcert.ErrOrderUnconfirmed) {
			// A second manager or an already-running local flight may hold the fence.
			// Only report an operation that is confirmed in this certificate's ledger.
			if record, e := a.cfg.Manager.Get(r.Context(), certID); e == nil && record.LastRunID != "" {
				if op, e := a.cfg.Manager.GetRun(r.Context(), record.LastRunID); e == nil &&
					op.CertID == certID && op.OperationID == record.LastRunID &&
					(!terminal(op.State) || op.State == fastcert.StateUnknown) &&
					a.canDiscloseRun(r, certID, op.OperationID) {
					w.Header().Set("Location", "./runs/"+url.PathEscape(op.OperationID))
					_ = httpx.WriteJSON(w, http.StatusConflict, map[string]string{"error": presentation.ErrorDetail(err), "operation_id": op.OperationID, "state": op.State})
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
	if !decodeBody(w, r, &body, false) {
		return
	}
	if body.RunID == "" {
		writeError(w, fastcert.ErrValidation)
		return
	}
	op, err := a.cfg.Manager.GetRun(r.Context(), body.RunID)
	if err != nil && !errors.Is(err, fastcert.ErrNotFound) {
		writeError(w, err)
		return
	}
	ok := err == nil && op.CertID == r.PathValue("id") && !terminal(op.State) && a.cfg.Manager.Broker().Cancel(r.PathValue("id"), body.RunID)
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]bool{"cancelled": ok})
}

func (a *api) resetCertificate(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.reset", false) {
		return
	}
	var body struct {
		OperationID string `json:"operation_id"`
	}
	if !decodeBody(w, r, &body, false) {
		return
	}
	if body.OperationID == "" {
		writeError(w, fastcert.ErrValidation)
		return
	}
	if err := a.cfg.Manager.ResetRun(r.Context(), r.PathValue("id"), body.OperationID); err != nil {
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
	_ = httpx.WriteJSON(w, http.StatusOK, presentation.PublicBundle(bundle))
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
		_ = httpx.WriteJSON(w, http.StatusOK, map[string]any{"renewed": count, "partial_failure": true, "error": presentation.ErrorDetail(err)})
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]any{"renewed": count, "partial_failure": false})
}

func (a *api) preflight(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.preflight", false) {
		return
	}
	// Shadow fields whose absence means retain existing host configuration.
	var rec struct {
		certificateInput
		Directory *string `json:"custom_directory_url,omitempty"`
		Provider  *string `json:"dns_provider,omitempty"`
	}
	if !decodeBody(w, r, &rec, false) {
		return
	}
	model := rec.model()
	if rec.ID != "" {
		r.SetPathValue("id", rec.ID)
		// A preflight that names a record may borrow its hidden configuration.
		// Resolve the independent read grant before looking up the record and
		// use the same scoped route shape as the actual certificate GET.
		if !a.authorize(w, certificateReadProbe(r, rec.ID, ""), "certificates.read", false) {
			return
		}
		old, err := a.cfg.Manager.Get(r.Context(), rec.ID)
		if err == nil {
			if rec.Directory == nil && model.CA == old.CA {
				model.CustomDirectoryURL = old.CustomDirectoryURL
			}
			if rec.Provider == nil {
				model.DNSProvider = old.DNSProvider
			}
			model.EAB = old.EAB
		} else if !errors.Is(err, fastcert.ErrNotFound) {
			writeError(w, err)
			return
		}
	}
	if rec.Directory != nil {
		model.CustomDirectoryURL = *rec.Directory
	}
	if rec.Provider != nil {
		model.DNSProvider = *rec.Provider
	}
	eab, err := rec.EAB.replacement()
	if err != nil {
		writeError(w, err)
		return
	}
	if eab != nil {
		if !a.authorize(w, r, "certificates.eab.write", false) {
			return
		}
		model.EAB = *eab
	}
	items, err := a.cfg.Manager.Preflight(r.Context(), model)
	if err != nil {
		writeError(w, err)
		return
	}
	for i := range items {
		items[i].Detail = presentation.Diagnostic(items[i].Detail)
	}
	_ = httpx.WriteJSON(w, http.StatusOK, items)
}

func (a *api) certificateView(r *http.Request, rec fastcert.CertificateRecord) presentation.Certificate {
	activities, err := a.cfg.Manager.LatestActivities(r.Context(), []fastcert.CertificateRecord{rec})
	if err != nil {
		return a.observedCertificate(r, rec, fastcert.CertificateActivity{Activity: "unavailable"})
	}
	return a.observedCertificate(r, rec, activities[0])
}

func (a *api) observedCertificate(r *http.Request, rec fastcert.CertificateRecord, act fastcert.CertificateActivity) presentation.Certificate {
	view := presentation.CertificateRecord(rec)
	view.OperationActivity = act.Activity
	if !act.RenewAt.IsZero() {
		view.RenewAt = &act.RenewAt
	}
	// A collection grant is not a grant to inspect every object's run. Scope
	// the independent probe to the same cert ID used by the run routes.
	allowed := act.RunState != "" && a.canDiscloseRun(r, rec.ID, rec.LastRunID)
	if allowed {
		view.LastRunState = act.RunState
	} else {
		view.LastRunID = ""
		view.LastError = ""
	}
	return view
}

// canDiscloseRun applies the same object-specific grant to certificate
// projections and issuance conflicts. With no hook, a host may authorize the
// standalone run route through its own middleware; only the mutation receipt
// for a newly accepted operation is returned independently of that grant.
func (a *api) canDiscloseRun(r *http.Request, certID, runID string) bool {
	return a.cfg.AuthHook != nil && certID != "" && runID != "" &&
		a.cfg.AuthHook(certificateReadProbe(r, certID, runID), "certificates.runs") == nil
}

// Preserve principal, headers, mount and scope query, but present the method,
// URL and matched path values of the separately authorized read. Never pass a
// mutation body as if it were the read endpoint's input.
func certificateReadProbe(r *http.Request, certID, runID string) *http.Request {
	path := "/certificates/" + certID
	escaped := "/certificates/" + url.PathEscape(certID)
	pattern := "GET /certificates/{id}"
	if runID != "" {
		path += "/runs/" + runID
		escaped += "/runs/" + url.PathEscape(runID)
		pattern += "/runs/{runId}"
	}
	outerPath, _, _ := strings.Cut(r.RequestURI, "?")
	prefix := strings.TrimSuffix(outerPath, r.URL.EscapedPath())
	if prefix == outerPath {
		prefix = ""
	}
	probe := r.Clone(r.Context())
	probe.Method = http.MethodGet
	probe.Pattern = pattern
	probe.URL.Path = path
	probe.URL.RawPath = escaped
	probe.RequestURI = prefix + probe.URL.RequestURI()
	probe.Body = http.NoBody
	probe.GetBody = nil
	probe.ContentLength = 0
	probe.TransferEncoding = nil
	probe.Header.Del("Content-Length")
	probe.Header.Del("Content-Type")
	probe.SetPathValue("id", certID)
	probe.SetPathValue("runId", runID)
	return probe
}

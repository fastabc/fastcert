package httpapi

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
	"github.com/fastabc/fastkit/httpx"
)

func (a *api) listAllOperations(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, fastcert.ErrValidation)
		return
	}
	offset, limit, err := parseCursorPage(query)
	if err != nil {
		writeError(w, err)
		return
	}

	certID := strings.TrimSpace(query.Get("cert_id"))
	certNameQ := strings.ToLower(strings.TrimSpace(query.Get("cert_name")))
	status := strings.ToLower(strings.TrimSpace(query.Get("status")))
	purpose := strings.TrimSpace(query.Get("purpose"))
	trigger := strings.ToLower(strings.TrimSpace(query.Get("trigger")))
	challenge := strings.ToLower(strings.TrimSpace(query.Get("challenge")))

	var reconcileFilter *bool
	if raw := strings.TrimSpace(query.Get("reconcile_required")); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			writeError(w, fastcert.ErrValidation)
			return
		}
		reconcileFilter = &b
	}
	var cleanupFilter *bool
	if raw := strings.TrimSpace(query.Get("has_dns_cleanup")); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			writeError(w, fastcert.ErrValidation)
			return
		}
		cleanupFilter = &b
	}

	ctx := r.Context()
	runs, err := a.cfg.Manager.ListOperations(ctx, certID)
	if err != nil {
		writeError(w, err)
		return
	}
	certs, err := a.cfg.Manager.ListCertificateRecords(ctx)
	if err != nil {
		writeError(w, err)
		return
	}
	certNames := make(map[string]string, len(certs))
	for _, c := range certs {
		certNames[c.ID] = certificateName(c)
	}

	matched := make([]presentation.Operation, 0, len(runs))
	for _, run := range runs {
		if status != "" && !strings.EqualFold(run.State, status) {
			continue
		}
		if purpose != "" && !strings.EqualFold(run.Purpose, purpose) {
			continue
		}
		if trigger != "" && !strings.EqualFold(run.Trigger, trigger) {
			continue
		}
		if challenge != "" && !strings.EqualFold(run.ChallengeType, challenge) {
			continue
		}
		if reconcileFilter != nil && run.ReconcileRequired != *reconcileFilter {
			continue
		}
		view := presentation.OperationRecordWithName(run, certNames[run.CertID])
		hasCleanup := view.DNSCleanup != nil && view.DNSCleanup.Pending > 0
		if cleanupFilter != nil && hasCleanup != *cleanupFilter {
			continue
		}
		if certNameQ != "" {
			if !strings.Contains(strings.ToLower(view.CertName), certNameQ) && !strings.Contains(strings.ToLower(view.CertID), certNameQ) {
				continue
			}
		}
		matched = append(matched, view)
	}

	_ = httpx.WriteJSON(w, http.StatusOK, offsetPage(matched, offset, limit))
}

func (a *api) getOperationByID(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	op, err := a.cfg.Manager.GetOperation(ctx, r.PathValue("operationId"))
	if err != nil {
		writeError(w, err)
		return
	}
	a.writeOperation(w, r, op)
}

func (a *api) writeOperation(w http.ResponseWriter, r *http.Request, op fastcert.Operation) {
	certName := ""
	rec, certErr := a.cfg.Manager.GetCertificateRecord(r.Context(), op.CertID)
	if certErr == nil {
		certName = certificateName(rec)
	} else if !errors.Is(certErr, fastcert.ErrNotFound) {
		writeError(w, certErr)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, presentation.OperationRecordWithName(op, certName))
}

func (a *api) listOperations(w http.ResponseWriter, r *http.Request) {
	runs, err := a.cfg.Manager.ListOperations(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	// Only the independently authorized run route may reveal which operation
	// is current when an outer router (rather than AuthHook) grants run access.
	// Never infer that identity from timestamps or list ordering.
	certID := r.PathValue("id")
	rec, certErr := a.cfg.Manager.GetCertificateRecord(r.Context(), certID)
	// History may outlive its deleted certificate. Only a confirmed absence
	// means there is no current operation; a failed read is not that proof.
	if certErr != nil && !errors.Is(certErr, fastcert.ErrNotFound) {
		writeError(w, certErr)
		return
	}
	certName := ""
	if certErr == nil {
		certName = certificateName(rec)
	}
	type operationView struct {
		presentation.Operation
		IsCurrentOperation bool `json:"is_current_operation"`
	}
	views := make([]operationView, 0, len(runs))
	for _, op := range runs {
		views = append(views, operationView{
			Operation: presentation.OperationRecordWithName(op, certName),
			IsCurrentOperation: certErr == nil && rec.ID == certID && op.CertID == certID &&
				rec.LastOperationID != "" && rec.LastOperationID == op.OperationID,
		})
	}
	_ = httpx.WriteJSON(w, http.StatusOK, views)
}

func (a *api) scopedOperation(r *http.Request) (fastcert.Operation, error) {
	op, err := a.cfg.Manager.GetOperation(r.Context(), r.PathValue("operationId"))
	if err == nil && op.CertID != r.PathValue("id") {
		return fastcert.Operation{}, fastcert.ErrNotFound
	}
	return op, err
}

func (a *api) getOperation(w http.ResponseWriter, r *http.Request) {
	op, err := a.scopedOperation(r)
	if err != nil {
		writeError(w, err)
		return
	}
	a.writeOperation(w, r, op)
}

func certificateName(rec fastcert.CertificateRecord) string {
	return displayName(rec.ID, rec.Name, rec.Domains, rec.IPs)
}

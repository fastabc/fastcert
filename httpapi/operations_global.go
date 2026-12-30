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
	"github.com/fastabc/fastkit/pagex"
)

func (a *api) listAllOperations(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, fastcert.ErrValidation)
		return
	}
	pageQ, err := pagex.ParseValues(query, pagex.Policy{
		Modes:        pagex.ModeCursor,
		DefaultLimit: 50,
		MaxLimit:     200,
	})
	if err != nil {
		writeError(w, fastcert.ErrValidation)
		return
	}
	cursorOffset, ok := parseOffsetCursor(pageQ.Cursor)
	if !ok {
		writeError(w, fastcert.ErrValidation)
		return
	}

	certID := strings.TrimSpace(query.Get("cert_id"))
	certNameQ := strings.ToLower(strings.TrimSpace(query.Get("cert_name")))
	status := strings.ToLower(strings.TrimSpace(query.Get("status")))
	kind := strings.ToLower(strings.TrimSpace(query.Get("kind")))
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
		if c.Name != "" {
			certNames[c.ID] = c.Name
		} else if len(c.Domains) > 0 {
			certNames[c.ID] = c.Domains[0]
		} else {
			certNames[c.ID] = c.ID
		}
	}

	matched := make([]presentation.Operation, 0, len(runs))
	for _, run := range runs {
		if status != "" && !strings.EqualFold(run.State, status) {
			continue
		}
		if kind != "" && !strings.EqualFold(run.Purpose, kind) && !strings.EqualFold(run.Trigger, kind) {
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

	total := len(matched)
	if cursorOffset >= total {
		page := pagex.NewPage([]presentation.Operation{})
		page.Total = total
		page.Limit = pageQ.Limit
		_ = httpx.WriteJSON(w, http.StatusOK, page)
		return
	}
	end := min(cursorOffset+pageQ.Limit, total)
	page := pagex.NewPage(matched[cursorOffset:end])
	page.Total = total
	page.Limit = pageQ.Limit
	if end < total {
		page.NextCursor = formatOffsetCursor(end)
	}
	_ = httpx.WriteJSON(w, http.StatusOK, page)
}

func (a *api) getOperationByID(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	op, err := a.cfg.Manager.GetOperation(ctx, r.PathValue("operationId"))
	if err != nil {
		writeError(w, err)
		return
	}
	certName := ""
	rec, certErr := a.cfg.Manager.GetCertificateRecord(ctx, op.CertID)
	if certErr == nil {
		if rec.Name != "" {
			certName = rec.Name
		} else if len(rec.Domains) > 0 {
			certName = rec.Domains[0]
		} else {
			certName = rec.ID
		}
	} else if !errors.Is(certErr, fastcert.ErrNotFound) {
		writeError(w, certErr)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, presentation.OperationRecordWithName(op, certName))
}

package httpapi

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
	"github.com/fastabc/fastkit/httpx"
)

func (a *api) batchCertificates(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action string   `json:"action"`
		IDs    []string `json:"ids"`
		Force  bool     `json:"force"`
	}
	if !decodeBody(w, r, &body, false) {
		return
	}
	action := strings.ToLower(strings.TrimSpace(body.Action))
	if !slices.Contains([]string{"renew", "enable", "disable", "delete"}, action) || len(body.IDs) == 0 || len(body.IDs) > 100 {
		writeError(w, fastcert.ErrValidation)
		return
	}
	method, permission, suffix := http.MethodPut, ActionCertificatesWrite, ""
	switch action {
	case "renew":
		method, permission, suffix = http.MethodPost, ActionCertificatesIssue, "/issue"
		if !a.authorize(w, r, ActionCertificatesIssue, false) {
			return
		}
	case "delete":
		method, permission = http.MethodDelete, ActionCertificatesDelete
		if !a.authorize(w, r, ActionCertificatesDelete, false) {
			return
		}
	}

	// Admit all requested objects before making any mutation. A coarse batch
	// grant does not override the host's per-certificate authorization.
	ids := make([]string, 0, len(body.IDs))
	seen := make(map[string]bool, len(body.IDs))
	for _, rawID := range body.IDs {
		id := strings.TrimSpace(rawID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if a.cfg.AuthHook != nil {
			probe := authorizationProbe(r, method, "/certificates/{id}"+suffix, "/certificates/"+id+suffix, "/certificates/"+url.PathEscape(id)+suffix, id)
			if !a.authorize(w, probe, permission, false) {
				return
			}
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		writeError(w, fastcert.ErrValidation)
		return
	}

	type batchItemResult struct {
		ID          string `json:"id"`
		OK          bool   `json:"ok"`
		OperationID string `json:"operation_id,omitempty"`
		Code        string `json:"code,omitempty"`
		Error       string `json:"error,omitempty"`
	}
	results := make([]batchItemResult, 0, len(ids))
	succeeded, failed := 0, 0
	for _, id := range ids {
		res := batchItemResult{ID: id}
		var opErr error
		switch action {
		case "renew":
			opID, err := a.cfg.Manager.IssueAsync(r.Context(), id, fastcert.IssueOptions{
				Force:   body.Force,
				Trigger: "api",
				Purpose: "renew",
			})
			res.OperationID = opID
			opErr = err
		case "enable", "disable":
			rec, err := a.cfg.Manager.GetCertificateRecord(r.Context(), id)
			if err != nil {
				opErr = err
			} else {
				rec.Enabled = action == "enable"
				_, opErr = a.cfg.Manager.UpdateCertificateIfVersion(r.Context(), rec, nil, rec.ConfigVersion)
			}
		case "delete":
			opErr = a.cfg.Manager.DeleteCertificate(r.Context(), id)
		}
		if opErr != nil {
			failed++
			_, code, msg, _ := classifyAPIError(opErr)
			res.Code = code
			res.Error = msg
			if res.Error == "" {
				res.Error = presentation.ErrorDetail(opErr)
			}
		} else {
			succeeded++
			res.OK = true
		}
		results = append(results, res)
	}
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"action":    action,
		"succeeded": succeeded,
		"failed":    failed,
		"results":   results,
	})
}

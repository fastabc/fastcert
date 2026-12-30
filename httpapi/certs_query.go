package httpapi

import (
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
	"github.com/fastabc/fastkit/httpx"
	"github.com/fastabc/fastkit/pagex"
)

func parseOffsetCursor(raw string) (int, bool) {
	if raw == "" {
		return 0, true
	}
	numStr, ok := strings.CutPrefix(raw, "c_")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(numStr)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func formatOffsetCursor(offset int) string {
	return "c_" + strconv.Itoa(offset)
}

func observeViewState(view presentation.Certificate, now time.Time) string {
	if !view.CurrentInfo.Present || view.CurrentInfo.NotAfter.IsZero() {
		return "missing"
	}
	if !view.CurrentInfo.NotBefore.IsZero() && view.CurrentInfo.NotBefore.After(now) {
		return "unobserved"
	}
	if !view.CurrentInfo.NotAfter.After(now) {
		return "expired"
	}
	if !view.CurrentInfo.Valid {
		return "error"
	}
	if view.RenewAt != nil && !view.RenewAt.After(now) {
		return "expiring"
	}
	return "valid"
}

func parseTagFilter(raw string) (key, val string, hasVal, ok bool) {
	if k, v, found := strings.Cut(raw, "="); found {
		return k, v, true, fastcert.ValidCertificateLabel(k, v)
	}
	if k, v, found := strings.Cut(raw, ":"); found {
		return k, v, true, fastcert.ValidCertificateLabel(k, v)
	}
	return raw, "", false, fastcert.ValidCertificateLabel(raw, "")
}

func (a *api) listCertificates(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, fastcert.ErrValidation)
		return
	}
	var labelKey, labelVal string
	if filters, ok := query["label"]; ok {
		var found bool
		labelKey, labelVal, found = strings.Cut(filters[0], ":")
		if !found {
			labelKey, labelVal, found = strings.Cut(filters[0], "=")
		}
		if len(filters) != 1 || !found || !fastcert.ValidCertificateLabel(labelKey, labelVal) {
			writeError(w, fastcert.ErrValidation)
			return
		}
	}
	type tagCond struct {
		key, val string
		hasVal   bool
	}
	var tags []tagCond
	for _, rawTag := range query["tag"] {
		k, v, hv, valid := parseTagFilter(rawTag)
		if !valid {
			writeError(w, fastcert.ErrValidation)
			return
		}
		tags = append(tags, tagCond{key: k, val: v, hasVal: hv})
	}
	var enabledFilter *bool
	if rawEnabled := strings.TrimSpace(query.Get("enabled")); rawEnabled != "" {
		b, err := strconv.ParseBool(rawEnabled)
		if err != nil {
			writeError(w, fastcert.ErrValidation)
			return
		}
		enabledFilter = &b
	}
	sortBy := strings.ToLower(strings.TrimSpace(query.Get("sort")))
	order := strings.ToLower(strings.TrimSpace(query.Get("order")))
	if sortBy != "" && !slices.Contains([]string{"id", "name", "expires_at", "updated_at", "status"}, sortBy) {
		writeError(w, fastcert.ErrValidation)
		return
	}
	if order != "" && order != "asc" && order != "desc" {
		writeError(w, fastcert.ErrValidation)
		return
	}
	_, hasLimit := query["limit"]
	_, hasCursor := query["cursor"]
	paginated := hasLimit || hasCursor
	var pageQ pagex.Query
	var cursorOffset int
	if paginated {
		pageQ, err = pagex.ParseValues(query, pagex.Policy{
			Modes:        pagex.ModeCursor,
			DefaultLimit: 50,
			MaxLimit:     200,
		})
		if err != nil {
			writeError(w, fastcert.ErrValidation)
			return
		}
		var ok bool
		cursorOffset, ok = parseOffsetCursor(pageQ.Cursor)
		if !ok {
			writeError(w, fastcert.ErrValidation)
			return
		}
	}

	q := strings.ToLower(strings.TrimSpace(query.Get("q")))
	statusFilter := strings.ToLower(strings.TrimSpace(query.Get("status")))
	obsFilter := strings.ToLower(strings.TrimSpace(query.Get("observation")))
	caFilter := strings.ToLower(strings.TrimSpace(query.Get("ca")))
	if caFilter == "letsencrypt-staging" {
		caFilter = fastcert.CALetsEncryptStaging
	}
	challengeFilter := strings.ToLower(strings.TrimSpace(query.Get("challenge")))
	dnsProviderFilter := strings.ToLower(strings.TrimSpace(query.Get("dns_provider")))
	dnsCredFilter := strings.TrimSpace(query.Get("dns_credential_id"))

	list, err := a.cfg.Manager.ListCertificateRecords(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	filteredRecs := list[:0]
	for _, rec := range list {
		if labelKey != "" {
			if v, present := rec.Labels[labelKey]; !present || v != labelVal {
				continue
			}
		}
		if len(tags) > 0 {
			tagOK := true
			for _, tc := range tags {
				v, present := rec.Labels[tc.key]
				if !present || (tc.hasVal && v != tc.val) {
					tagOK = false
					break
				}
			}
			if !tagOK {
				continue
			}
		}
		if enabledFilter != nil && rec.Enabled != *enabledFilter {
			continue
		}
		if caFilter != "" && strings.ToLower(rec.CA) != caFilter {
			continue
		}
		if challengeFilter != "" && strings.ToLower(rec.ChallengeType) != challengeFilter {
			continue
		}
		if dnsProviderFilter != "" && strings.ToLower(rec.DNSProvider) != dnsProviderFilter {
			continue
		}
		if dnsCredFilter != "" && rec.DNSCredentialID != dnsCredFilter {
			continue
		}
		if q != "" && !matchesCertQuery(rec, q) {
			continue
		}
		filteredRecs = append(filteredRecs, rec)
	}

	activities, err := a.cfg.Manager.LatestActivities(r.Context(), filteredRecs)
	if err != nil {
		writeError(w, err)
		return
	}
	now := time.Now().UTC()
	views := make([]presentation.Certificate, 0, len(filteredRecs))
	for i, rec := range filteredRecs {
		view := a.observedCertificate(r, rec, activities[i])
		obs := observeViewState(view, now)
		if obsFilter != "" && obs != obsFilter {
			continue
		}
		if statusFilter != "" && !matchesCertStatus(view, obs, statusFilter, now) {
			continue
		}
		views = append(views, view)
	}

	if sortBy != "" {
		desc := order == "desc"
		sortCertificateViews(views, sortBy, desc)
	}

	total := len(views)
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	if !paginated {
		_ = httpx.WriteJSON(w, http.StatusOK, views)
		return
	}
	if cursorOffset >= total {
		page := pagex.NewPage([]presentation.Certificate{})
		page.Total = total
		page.Limit = pageQ.Limit
		_ = httpx.WriteJSON(w, http.StatusOK, page)
		return
	}
	end := min(cursorOffset+pageQ.Limit, total)
	page := pagex.NewPage(views[cursorOffset:end])
	page.Total = total
	page.Limit = pageQ.Limit
	if end < total {
		page.NextCursor = formatOffsetCursor(end)
	}
	_ = httpx.WriteJSON(w, http.StatusOK, page)
}

func matchesCertQuery(rec fastcert.CertificateRecord, q string) bool {
	if strings.Contains(strings.ToLower(rec.ID), q) ||
		strings.Contains(strings.ToLower(rec.Name), q) ||
		strings.Contains(strings.ToLower(rec.CA), q) ||
		strings.Contains(strings.ToLower(rec.DNSProvider), q) ||
		strings.Contains(strings.ToLower(rec.CurrentInfo.IssuerDisplayName), q) {
		return true
	}
	for _, d := range rec.Domains {
		if strings.Contains(strings.ToLower(d), q) {
			return true
		}
	}
	for _, ip := range rec.IPs {
		if strings.Contains(strings.ToLower(ip), q) {
			return true
		}
	}
	for k, v := range rec.Labels {
		if strings.Contains(strings.ToLower(k+"="+v), q) || strings.Contains(strings.ToLower(k+":"+v), q) {
			return true
		}
	}
	return false
}

func matchesCertStatus(view presentation.Certificate, obs, filter string, now time.Time) bool {
	switch filter {
	case "disabled":
		return !view.Enabled
	case "issuing", "active_operation":
		return view.OperationActivity == fastcert.ActivityActive
	case "failed", "attention":
		return view.OperationActivity == fastcert.ActivityAttention
	case "expiring_soon":
		if !view.Enabled || !view.CurrentInfo.Present || view.CurrentInfo.NotAfter.IsZero() {
			return false
		}
		if obs == "expiring" {
			return true
		}
		rem := view.CurrentInfo.NotAfter.Sub(now)
		return rem > 0 && rem <= 30*24*time.Hour
	case "expiring_7d":
		if !view.Enabled || !view.CurrentInfo.Present || view.CurrentInfo.NotAfter.IsZero() {
			return false
		}
		rem := view.CurrentInfo.NotAfter.Sub(now)
		return rem > 0 && rem <= 7*24*time.Hour
	case "valid":
		return view.Enabled && obs == "valid"
	case "expired", "expiring", "missing":
		return view.Enabled && obs == filter
	default:
		return strings.EqualFold(view.Status, filter) || obs == filter
	}
}

func certDisplayName(c presentation.Certificate) string {
	if c.Name != "" {
		return strings.ToLower(c.Name)
	}
	if len(c.Domains) > 0 {
		return strings.ToLower(c.Domains[0])
	}
	if len(c.IPs) > 0 {
		return strings.ToLower(c.IPs[0])
	}
	return strings.ToLower(c.ID)
}

func sortCertificateViews(views []presentation.Certificate, sortBy string, desc bool) {
	sort.SliceStable(views, func(i, j int) bool {
		a, b := views[i], views[j]
		var cmp int
		switch sortBy {
		case "name":
			cmp = strings.Compare(certDisplayName(a), certDisplayName(b))
		case "expires_at":
			aHas, bHas := !a.CurrentInfo.NotAfter.IsZero(), !b.CurrentInfo.NotAfter.IsZero()
			switch {
			case aHas && bHas:
				cmp = a.CurrentInfo.NotAfter.Compare(b.CurrentInfo.NotAfter)
			case aHas != bHas:
				// Always keep missing expiry at the end when ascending.
				if aHas {
					cmp = -1
				} else {
					cmp = 1
				}
			}
		case "updated_at":
			cmp = a.UpdatedAt.Compare(b.UpdatedAt)
		case "status":
			cmp = strings.Compare(strings.ToLower(a.Status), strings.ToLower(b.Status))
		default:
			cmp = strings.Compare(a.ID, b.ID)
		}
		if cmp == 0 {
			cmp = strings.Compare(a.ID, b.ID)
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
}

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
	switch action {
	case "renew":
		if !a.authorize(w, r, ActionCertificatesIssue, false) {
			return
		}
	case "delete":
		if !a.authorize(w, r, ActionCertificatesDelete, false) {
			return
		}
	}

	type batchItemResult struct {
		ID          string `json:"id"`
		OK          bool   `json:"ok"`
		OperationID string `json:"operation_id,omitempty"`
		Code        string `json:"code,omitempty"`
		Error       string `json:"error,omitempty"`
	}
	results := make([]batchItemResult, 0, len(body.IDs))
	succeeded, failed := 0, 0
	seen := make(map[string]struct{}, len(body.IDs))
	for _, rawID := range body.IDs {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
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

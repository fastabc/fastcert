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
)

func observationState(info fastcert.CertInfo, renewAt, now time.Time) string {
	if !info.Present || info.NotAfter.IsZero() {
		return "missing"
	}
	if !info.NotBefore.IsZero() && info.NotBefore.After(now) {
		return "unobserved"
	}
	if !info.NotAfter.After(now) {
		return "expired"
	}
	if !info.Valid {
		return "error"
	}
	if !renewAt.IsZero() && !renewAt.After(now) {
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
	var offset, limit int
	if paginated {
		offset, limit, err = parseCursorPage(query)
		if err != nil {
			writeError(w, err)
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
		obs := observationState(rec.CurrentInfo, activities[i].RenewAt, now)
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
	_ = httpx.WriteJSON(w, http.StatusOK, offsetPage(views, offset, limit))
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

func displayName(id, name string, domains, ips []string) string {
	if name != "" {
		return name
	}
	if len(domains) != 0 {
		return domains[0]
	}
	if len(ips) != 0 {
		return ips[0]
	}
	return id
}

func certSortName(c presentation.Certificate) string {
	return strings.ToLower(displayName(c.ID, c.Name, c.Domains, c.IPs))
}

func sortCertificateViews(views []presentation.Certificate, sortBy string, desc bool) {
	sort.SliceStable(views, func(i, j int) bool {
		a, b := views[i], views[j]
		var cmp int
		switch sortBy {
		case "name":
			cmp = strings.Compare(certSortName(a), certSortName(b))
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

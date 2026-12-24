package webapi

import (
	"net/http"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/httpx"
)

func (a *api) listDNSProviders(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "dns.read", false) {
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, a.cfg.Manager.DNSProviders())
}

func (a *api) listDNSCredentials(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "dns.read", false) {
		return
	}
	list, err := a.cfg.Manager.ListDNSCredentials(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, list)
}

func (a *api) saveDNSCredential(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "dns.write", false) {
		return
	}
	var rec fastcert.DNSCredentialRecord
	if err := httpx.DecodeJSON(w, r, maxRequestBytes, &rec); err != nil {
		_ = httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	saved, err := a.cfg.Manager.SaveDNSCredential(r.Context(), rec)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, saved)
}

func (a *api) deleteDNSCredential(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "dns.delete", false) {
		return
	}
	if err := a.cfg.Manager.DeleteDNSCredential(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) getSettings(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "settings.read", false) {
		return
	}
	s, err := a.cfg.Manager.GetSettings(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, publicSettings(s, a.cfg.Manager.SupportedChallenges()))
}

func (a *api) updateSettings(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "settings.write", false) {
		return
	}
	var s settingsInput
	if err := httpx.DecodeJSON(w, r, maxRequestBytes, &s); err != nil {
		_ = httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	eab, err := s.DefaultEAB.replacement()
	if err != nil {
		writeError(w, err)
		return
	}
	if !a.allowEAB(w, r, "", "settings.eab.write", s.DefaultEAB) {
		return
	}
	saved, err := a.cfg.Manager.UpdateSettingsWithEAB(r.Context(), s.model(), eab)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, publicSettings(saved, a.cfg.Manager.SupportedChallenges()))
}

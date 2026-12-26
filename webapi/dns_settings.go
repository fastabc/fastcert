package webapi

import (
	"net/http"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
	"github.com/fastabc/fastkit/httpx"
)

func (a *api) listDNSProviders(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, ActionDNSRead, false) {
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, a.cfg.Manager.DNSProviders())
}

func (a *api) listDNSCredentials(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, ActionDNSRead, false) {
		return
	}
	list, err := a.cfg.Manager.ListDNSCredentials(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, list)
}

type dnsCredentialInput struct {
	ID       string             `json:"id,omitempty"`
	Name     string             `json:"name,omitempty"`
	Provider string             `json:"provider,omitempty"`
	Fields   map[string]*string `json:"fields,omitempty"`
}

func (d dnsCredentialInput) model() (fastcert.DNSCredentialRecord, error) {
	fields := make(map[string]string, len(d.Fields))
	for key, value := range d.Fields {
		if value == nil {
			return fastcert.DNSCredentialRecord{}, fastcert.ErrValidation
		}
		fields[key] = *value
	}
	return fastcert.DNSCredentialRecord{ID: d.ID, Name: d.Name, Provider: d.Provider, Fields: fields}, nil
}

func (a *api) createDNSCredential(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, ActionDNSWrite, false) {
		return
	}
	var body dnsCredentialInput
	if !decodeBody(w, r, &body, false) {
		return
	}
	rec, err := body.model()
	if err != nil {
		writeError(w, err)
		return
	}
	saved, err := a.cfg.Manager.CreateDNSCredential(r.Context(), rec)
	if err != nil {
		writeError(w, err)
		return
	}
	setETag(w, saved.Version)
	_ = httpx.WriteJSON(w, http.StatusCreated, saved)
}

func (a *api) updateDNSCredential(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, ActionDNSWrite, false) {
		return
	}
	version, ok := expectedVersion(w, r)
	if !ok {
		return
	}
	var body dnsCredentialInput
	if !decodeBody(w, r, &body, false) {
		return
	}
	id := r.PathValue("id")
	if body.ID != "" && body.ID != id {
		writeError(w, fastcert.ErrValidation)
		return
	}
	body.ID = id
	rec, err := body.model()
	if err != nil {
		writeError(w, err)
		return
	}
	saved, err := a.cfg.Manager.UpdateDNSCredential(r.Context(), rec, version)
	if err != nil {
		writeError(w, err)
		return
	}
	setETag(w, saved.Version)
	_ = httpx.WriteJSON(w, http.StatusOK, saved)
}

func (a *api) deleteDNSCredential(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, ActionDNSDelete, false) {
		return
	}
	version, ok := expectedVersion(w, r)
	if !ok {
		return
	}
	if err := a.cfg.Manager.DeleteDNSCredentialVersion(r.Context(), r.PathValue("id"), version); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) getSettings(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, ActionSettingsRead, false) {
		return
	}
	s, err := a.cfg.Manager.GetSettings(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	setETag(w, s.ConfigVersion)
	_ = httpx.WriteJSON(w, http.StatusOK, presentation.SettingsRecord(s, a.cfg.Manager.SupportedChallenges()))
}

func (a *api) updateSettings(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, ActionSettingsWrite, false) {
		return
	}
	version, ok := expectedVersion(w, r)
	if !ok {
		return
	}
	old, err := a.cfg.Manager.GetSettings(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	if old.ConfigVersion != version {
		writeError(w, fastcert.ErrPreconditionFailed)
		return
	}
	s := settingsInputFrom(old)
	if !decodeBody(w, r, &s, false) {
		return
	}
	eab, err := s.DefaultEAB.replacement()
	if err != nil {
		writeError(w, err)
		return
	}
	if !a.allowEAB(w, r, "", ActionSettingsEABWrite, s.DefaultEAB) {
		return
	}
	saved, err := a.cfg.Manager.UpdateSettingsConditional(r.Context(), s.model(), eab, version)
	if err != nil {
		writeError(w, err)
		return
	}
	setETag(w, saved.ConfigVersion)
	_ = httpx.WriteJSON(w, http.StatusOK, presentation.SettingsRecord(saved, a.cfg.Manager.SupportedChallenges()))
}

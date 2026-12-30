package httpapi

import (
	"net/http"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
	"github.com/fastabc/fastkit/httpx"
)

func (a *api) listDNSProviders(w http.ResponseWriter, r *http.Request) {
	_ = httpx.WriteJSON(w, http.StatusOK, a.cfg.Manager.DNSProviderDescriptors())
}

func (a *api) listDNSCredentials(w http.ResponseWriter, r *http.Request) {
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
	saved, err := a.cfg.Manager.UpdateDNSCredentialIfVersion(r.Context(), rec, version)
	if err != nil {
		writeError(w, err)
		return
	}
	setETag(w, saved.Version)
	_ = httpx.WriteJSON(w, http.StatusOK, saved)
}

func (a *api) deleteDNSCredential(w http.ResponseWriter, r *http.Request) {
	version, ok := expectedVersion(w, r)
	if !ok {
		return
	}
	if err := a.cfg.Manager.DeleteDNSCredentialIfVersion(r.Context(), r.PathValue("id"), version); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) testDNSCredential(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain,omitempty"`
	}
	if !decodeBody(w, r, &body, true) {
		return
	}
	res, err := a.cfg.Manager.TestDNSCredential(r.Context(), r.PathValue("id"), body.Domain)
	if err != nil {
		writeError(w, err)
		return
	}
	res.Message = presentation.Diagnostic(res.Message)
	_ = httpx.WriteJSON(w, http.StatusOK, res)
}

func (a *api) discoverDNSZone(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Provider       string   `json:"provider,omitempty"`
		CredentialID   string   `json:"credential_id,omitempty"`
		Domain         string   `json:"domain,omitempty"`
		Domains        []string `json:"domains,omitempty"`
		DNSCNAMETarget string   `json:"dns_cname_target,omitempty"`
	}
	if !decodeBody(w, r, &body, false) {
		return
	}
	domains := body.Domains
	if len(domains) == 0 && body.Domain != "" {
		domains = []string{body.Domain}
	}
	zones, err := a.cfg.Manager.DiscoverDNSZone(r.Context(), body.Provider, body.CredentialID, domains, body.DNSCNAMETarget)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]any{"zones": zones})
}

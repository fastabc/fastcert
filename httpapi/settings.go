package httpapi

import (
	"net/http"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
	"github.com/fastabc/fastkit/httpx"
)

func (a *api) getSettings(w http.ResponseWriter, r *http.Request) {
	s, err := a.cfg.Manager.GetSettings(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	setETag(w, s.ConfigVersion)
	_ = httpx.WriteJSON(w, http.StatusOK, presentation.SettingsRecord(s, a.cfg.Manager.SupportedChallenges()))
}

func (a *api) updateSettings(w http.ResponseWriter, r *http.Request) {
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

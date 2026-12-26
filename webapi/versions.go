package webapi

import (
	"net/http"
	"strconv"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
	"github.com/fastabc/fastkit/httpx"
)

func (a *api) listBundleVersions(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, ActionCertificatesRead, false) {
		return
	}
	id := r.PathValue("id")
	if _, err := a.cfg.Manager.Get(r.Context(), id); err != nil {
		writeError(w, err)
		return
	}
	versions, err := a.cfg.Manager.ListBundleVersions(r.Context(), id)
	if err != nil {
		writeError(w, err)
		return
	}
	views := make([]presentation.BundleVersion, 0, len(versions))
	for _, v := range versions {
		views = append(views, presentation.BundleVersionRecord(v))
	}
	_ = httpx.WriteJSON(w, http.StatusOK, views)
}

func (a *api) getBundleVersion(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, ActionCertificatesRead, false) {
		return
	}
	id := r.PathValue("id")
	gen, err := strconv.ParseUint(r.PathValue("generation"), 10, 64)
	if err != nil || gen == 0 {
		writeError(w, fastcert.ErrValidation)
		return
	}
	bundle, err := a.cfg.Manager.GetBundleVersion(r.Context(), id, gen)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, presentation.PublicBundle(bundle))
}

func (a *api) rollbackBundleVersion(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, ActionCertificatesRollback, false) {
		return
	}
	version, ok := expectedVersion(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	gen, err := strconv.ParseUint(r.PathValue("generation"), 10, 64)
	if err != nil || gen == 0 {
		writeError(w, fastcert.ErrValidation)
		return
	}
	updated, err := a.cfg.Manager.RollbackBundleVersion(r.Context(), id, gen, fastcert.RollbackOptions{
		Actor:                 a.actor(r),
		ExpectedConfigVersion: version,
	})
	if err != nil {
		writeError(w, err)
		return
	}
	setETag(w, updated.ConfigVersion)
	_ = httpx.WriteJSON(w, http.StatusOK, a.certificateView(r, updated))
}

package webapi

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/fastabc/fastkit/httpx"
)

func (a *api) listRuns(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.runs", false) {
		return
	}
	runs, err := a.cfg.Manager.ListRuns(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, runs)
}

func (a *api) streamEvents(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.runs", false) {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ch, unsub := a.cfg.Manager.Broker().Subscribe(r.PathValue("id"), r.PathValue("runId"))
	defer unsub()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			data, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Event, data)
			flusher.Flush()
		}
	}
}

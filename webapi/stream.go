package webapi

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/httpx"
	"github.com/fastabc/fastkit/httpx/sse"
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
	views := make([]operationView, 0, len(runs))
	for _, r := range runs {
		views = append(views, publicOperation(r))
	}
	_ = httpx.WriteJSON(w, http.StatusOK, views)
}

func (a *api) scopedRun(r *http.Request) (fastcert.Operation, error) {
	op, err := a.cfg.Manager.GetRun(r.Context(), r.PathValue("runId"))
	if err == nil && op.CertID != r.PathValue("id") {
		return fastcert.Operation{}, fastcert.ErrNotFound
	}
	return op, err
}

func (a *api) getRun(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.runs", false) {
		return
	}
	op, err := a.scopedRun(r)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, publicOperation(op))
}

func terminal(state string) bool {
	switch state {
	case fastcert.StateAdopted, fastcert.StateDeployFailed, fastcert.StateIssueFailed, fastcert.StateSuperseded, fastcert.StateUnknown:
		return true
	}
	return false
}

func (a *api) streamEvents(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.runs", false) {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	// Subscribe before the snapshot to close the race between accepting a run and opening SSE.
	ch, unsub := a.cfg.Manager.Broker().Subscribe(r.PathValue("id"), r.PathValue("runId"))
	defer unsub()
	op, err := a.scopedRun(r)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	write := func(ev fastcert.RunEvent) bool {
		data, err := json.Marshal(ev)
		if err != nil {
			return false
		}
		if err = sse.WriteJSON(w, "", ev.Event, data); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	snapshot := func(op fastcert.Operation) {
		write(fastcert.RunEvent{Event: op.State, State: op.State, RunID: op.OperationID, CertID: op.CertID, Stage: op.Stage, Message: op.ErrorDetail, Timestamp: op.UpdatedAt})
	}
	consume := func(ev fastcert.RunEvent) bool {
		if !terminal(ev.State) {
			return write(ev)
		}
		// A broker notification is not proof of a committed outcome (e.g. an old
		// replay after reset). Use the scoped, durable ledger for the terminal event.
		latest, err := a.scopedRun(r)
		if err == nil && terminal(latest.State) {
			snapshot(latest)
		}
		return false
	}
	// Replay the bounded local history even for completed runs.
	for {
		select {
		case ev, ok := <-ch:
			if !ok || !consume(ev) {
				return
			}
		default:
			goto live
		}
	}
live:
	if terminal(op.State) {
		snapshot(op)
		return
	}
	// A broker may drop a frame for a slow subscriber or another node may own the run.
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok || !consume(ev) {
				return
			}
		case <-ticker.C:
			op, err = a.scopedRun(r)
			if err != nil {
				return
			}
			if terminal(op.State) {
				snapshot(op)
				return
			}
		}
	}
}

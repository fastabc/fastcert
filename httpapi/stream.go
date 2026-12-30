package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
	"github.com/fastabc/fastkit/httpx"
	"github.com/fastabc/fastkit/httpx/sse"
)

func (a *api) listOperations(w http.ResponseWriter, r *http.Request) {
	runs, err := a.cfg.Manager.ListOperations(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	// Only the independently authorized run route may reveal which operation
	// is current when an outer router (rather than AuthHook) grants run access.
	// Never infer that identity from timestamps or list ordering.
	certID := r.PathValue("id")
	rec, certErr := a.cfg.Manager.GetCertificateRecord(r.Context(), certID)
	// History may outlive its deleted certificate. Only a confirmed absence
	// means there is no current operation; a failed read is not that proof.
	if certErr != nil && !errors.Is(certErr, fastcert.ErrNotFound) {
		writeError(w, certErr)
		return
	}
	certName := ""
	if certErr == nil {
		if rec.Name != "" {
			certName = rec.Name
		} else if len(rec.Domains) > 0 {
			certName = rec.Domains[0]
		} else {
			certName = rec.ID
		}
	}
	type operationView struct {
		presentation.Operation
		IsCurrentOperation bool `json:"is_current_operation"`
	}
	views := make([]operationView, 0, len(runs))
	for _, op := range runs {
		views = append(views, operationView{
			Operation: presentation.OperationRecordWithName(op, certName),
			IsCurrentOperation: certErr == nil && rec.ID == certID && op.CertID == certID &&
				rec.LastOperationID != "" && rec.LastOperationID == op.OperationID,
		})
	}
	_ = httpx.WriteJSON(w, http.StatusOK, views)
}

func (a *api) scopedOperation(r *http.Request) (fastcert.Operation, error) {
	op, err := a.cfg.Manager.GetOperation(r.Context(), r.PathValue("operationId"))
	if err == nil && op.CertID != r.PathValue("id") {
		return fastcert.Operation{}, fastcert.ErrNotFound
	}
	return op, err
}

func (a *api) getOperation(w http.ResponseWriter, r *http.Request) {
	op, err := a.scopedOperation(r)
	if err != nil {
		writeError(w, err)
		return
	}
	certName := ""
	if rec, certErr := a.cfg.Manager.GetCertificateRecord(r.Context(), op.CertID); certErr == nil {
		if rec.Name != "" {
			certName = rec.Name
		} else if len(rec.Domains) > 0 {
			certName = rec.Domains[0]
		} else {
			certName = rec.ID
		}
	}
	_ = httpx.WriteJSON(w, http.StatusOK, presentation.OperationRecordWithName(op, certName))
}

func terminal(state string) bool {
	switch state {
	case fastcert.StateAdopted, fastcert.StateDeployFailed, fastcert.StateIssueFailed, fastcert.StateSuperseded, fastcert.StateUnknown:
		return true
	}
	return false
}

func (a *api) streamEvents(w http.ResponseWriter, r *http.Request) {
	// net/http also matches HEAD to this GET route. Return the same scoped
	// metadata without opening a subscription or waiting for the run to finish.
	if r.Method == http.MethodHead {
		if _, err := a.scopedOperation(r); err != nil {
			writeError(w, err)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return
	}
	// Subscribe before the snapshot to close the race between accepting a run and opening SSE.
	ch, unsub := a.cfg.Manager.Broker().Subscribe(r.PathValue("id"), r.PathValue("operationId"))
	defer unsub()
	op, err := a.scopedOperation(r)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	rc := http.NewResponseController(w)
	// Flush commits the 200 and supports the standard middleware Unwrap chain.
	if err := rc.Flush(); err != nil {
		if errors.Is(err, http.ErrNotSupported) {
			w.Header().Del("Content-Type")
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		}
		return
	}
	var lastState, lastStage string
	write := func(ev fastcert.OperationEvent, errorCode string) bool {
		if a.cfg.AuthHook != nil && a.cfg.AuthHook(r, ActionCertificatesOperations) != nil {
			return false
		}
		ev.Message = presentation.Diagnostic(ev.Message)
		data, err := json.Marshal(struct {
			fastcert.OperationEvent
			ErrorCode string `json:"error_code,omitempty"`
		}{ev, errorCode})
		if err != nil {
			return false
		}
		if err = sse.WriteJSON(w, "", ev.Event, data); err != nil {
			return false
		}
		if err := rc.Flush(); err != nil {
			return false
		}
		lastState, lastStage = ev.State, ev.Stage
		return true
	}
	// Local broker messages retain their full sequence. A remote replica has
	// no local history, so emit changed durable phases (not an event log).
	snapshot := func(op fastcert.Operation) bool {
		if !terminal(op.State) && lastState == op.State && lastStage == op.Stage {
			return true
		}
		message := presentation.Diagnostic(op.ErrorDetail)
		if message == "" {
			message = op.ErrorCode
		}
		if message == "" {
			message = op.State
		}
		return write(fastcert.OperationEvent{Event: op.State, State: op.State, OperationID: op.OperationID, CertID: op.CertID, Stage: op.Stage, Message: message, Timestamp: op.UpdatedAt}, op.ErrorCode)
	}
	consume := func(ev fastcert.OperationEvent) bool {
		if !terminal(ev.State) {
			return write(ev, "")
		}
		// A broker notification is not proof of a committed outcome (e.g. an old
		// replay after reset). Use the scoped, durable ledger for the terminal event.
		latest, err := a.scopedOperation(r)
		if err != nil {
			return false
		}
		if terminal(latest.State) {
			snapshot(latest)
			return false
		}
		// A delayed terminal frame may predate a newer dispatch. Ignore it.
		return true
	}
	// Replay the bounded local history even for completed runs.
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				ch = nil
				goto live
			}
			if !consume(ev) {
				return
			}
		default:
			goto live
		}
	}
live:
	// Initial status can be stale if the replay raced with a new dispatch.
	op, err = a.scopedOperation(r)
	if err != nil {
		return
	}
	if !snapshot(op) || terminal(op.State) || ch == nil {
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
			if !ok {
				if latest, err := a.scopedOperation(r); err == nil && terminal(latest.State) {
					snapshot(latest)
				}
				return
			}
			if !consume(ev) {
				return
			}
		case <-ticker.C:
			if a.cfg.AuthHook != nil && a.cfg.AuthHook(r, ActionCertificatesOperations) != nil {
				return
			}
			op, err = a.scopedOperation(r)
			if err != nil {
				return
			}
			if !snapshot(op) || terminal(op.State) {
				return
			}
		}
	}
}

func (a *api) streamControlEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return
	}
	ch, unsub := a.cfg.Manager.Broker().SubscribeEvents()
	defer unsub()
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	rc := http.NewResponseController(w)
	if err := rc.Flush(); err != nil {
		if errors.Is(err, http.ErrNotSupported) {
			w.Header().Del("Content-Type")
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		}
		return
	}
	readyData, err := json.Marshal(fastcert.ControlEvent{
		Kind:      "cert.connected",
		Resource:  "cert",
		Timestamp: time.Now().UTC(),
	})
	if err != nil || sse.WriteJSON(w, "", "cert.connected", readyData) != nil || rc.Flush() != nil {
		return
	}
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if a.cfg.AuthHook != nil && a.cfg.AuthHook(r, ActionCertificatesList) != nil {
				return
			}
			if ev.Kind == "cert.operation.updated" && !a.canDiscloseOperation(r, ev.CertID, ev.OperationID) {
				ev.OperationID = ""
				ev.State = ""
			}
			data, err := json.Marshal(ev)
			if err != nil {
				return
			}
			if err := sse.WriteJSON(w, "", ev.Kind, data); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		case <-heartbeat.C:
			if a.cfg.AuthHook != nil && a.cfg.AuthHook(r, ActionCertificatesList) != nil {
				return
			}
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
	}
}

package httpapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestAsyncAcceptanceAndScopedTerminal(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	m, err := fastcert.New(fastcert.WithDeployHook(func(ctx context.Context, req fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
		close(entered)
		select {
		case <-ctx.Done():
			return fastcert.DeployReceipt{}, ctx.Err()
		case <-release:
			return fastcert.DeployReceipt{}, fmt.Errorf("test stopped")
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{ID: "leaf", CA: fastcert.CASelfSigned, Domains: []string{"offline.example"}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m, AuthHook: func(r *http.Request, action string) error {
		for _, grant := range strings.Split(r.Header.Get("Test-Permission"), ",") {
			if grant == action {
				return nil
			}
		}
		return fastcert.ErrForbidden
	}})
	req := func(method, path, action, body string) *httptest.ResponseRecorder {
		return request(h, method, path, body, "", "Test-Permission", action)
	}
	if req("POST", "/certificates/leaf/issue", "certificates.write", "").Code != 403 {
		t.Fatal("edit is not issue")
	}
	w := req("POST", "/certificates/leaf/issue", "certificates.issue", "")
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	var a struct {
		ID string `json:"operation_id"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("run did not start")
	}
	path := "/certificates/leaf/operations/" + a.ID
	if w.Header().Get("Location") != "./operations/"+a.ID {
		t.Fatal("missing scoped operation location")
	}
	detail := req("GET", path, "certificates.runs", "")
	var body map[string]any
	if detail.Code != 200 || json.Unmarshal(detail.Body.Bytes(), &body) != nil || body["operation_id"] != a.ID {
		t.Fatal("operation identity must survive the issue/read boundary")
	}
	if req("GET", "/certificates/other/operations/"+a.ID+"/events", "certificates.runs", "").Code != 404 {
		t.Fatal("run must belong to certificate")
	}
	// Issue-only permission accepts new operations but does not disclose
	// pre-existing run identity in a conflict. Outer-router hosts get the same
	// coarse result when no object-specific AuthHook is configured.
	denied := req("POST", "/certificates/leaf/issue", "certificates.issue", "")
	outer := httptest.NewRecorder()
	httpapi.NewHandler(httpapi.Config{Manager: m}).ServeHTTP(outer, httptest.NewRequest(http.MethodPost, "/certificates/leaf/issue", nil))
	for _, w := range []*httptest.ResponseRecorder{denied, outer} {
		var body map[string]any
		if w.Code != 409 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["operation_id"] != nil || body["state"] != nil || w.Header().Get("Location") != "" {
			t.Fatal("conflict must expose no ungranted run metadata")
		}
	}
	if conflict := req("POST", "/certificates/leaf/issue", "certificates.issue,certificates.runs", ""); conflict.Code != 409 || !strings.Contains(conflict.Body.String(), a.ID) || conflict.Header().Get("Location") != "./operations/"+a.ID {
		t.Fatal("authorized run read must preserve conflict navigation")
	}
	if req("POST", "/certificates/leaf/cancel", "certificates.cancel", `{"operation_id":"`+a.ID+`"}`).Code != 200 {
		t.Fatal("cancel failed")
	}
	waitOperation(t, m, a.ID, fastcert.StateDeployFailed)
	w = req("GET", path+"/events", "certificates.runs", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "event: deploy_failed") ||
		!strings.Contains(w.Body.String(), `"operation_id":"`+a.ID+`"`) {
		t.Fatal("terminal event must replay with the accepted operation ID")
	}
}

func TestCancellationAfterDeployReceiptEndsSSEWithDurableFailure(t *testing.T) {
	var m *fastcert.Manager
	var err error
	m, err = fastcert.New(fastcert.WithDeployHook(func(_ context.Context, req fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
		if !m.Broker().Cancel(req.CertID, req.OperationID) {
			return fastcert.DeployReceipt{}, fmt.Errorf("expected active flight")
		}
		// A successful receipt is not adoption: cancellation can interrupt the
		// final ledger transaction. Preserve the candidate for another attempt.
		return fastcert.DeployReceipt{OperationID: req.OperationID, Generation: req.Generation, SHA256Fingerprint: req.Bundle.Info.SHA256Fingerprint}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := m.Shutdown(context.WithoutCancel(t.Context())); err != nil {
			t.Error(err)
		}
	}()
	_, err = m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{ID: "leaf", Domains: []string{"fixture.example"}, CA: fastcert.CASelfSigned, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	operationID := issueAccepted(t, h, "leaf")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, "GET", "/certificates/leaf/operations/"+operationID+"/events", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "event: deploy_failed") || strings.Contains(w.Body.String(), "event: adopted") {
		t.Fatal("stream did not report durable deploy failure", w.Body.String())
	}
	op, err := m.GetOperation(t.Context(), operationID)
	if err != nil || op.State != fastcert.StateDeployFailed || op.Candidate == nil {
		t.Fatal("no persisted failed candidate", err)
	}
}

// On a different replica there is no local broker history. The first snapshot
// and subsequent committed phase changes must be visible without a terminal event.
func TestRemoteDurableSSEProgress(t *testing.T) {
	store := memory.New()
	reader, err := fastcert.New(fastcert.WithStore(store))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(httpapi.NewHandler(httpapi.Config{Manager: reader}))
	defer srv.Close()
	set := func(state, stage string) {
		t.Helper()
		putObject(t, store, fastcert.CollOperations, "remote-run", fastcert.Operation{OperationID: "remote-run", CertID: "remote-cert", State: state, Stage: stage, UpdatedAt: time.Now()})
	}
	set(fastcert.StateAccepted, "accepted")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/certificates/remote-cert/operations/remote-run/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	scan := bufio.NewScanner(resp.Body)
	readPhase := func(state, stage string) {
		t.Helper()
		for scan.Scan() {
			raw, ok := strings.CutPrefix(scan.Text(), "data: ")
			if !ok {
				continue
			}
			var e fastcert.OperationEvent
			if err := json.Unmarshal([]byte(raw), &e); err != nil {
				t.Fatal(err)
			}
			if e.OperationID != "remote-run" || e.CertID != "remote-cert" || e.State != state || e.Stage != stage {
				t.Fatalf("unexpected remote phase %s/%s", e.State, e.Stage)
			}
			return
		}
		t.Fatalf("missing phase %s/%s: %v", state, stage, scan.Err())
	}
	readPhase(fastcert.StateAccepted, "accepted")
	set(fastcert.StateIssuing, "dns_present")
	readPhase(fastcert.StateIssuing, "dns_present")
	set(fastcert.StateIssueFailed, "validation")
	readPhase(fastcert.StateIssueFailed, "validation")
	for scan.Scan() {
		if strings.HasPrefix(scan.Text(), "data:") {
			t.Fatal("duplicate terminal phase")
		}
	}
	if err := scan.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestOperationShowsCleanupSummaryWithoutRecordMaterial(t *testing.T) {
	store := memory.New()
	m, err := fastcert.New(fastcert.WithStore(store))
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	due := time.Date(2026, 12, 24, 13, 45, 0, 0, time.UTC)
	rec := fastcert.Operation{OperationID: "cleanup", CertID: "leaf", State: fastcert.StateAdopted, ReconcileRequired: true,
		DNSRecords: []fastcert.PendingDNSRecord{
			{CleanupStatus: "cleanup_pending", CleanupMode: "manual", CleanupAttempts: 4, CleanupClaim: "safe-fixture-hidden-claim", Value: "safe-fixture-hidden-txt", CleanupError: "safe-fixture-hidden-error", Metadata: map[string]string{"id": "safe-fixture-hidden-id"}},
			{CleanupStatus: "pending", CleanupMode: "exact", CleanupNextAt: due, Provider: "safe-fixture-hidden-provider", CredentialID: "safe-fixture-hidden-credentials"},
			{CleanupStatus: "pending", CleanupMode: "process"},
			{CleanupStatus: "cleaned", CleanupMode: "manual", CleanupAttempts: 8},
		}}
	putObject(t, store, fastcert.CollOperations, rec.OperationID, rec)
	for _, path := range []string{"/certificates/leaf/operations", "/certificates/leaf/operations/cleanup"} {
		w := request(h, "GET", path, "", "")
		if w.Code != 200 || strings.Contains(w.Body.String(), "safe-fixture-hidden") {
			t.Fatal("unsafe or unreadable run summary", w.Code)
		}
		data := w.Body.Bytes()
		if path == "/certificates/leaf/operations" {
			var items []json.RawMessage
			if err := json.Unmarshal(data, &items); err != nil || len(items) != 1 {
				t.Fatal("invalid history")
			}
			data = items[0]
		}
		var summary struct {
			State             string `json:"state"`
			ReconcileRequired bool   `json:"reconcile_required"`
			Cleanup           struct {
				Pending  int       `json:"pending"`
				Manual   int       `json:"manual_required"`
				Exact    int       `json:"exact"`
				Process  int       `json:"process_only"`
				Attempts int       `json:"max_attempts"`
				Retry    time.Time `json:"next_retry_at"`
			} `json:"dns_cleanup"`
		}
		if err := json.Unmarshal(data, &summary); err != nil {
			t.Fatal(err)
		}
		c := summary.Cleanup
		if summary.State != fastcert.StateAdopted || !summary.ReconcileRequired || c.Pending != 3 || c.Manual != 1 || c.Exact != 1 || c.Process != 1 || c.Attempts != 4 || !c.Retry.Equal(due) {
			t.Fatal("incorrect cleanup or issuance state", summary)
		}
	}
}

// A host middleware may expose Unwrap instead of implementing every optional HTTP interface.
type unwrapWriter struct{ http.ResponseWriter }

func (w unwrapWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func TestEventStreamTransportLifecycle(t *testing.T) {
	store := memory.New()
	m, err := fastcert.New(fastcert.WithStore(store))
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	put := func(state string) {
		t.Helper()
		putObject(t, store, fastcert.CollOperations, "run", fastcert.Operation{OperationID: "run", CertID: "cert", State: state})
	}
	path := "/certificates/cert/operations/run/events"
	t.Run("host middleware", func(t *testing.T) {
		put(fastcert.StateAdopted)
		w := httptest.NewRecorder()
		h.ServeHTTP(unwrapWriter{w}, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != 200 || !w.Flushed || !strings.Contains(w.Body.String(), "event: adopted") {
			t.Fatalf("wrapped stream: %d %q", w.Code, w.Body.String())
		}
	})
	put(fastcert.StateIssuing)
	t.Run("HEAD of active operation does not subscribe", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodHead, path, nil))
		if ctx.Err() != nil || w.Code != 200 || w.Body.Len() != 0 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/event-stream") {
			t.Fatalf("HEAD: err=%v status=%d body=%q", ctx.Err(), w.Code, w.Body.String())
		}
		if miss := request(h, http.MethodHead, "/certificates/other/operations/run/events", "", ""); miss.Code != 404 {
			t.Fatalf("unscoped HEAD = %d", miss.Code)
		}
	})
	t.Run("closed broker does not poll forever", func(t *testing.T) {
		if err := m.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil))
		if ctx.Err() != nil || w.Code != 200 || !strings.Contains(w.Body.String(), "event: issuing") {
			t.Fatalf("closed reader: err=%v status=%d body=%q", ctx.Err(), w.Code, w.Body.String())
		}
	})
}

type certificateReadFailure struct{ objstore.Store }

func (s certificateReadFailure) Get(ctx context.Context, key objstore.Key) (objstore.Object, error) {
	if key.Kind == fastcert.CollCerts {
		return objstore.Object{}, errors.New("fixture ledger unavailable")
	}
	return s.Store.Get(ctx, key)
}

func TestOperationHistoryDistinguishesMissingCertificateFromReadFailure(t *testing.T) {
	// Deleting a certificate keeps its historic audit trail. A missing parent
	// and a temporarily unreadable parent must not produce the same answer.
	store := memory.New()
	putObject(t, store, fastcert.CollOperations, "old", fastcert.Operation{OperationID: "old", CertID: "cert", State: fastcert.StateAdopted})
	for _, tc := range []struct {
		name  string
		store objstore.Store
		want  int
	}{
		{"removed", store, http.StatusOK}, {"read unavailable", certificateReadFailure{store}, http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := fastcert.New(fastcert.WithStore(tc.store))
			if err != nil {
				t.Fatal(err)
			}
			defer m.Shutdown(context.Background())
			w := request(httpapi.NewHandler(httpapi.Config{Manager: m}), http.MethodGet, "/certificates/cert/operations", "", "")
			if w.Code != tc.want {
				t.Fatalf("unexpected %d: %s", w.Code, w.Body.String())
			}
			if tc.want == http.StatusOK {
				var runs []struct {
					ID      string `json:"operation_id"`
					Current *bool  `json:"is_current_operation"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &runs); err != nil || len(runs) != 1 || runs[0].ID != "old" || runs[0].Current == nil || *runs[0].Current {
					t.Fatalf("historical rows: %v, %s", err, w.Body.String())
				}
			}
		})
	}
}

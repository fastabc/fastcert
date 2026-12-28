package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
)

func TestWebAPILifecycleAndStepUp(t *testing.T) {
	mgr, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{
		Manager: mgr,
		StepUpHook: func(r *http.Request, _ string) error {
			if r.Header.Get("X-Step-Up") != "ok" {
				return fastcert.ErrForbidden
			}
			return nil
		},
	})

	body := `{"id":"api-cert","domains":["api.example.test"],"ca":"selfsigned","enabled":true}`
	req := httptest.NewRequest(http.MethodPost, "/certificates", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/certificates/api-cert/issue", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("issue expected 202, got %d: %s", rec.Code, rec.Body.String())
	}

	var accepted struct {
		ID string `json:"operation_id"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&accepted); err != nil || accepted.ID == "" {
		t.Fatalf("operation id missing: %v", err)
	}
	waitRun(t, mgr, accepted.ID, fastcert.StateAdopted)

	// Bundle must never expose private key.
	req = httptest.NewRequest(http.MethodGet, "/certificates/api-cert/bundle", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bundle expected 200, got %d", rec.Code)
	}
	var bundle fastcert.CertificateBundle
	if err := json.Unmarshal(rec.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if len(bundle.KeyPEM) != 0 {
		t.Fatal("bundle endpoint must not include private key")
	}

	// Export key requires step-up header.
	req = httptest.NewRequest(http.MethodPost, "/certificates/api-cert/export-key", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("export-key without step-up expected 403, got %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/certificates/api-cert/export-key", nil)
	req.Header.Set("X-Step-Up", "ok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatalf("export-key with step-up failed: %d %s", rec.Code, rec.Body.String())
	}

	// Verify SSE stream replays buffered events without premature cancel flake.
	runs, err := mgr.ListOperations(context.Background(), "api-cert")
	if err != nil || len(runs) == 0 {
		t.Fatalf("expected recorded run, err=%v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sseReq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/certificates/api-cert/operations/"+runs[0].OperationID+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	tmp := make([]byte, 512)
	for !strings.Contains(buf.String(), "event: adopted") {
		n, rerr := resp.Body.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if rerr != nil && !strings.Contains(buf.String(), "event: adopted") {
			t.Fatalf("SSE read ended before adopted event (%v): %q", rerr, buf.String())
		}
	}
	cancel()
}

func TestPrivateKeyRequiresStepUp(t *testing.T) {
	m, _ := fastcert.New(fastcert.WithDeployHook(func(_ context.Context, req fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
		if req.CertID == "failed" {
			return fastcert.DeployReceipt{}, fastcert.ErrConflict
		}
		return fastcert.DeployReceipt{OperationID: req.OperationID, Generation: req.Generation, SHA256Fingerprint: req.Bundle.Info.SHA256Fingerprint}, nil
	}))
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	for _, id := range []string{"issued", "failed"} {
		if _, err := m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{
			ID: id, CA: fastcert.CASelfSigned, Domains: []string{id + ".example.test"}, Enabled: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/certificates/issued/issue", http.StatusAccepted},
		{"/certificates/issued/export-key", http.StatusForbidden},
		{"/certificates/failed/issue", http.StatusAccepted},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.path, nil))
		if tc.status == http.StatusAccepted {
			var a struct {
				ID string `json:"operation_id"`
			}
			if err := json.NewDecoder(bytes.NewReader(rec.Body.Bytes())).Decode(&a); err != nil {
				t.Fatal(err)
			}
			state := fastcert.StateAdopted
			if strings.HasPrefix(tc.path, "/certificates/failed/") {
				state = fastcert.StateDeployFailed
			}
			waitRun(t, m, a.ID, state)
		}
		if rec.Code != tc.status || strings.Contains(rec.Body.String(), "PRIVATE KEY") || strings.Contains(rec.Body.String(), `"key_pem"`) {
			t.Errorf("%s: expected %d without private keys, got %d", tc.path, tc.status, rec.Code)
		}
	}
}

func waitRun(t *testing.T, m *fastcert.Manager, id, state string) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		op, err := m.GetOperation(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if op.State == state {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("operation did not reach %s", state)
}

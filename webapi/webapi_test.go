package webapi_test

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
	"github.com/fastabc/fastcert/webapi"
)

func TestWebAPILifecycleAndStepUp(t *testing.T) {
	mgr, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	h := webapi.NewHandler(webapi.Config{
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
	if rec.Code != http.StatusOK {
		t.Fatalf("issue expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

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
	runs, err := mgr.ListRuns(context.Background(), "api-cert")
	if err != nil || len(runs) == 0 {
		t.Fatalf("expected recorded run, err=%v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sseReq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/certificates/api-cert/runs/"+runs[0].OperationID+"/events", nil)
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
		if rerr != nil {
			t.Fatalf("SSE read ended before adopted event (%v): %q", rerr, buf.String())
		}
	}
	cancel()
}

package webapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/webapi"
)

func TestWriteOnlyEAB(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	h := webapi.NewHandler(webapi.Config{Manager: m})
	call := func(method, path, body string, status int) string {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		res := w.Body.String()
		if strings.Contains(res, "fixture-one") || strings.Contains(res, "fixture-two") || strings.Contains(res, "hmac_key") {
			t.Fatal("write-only field in response")
		}
		return res
	}
	for _, settings := range []bool{false, true} {
		path, create, key, spec, status := "/certificates/item", "/certificates", "eab", `"id":"item","domains":["acme.example"]`, 201
		if settings {
			path = "/settings"
			create = path
			key = "default_eab"
			spec = `"default_email":"cert@example.test"`
			status = 200
		}
		build := func(edit string) string {
			if edit == "" {
				return "{" + spec + "}"
			}
			return "{" + spec + ",\"" + key + "\":" + edit + "}"
		}
		read := func() fastcert.EABConfig {
			if settings {
				s, err := m.GetSettings(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				return s.DefaultEAB
			}
			r, err := m.Get(t.Context(), "item")
			if err != nil {
				t.Fatal(err)
			}
			return r.EAB
		}
		method := "POST"
		if settings {
			method = "PUT"
		}
		call(method, create, build(`{"action":"replace","kid":"test","hmac_key":"fixture-one"}`), status)
		res := call("GET", path, "", 200)
		if !strings.Contains(res, `"configured":true`) {
			t.Fatal("missing configured marker")
		}
		if !settings {
			call("GET", "/certificates", "", 200)
		}
		call("PUT", path, build(""), 200)
		call("PUT", path, build(`{"action":"keep"}`), 200)
		call("PUT", path, build(`{"action":"replace","kid":"test"}`), 400)
		call("PUT", path, build(`{"action":"replace","kid":"test","hmac_key":"********"}`), 400)
		call("PUT", path, build(`{"action":"clear","hmac_key":"fixture-two"}`), 400)
		if read().HMACKey != "fixture-one" {
			t.Fatal("credential lost")
		}
		call("PUT", path, build(`{"action":"replace","kid":"rotated","hmac_key":"fixture-two"}`), 200)
		if v := read(); v.KID != "rotated" || v.HMACKey != "fixture-two" {
			t.Fatal("rotation not stored")
		}
		call("PUT", path, build(`{"action":"clear"}`), 200)
		if read() != (fastcert.EABConfig{}) {
			t.Fatal("credential not cleared")
		}
	}
}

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
	_, err = m.Configure(t.Context(), fastcert.CertificateRecord{ID: "leaf", CA: fastcert.CASelfSigned, Domains: []string{"offline.example"}})
	if err != nil {
		t.Fatal(err)
	}
	h := webapi.NewHandler(webapi.Config{Manager: m, AuthHook: func(r *http.Request, action string) error {
		if r.Header.Get("Test-Permission") != action {
			return fastcert.ErrForbidden
		}
		return nil
	}})
	req := func(method, path, action, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Test-Permission", action)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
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
	path := "/certificates/leaf/runs/" + a.ID
	if w.Header().Get("Location") != "./runs/"+a.ID {
		t.Fatal("missing scoped operation location")
	}
	if req("GET", path, "certificates.runs", "").Code != 200 {
		t.Fatal("operation not durable")
	}
	if req("GET", "/certificates/other/runs/"+a.ID+"/events", "certificates.runs", "").Code != 404 {
		t.Fatal("run must belong to certificate")
	}
	if conflict := req("POST", "/certificates/leaf/issue", "certificates.issue", ""); conflict.Code != 409 || !strings.Contains(conflict.Body.String(), a.ID) || conflict.Header().Get("Location") != "./runs/"+a.ID {
		t.Fatal("concurrent issuance must conflict")
	}
	if req("POST", "/certificates/leaf/cancel", "certificates.cancel", `{"run_id":"`+a.ID+`"}`).Code != 200 {
		t.Fatal("cancel failed")
	}
	waitRun(t, m, a.ID, fastcert.StateDeployFailed)
	w = req("GET", path+"/events", "certificates.runs", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "event: deploy_failed") {
		t.Fatal("terminal not replayed")
	}
}

func TestEABMutationHasIndependentAuthority(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	allow := false
	audited := 0
	h := webapi.NewHandler(webapi.Config{Manager: m, AuthHook: func(_ *http.Request, action string) error {
		if action == "settings.eab.write" && !allow {
			return fastcert.ErrForbidden
		}
		return nil
	}, AuditHook: func(_ context.Context, event fastcert.AuditEvent) error {
		audited++
		if event.Action != "settings.eab.write" || event.Metadata["change"] != "replace" || len(event.Metadata) != 1 {
			t.Fatalf("unexpected audit metadata")
		}
		return fmt.Errorf("audit unavailable")
	}})
	request := func(body string) int {
		r := httptest.NewRequest("PUT", "/settings", strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if request(`{"default_email":"a@b.test"}`) != 200 {
		t.Fatal("normal fields need no secret capability")
	}
	payload := `{"default_eab":{"action":"replace","kid":"offline","hmac_key":"fixture-secret"}}`
	if request(payload) != 403 || audited != 0 {
		t.Fatal("base write cannot rotate EAB")
	}
	allow = true
	if request(payload) != 403 || audited != 1 {
		t.Fatal("audit failure must stop rotation")
	}
	res, err := m.GetSettings(t.Context())
	if err != nil || res.DefaultEAB.HMACKey != "" {
		t.Fatal("unauthorized credential persisted", err)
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
	_, err = m.Configure(t.Context(), fastcert.CertificateRecord{ID: "leaf", Domains: []string{"fixture.example"}, CA: fastcert.CASelfSigned})
	if err != nil {
		t.Fatal(err)
	}
	h := webapi.NewHandler(webapi.Config{Manager: m})
	r := httptest.NewRequest("POST", "/certificates/leaf/issue", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusAccepted {
		t.Fatal(w.Code, w.Body.String())
	}
	var accepted struct {
		ID string `json:"operation_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &accepted); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	r = httptest.NewRequestWithContext(ctx, "GET", "/certificates/leaf/runs/"+accepted.ID+"/events", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "event: deploy_failed") || strings.Contains(w.Body.String(), "event: adopted") {
		t.Fatal("stream did not report durable deploy failure", w.Body.String())
	}
	op, err := m.GetRun(t.Context(), accepted.ID)
	if err != nil || op.State != fastcert.StateDeployFailed || op.Candidate == nil {
		t.Fatal("no persisted failed candidate", err)
	}
}

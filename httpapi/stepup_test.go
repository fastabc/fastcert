package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
)

func TestPrivateKeyExportRequiresStepUp(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Shutdown(context.Background())
	if _, err := m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{ID: "leaf", CA: fastcert.CASelfSigned, Domains: []string{"leaf.example.test"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Issue(t.Context(), "leaf", fastcert.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	accept := func(r *http.Request, _ string) error {
		if r.Header.Get("X-Step-Up") != "ok" {
			return fastcert.ErrForbidden
		}
		return nil
	}
	for _, tc := range []struct {
		name   string
		hook   func(*http.Request, string) error
		status int
	}{
		// Without a configured StepUpHook, export is never possible.
		{"no step-up hook", nil, http.StatusForbidden},
		{"accepted proof", accept, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := httpapi.NewHandler(httpapi.Config{Manager: m, StepUpHook: tc.hook})
			w := request(h, http.MethodPost, "/certificates/leaf/export-key", "", "", "X-Step-Up", "ok")
			if w.Code != tc.status || strings.Contains(w.Body.String(), "PRIVATE KEY") != (tc.status == http.StatusOK) {
				t.Fatalf("export-key: %d %s", w.Code, w.Body.String())
			}
			bundle := request(h, http.MethodGet, "/certificates/leaf/bundle", "", "")
			var b fastcert.CertificateBundle
			if bundle.Code != http.StatusOK || json.Unmarshal(bundle.Body.Bytes(), &b) != nil || len(b.KeyPEM) != 0 || strings.Contains(bundle.Body.String(), "PRIVATE KEY") {
				t.Fatalf("bundle must not include private key: %d", bundle.Code)
			}
		})
	}
}

func TestStepUpChallengeIsNotOrdinaryDenial(t *testing.T) {
	m, _ := fastcert.New()
	h := httpapi.NewHandler(httpapi.Config{Manager: m, AuthHook: func(r *http.Request, _ string) error {
		if r.Header.Get("Test-Deny") == "yes" {
			return fastcert.ErrForbidden
		}
		return nil
	}, StepUpHook: func(r *http.Request, _ string) error {
		switch r.Header.Get("Test-Proof") {
		case "":
			return httpapi.ErrStepUpRequired
		case "totp":
			return httpapi.ErrStepUpTOTPRequired
		default:
			return fastcert.ErrForbidden
		}
	}})
	for _, tc := range []struct {
		deny, proof string
		wantCode    string
	}{
		{"", "", `"code":"STEP_UP_REQUIRED"`},
		{"", "totp", `"code":"STEP_UP_TOTP_REQUIRED"`},
		{"yes", "", `"code":"FORBIDDEN"`},
		{"", "wrong", `"code":"FORBIDDEN"`},
	} {
		r := httptest.NewRequest("POST", "/certificates/fixture/export-key", nil)
		r.Header.Set("Test-Deny", tc.deny)
		r.Header.Set("Test-Proof", tc.proof)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("expected 403, got %d %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), tc.wantCode) {
			t.Fatalf("expected %s, got %s", tc.wantCode, w.Body.String())
		}
		if tc.wantCode == `"code":"FORBIDDEN"` && strings.Contains(w.Body.String(), "STEP_UP_") {
			t.Fatalf("ordinary denial leaked step-up challenge: %s", w.Body.String())
		}
		if strings.Contains(tc.wantCode, "STEP_UP_") {
			if !strings.Contains(w.Body.String(), `"action":"certificates.export_key"`) || !strings.Contains(w.Body.String(), `"target_id":"fixture"`) {
				t.Fatalf("step-up challenge missing structured details: %s", w.Body.String())
			}
		}
	}
}

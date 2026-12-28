package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
)

func TestBundleVersionsEndpointsAndUnifiedAudit(t *testing.T) {
	ctx := t.Context()
	var events []fastcert.AuditEvent
	m, err := fastcert.New(fastcert.WithAuditHook(func(_ context.Context, ev fastcert.AuditEvent) error {
		events = append(events, ev)
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID: "ver-cert", Domains: []string{"ver.example.test"}, CA: fastcert.CASelfSigned, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Issue(ctx, "ver-cert", fastcert.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Issue(ctx, "ver-cert", fastcert.IssueOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{
		Manager:   m,
		ActorFunc: func(*http.Request) string { return "operator-1" },
		StepUpHook: func(r *http.Request, _ string) error {
			if r.Header.Get("X-Step-Up") == "ok" {
				return nil
			}
			return httpapi.ErrStepUpRequired
		},
		AuthHook: func(r *http.Request, action string) error {
			if r.Header.Get("Deny") == action {
				return fastcert.ErrForbidden
			}
			return nil
		},
	})

	// 1. Export key emits exactly ONE audit event through Manager ("certificate.export_key").
	events = nil
	req := httptest.NewRequest(http.MethodPost, "/certificates/ver-cert/export-key", nil)
	req.Header.Set("X-Step-Up", "ok")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("export-key: %d %s", w.Code, w.Body.String())
	}
	if len(events) != 1 || events[0].Action != "certificate.export_key" || events[0].Actor != "operator-1" {
		t.Fatalf("expected single unified export_key audit event, got %+v", events)
	}

	// 2. List versions returns descending generations without private material.
	w = request(h, http.MethodGet, "/certificates/ver-cert/versions", "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("list versions: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "PRIVATE KEY") {
		t.Fatal("versions list exposed private key")
	}
	var versions []struct {
		Generation uint64 `json:"generation"`
		Current    bool   `json:"current"`
		Info       struct {
			SHA256Fingerprint string `json:"sha256_fingerprint"`
		} `json:"info"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &versions); err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 || versions[0].Generation != 2 || !versions[0].Current || versions[1].Generation != 1 || versions[1].Current {
		t.Fatalf("unexpected versions list: %+v", versions)
	}
	gen1FP := versions[1].Info.SHA256Fingerprint

	// 3. Get archived generation bundle returns public chain only.
	w = request(h, http.MethodGet, "/certificates/ver-cert/versions/1/bundle", "", "")
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "PRIVATE KEY") || strings.Contains(w.Body.String(), `"key_pem"`) {
		t.Fatalf("get version bundle: %d %s", w.Code, w.Body.String())
	}
	var pubBundle struct {
		Generation uint64 `json:"generation"`
		Info       struct {
			SHA256Fingerprint string `json:"sha256_fingerprint"`
		} `json:"info"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pubBundle); err != nil || pubBundle.Generation != 1 || pubBundle.Info.SHA256Fingerprint != gen1FP {
		t.Fatalf("unexpected public version bundle: %+v err=%v", pubBundle, err)
	}

	// 4. Rollback requires certificates.rollback action and valid If-Match ETag.
	rec, err := m.GetCertificateRecord(ctx, "ver-cert")
	if err != nil {
		t.Fatal(err)
	}
	// Missing If-Match -> 428.
	if w := request(h, http.MethodPost, "/certificates/ver-cert/versions/1/rollback", "", ""); w.Code != http.StatusPreconditionRequired {
		t.Fatalf("expected 428 without If-Match, got %d", w.Code)
	}
	// Stale If-Match -> 412.
	if w := request(h, http.MethodPost, "/certificates/ver-cert/versions/1/rollback", "", `"stale"`); w.Code != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 with stale If-Match, got %d", w.Code)
	}
	// Denied permission -> 403.
	denyReq := httptest.NewRequest(http.MethodPost, "/certificates/ver-cert/versions/1/rollback", nil)
	denyReq.Header.Set("If-Match", `"`+rec.ConfigVersion+`"`)
	denyReq.Header.Set("Deny", httpapi.ActionCertificatesRollback)
	denyW := httptest.NewRecorder()
	h.ServeHTTP(denyW, denyReq)
	if denyW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when certificates.rollback denied, got %d", denyW.Code)
	}

	// Valid rollback -> 200, monotonic generation 3 with gen1 fingerprint.
	w = request(h, http.MethodPost, "/certificates/ver-cert/versions/1/rollback", "", `"`+rec.ConfigVersion+`"`)
	if w.Code != http.StatusOK {
		t.Fatalf("rollback failed: %d %s", w.Code, w.Body.String())
	}
	var rolled struct {
		CurrentGeneration uint64 `json:"current_generation"`
		CurrentInfo       struct {
			SHA256Fingerprint string `json:"sha256_fingerprint"`
		} `json:"current_info"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rolled); err != nil {
		t.Fatal(err)
	}
	if rolled.CurrentGeneration != 3 || rolled.CurrentInfo.SHA256Fingerprint != gen1FP {
		t.Fatalf("unexpected rollback response: %+v want fp=%s", rolled, gen1FP)
	}
	if w.Header().Get("ETag") == "" {
		t.Fatal("expected ETag header after rollback")
	}

	// 5. AllActions exposes a fresh copy containing certificates.rollback.
	actions := httpapi.AllActions()
	if !slices.Contains(actions, httpapi.ActionCertificatesRollback) || !slices.Contains(actions, httpapi.ActionSettingsEABWrite) {
		t.Fatalf("AllActions missing expected actions: %v", actions)
	}
	actions[0] = "mutated"
	if httpapi.AllActions()[0] == "mutated" {
		t.Fatal("AllActions returned aliased slice")
	}
}

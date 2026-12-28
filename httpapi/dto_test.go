package httpapi_test

import (
	"bufio"
	"context"
	"encoding/json"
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

func TestWriteOnlyEAB(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	call := func(method, path, body string, status int) string {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if method == "PUT" {
			var version string
			if path == "/settings" {
				settings, err := m.GetSettings(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				version = settings.ConfigVersion
			} else {
				rec, err := m.GetCertificateRecord(t.Context(), "item")
				if err != nil {
					t.Fatal(err)
				}
				version = rec.ConfigVersion
			}
			r.Header.Set("If-Match", `"`+version+`"`)
		}
		h.ServeHTTP(w, r)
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
			r, err := m.GetCertificateRecord(t.Context(), "item")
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
	path := "/certificates/leaf/operations/" + a.ID
	if req("GET", "/certificates/leaf/runs/"+a.ID, "certificates.runs", "").Code != http.StatusNotFound {
		t.Fatal("obsolete HTTP route must not be registered")
	}
	if w.Header().Get("Location") != "./operations/"+a.ID {
		t.Fatal("missing scoped operation location")
	}
	detail := req("GET", path, "certificates.runs", "")
	var body map[string]any
	if detail.Code != 200 || json.Unmarshal(detail.Body.Bytes(), &body) != nil || body["operation_id"] != a.ID || body["run_id"] != nil {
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
	if req("POST", "/certificates/leaf/cancel", "certificates.cancel", `{"run_id":"`+a.ID+`"}`).Code != 400 {
		t.Fatal("legacy run_id field must be rejected")
	}
	if req("POST", "/certificates/leaf/cancel", "certificates.cancel", `{"operation_id":"`+a.ID+`"}`).Code != 200 {
		t.Fatal("cancel failed")
	}
	waitRun(t, m, a.ID, fastcert.StateDeployFailed)
	w = req("GET", path+"/events", "certificates.runs", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "event: deploy_failed") ||
		!strings.Contains(w.Body.String(), `"operation_id":"`+a.ID+`"`) || strings.Contains(w.Body.String(), `"run_id"`) {
		t.Fatal("terminal event must replay with the accepted operation ID")
	}
}

func TestCertificateCreationScopesEABGrantToRequestedID(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Shutdown(context.Background())
	h := httpapi.NewHandler(httpapi.Config{Manager: m, AuthHook: func(r *http.Request, action string) error {
		switch action {
		case httpapi.ActionCertificatesWrite:
			return nil // Permission to create ordinary certificates on the collection.
		case httpapi.ActionCertificatesEABWrite:
			if r.PathValue("id") == "permitted" {
				return nil
			}
		}
		return fastcert.ErrForbidden
	}})
	for _, tc := range []struct {
		id     string
		status int
	}{{"permitted", http.StatusCreated}, {"other", http.StatusForbidden}} {
		payload := fmt.Sprintf(`{"id":%q,"domains":["acme.example"],"eab":{"action":"replace","kid":"fixture","hmac_key":"fixture-hmac"}}`, tc.id)
		if w := request(h, http.MethodPost, "/certificates", payload, ""); w.Code != tc.status {
			t.Fatalf("create %s: got %d want %d", tc.id, w.Code, tc.status)
		}
	}
}

func TestEABMutationHasIndependentAuthority(t *testing.T) {
	allow := false
	audited := 0
	m, err := fastcert.New(fastcert.WithAuditHook(func(_ context.Context, event fastcert.AuditEvent) error {
		audited++
		if event.Action != httpapi.ActionSettingsEABWrite || event.Metadata["change"] != "replace" || len(event.Metadata) != 1 {
			t.Fatalf("unexpected audit metadata: %+v", event)
		}
		return fmt.Errorf("audit unavailable")
	}))
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m, AuthHook: func(_ *http.Request, action string) error {
		if action == httpapi.ActionSettingsEABWrite && !allow {
			return fastcert.ErrForbidden
		}
		return nil
	}})
	request := func(body string) int {
		r := httptest.NewRequest("PUT", "/settings", strings.NewReader(body))
		current, err := m.GetSettings(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("If-Match", `"`+current.ConfigVersion+`"`)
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
	_, err = m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{ID: "leaf", Domains: []string{"fixture.example"}, CA: fastcert.CASelfSigned, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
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
	r = httptest.NewRequestWithContext(ctx, "GET", "/certificates/leaf/operations/"+accepted.ID+"/events", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "event: deploy_failed") || strings.Contains(w.Body.String(), "event: adopted") {
		t.Fatal("stream did not report durable deploy failure", w.Body.String())
	}
	op, err := m.GetOperation(t.Context(), accepted.ID)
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
		raw, err := json.Marshal(fastcert.Operation{OperationID: "remote-run", CertID: "remote-cert", State: state, Stage: stage, UpdatedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Put(t.Context(), objstore.Object{Key: objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollOperations, Name: "remote-run"}, Data: raw}); err != nil {
			t.Fatal(err)
		}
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
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(t.Context(), objstore.Object{Key: objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollOperations, Name: rec.OperationID}, Data: raw}); err != nil {
		t.Fatal(err)
	}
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

func TestPreflightNamedRecordUsesIndependentReadRoute(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Shutdown(context.Background())
	if _, err := m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{ID: "fixture", Domains: []string{"fixture.example"}, CA: fastcert.CASelfSigned, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	var reads int
	handler := httpapi.NewHandler(httpapi.Config{Manager: m, AuthHook: func(r *http.Request, action string) error {
		switch action {
		case "certificates.preflight":
			return nil
		case "certificates.eab.write":
			if r.PathValue("id") == "fixture" && r.Header.Get("Test-EAB") == "1" {
				return nil
			}
			return fastcert.ErrForbidden
		case "certificates.read":
			reads++
			id := r.PathValue("id")
			if r.Header.Get("Test-Read") != "1" || r.Method != http.MethodGet || r.Pattern != "GET /certificates/{id}" ||
				r.URL.Path != "/certificates/"+id || r.RequestURI != "/cert-api/certificates/"+id+"?tenant=fixture" || r.Body != http.NoBody || r.ContentLength != 0 {
				return fastcert.ErrForbidden
			}
			return nil
		default:
			return fastcert.ErrForbidden
		}
	}})
	call := func(h http.Handler, id string, allow bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/cert-api/certificates/preflight?tenant=fixture", strings.NewReader(`{"id":"`+id+`","domains":["fixture.example"],"ca":"selfsigned","enabled":true}`))
		if allow {
			req.Header.Set("Test-Read", "1")
		}
		w := httptest.NewRecorder()
		http.StripPrefix("/cert-api", h).ServeHTTP(w, req)
		return w
	}
	for _, id := range []string{"fixture", "missing"} {
		if w := call(handler, id, false); w.Code != 403 {
			t.Fatalf("independent read denied for %s: %d", id, w.Code)
		}
	}
	if w := call(handler, "fixture", true); w.Code != 200 {
		t.Fatalf("exact scoped read preflight: %d %s", w.Code, w.Body)
	}
	if reads != 3 {
		t.Fatalf("read checks: %d", reads)
	}
	for _, allowed := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodPost, "/cert-api/certificates/preflight?tenant=fixture", strings.NewReader(`{"id":"fixture","domains":["fixture.example"],"ca":"selfsigned","enabled":true,"eab":{"action":"replace","kid":"fixture","hmac_key":"local-only"}}`))
		req.Header.Set("Test-Read", "1")
		expected := http.StatusForbidden
		if allowed {
			req.Header.Set("Test-EAB", "1")
			expected = http.StatusOK
		}
		w := httptest.NewRecorder()
		http.StripPrefix("/cert-api", handler).ServeHTTP(w, req)
		if w.Code != expected {
			t.Fatalf("separate EAB scope check: got %d want %d", w.Code, expected)
		}
	}
	// Existing outer-router deployment can grant the entire preflight route.
	if w := call(httpapi.NewHandler(httpapi.Config{Manager: m}), "fixture", false); w.Code != 200 {
		t.Fatalf("outer route preflight: %d", w.Code)
	}
}

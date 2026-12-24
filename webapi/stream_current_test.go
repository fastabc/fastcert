package webapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/webapi"
)

// With outer authorization, certificate metadata cannot imply a run grant.
// A separately admitted history route identifies the current operation by
// exact identity, not by which row happens to sort first.
func TestOuterAuthorizedCurrentOperation(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Shutdown(context.Background())
	ctx := t.Context()
	const certID = "outer-current"
	if _, err := m.Configure(ctx, fastcert.CertificateRecord{ID: certID, Domains: []string{"outer.example"}, CA: fastcert.CASelfSigned, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	first, err := m.Issue(ctx, certID, fastcert.IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.Issue(ctx, certID, fastcert.IssueOptions{Force: true})
	if err != nil {
		t.Fatal(err)
	}
	handler := webapi.NewHandler(webapi.Config{Manager: m})
	outer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/runs") && r.Header.Get("X-Local-Run-Grant") != "1" {
			http.Error(w, "not authorized", http.StatusForbidden)
			return
		}
		handler.ServeHTTP(w, r)
	})
	call := func(path string, grant bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if grant {
			req.Header.Set("X-Local-Run-Grant", "1")
		}
		w := httptest.NewRecorder()
		outer.ServeHTTP(w, req)
		return w
	}
	const path = "/certificates/" + certID
	w := call(path, false)
	var cert map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &cert) != nil {
		t.Fatalf("certificate: %d %s", w.Code, w.Body)
	}
	for _, field := range []string{"last_run_id", "last_run_state", "last_error"} {
		if _, ok := cert[field]; ok {
			t.Fatalf("coarse DTO exposed %s", field)
		}
	}
	if w := call(path+"/runs", false); w.Code != 403 {
		t.Fatalf("without independent grant HTTP %d", w.Code)
	}
	w = call(path+"/runs", true)
	var runs []struct {
		ID      string `json:"operation_id"`
		Current bool   `json:"is_current_operation"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &runs) != nil || len(runs) != 2 {
		t.Fatalf("authorized runs: %d %s", w.Code, w.Body)
	}
	markers := map[string]bool{}
	for _, run := range runs {
		markers[run.ID] = run.Current
	}
	if markers[first.OperationID] || !markers[second.OperationID] {
		t.Fatalf("current marker: %+v", markers)
	}
}

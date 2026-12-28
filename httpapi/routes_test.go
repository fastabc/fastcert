package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
)

func TestRoutesAreTheEnforcedRegistry(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	var seen, step string
	h := httpapi.NewHandler(httpapi.Config{Manager: m, AuthHook: func(r *http.Request, action string) error {
		seen = action
		if action == httpapi.ActionCertificatesExportKey {
			return nil
		}
		return fastcert.ErrForbidden
	}, StepUpHook: func(r *http.Request, action string) error { step = action; return fastcert.ErrForbidden }})
	ops, patterns := map[string]bool{}, map[string]bool{}
	actions := httpapi.AllActions()
	for _, rt := range httpapi.Routes() {
		if rt.OperationID == "" || ops[rt.OperationID] || patterns[rt.Method+" "+rt.Path] || !slices.Contains(actions, rt.Action) {
			t.Fatalf("invalid descriptor: %+v", rt)
		}
		ops[rt.OperationID], patterns[rt.Method+" "+rt.Path] = true, true
		path := strings.NewReplacer("{id}", "cert-a", "{operationId}", "run-a", "{generation}", "1").Replace(rt.Path)
		seen, step = "", ""
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(rt.Method, path, nil))
		if w.Code != http.StatusForbidden || seen != rt.Action || rt.RequiresStepUp != (step == rt.Action) {
			t.Errorf("%s: unexpected status=%d action=%s stepUp=%s", rt.OperationID, w.Code, seen, step)
		}
	}
	changed := httpapi.Routes()
	changed[0].Path = "modified"
	if httpapi.Routes()[0].Path == changed[0].Path {
		t.Error("Routes exposes mutable registry")
	}
	// AllActions exposes a fresh copy containing the rollback and EAB actions.
	if !slices.Contains(actions, httpapi.ActionCertificatesRollback) || !slices.Contains(actions, httpapi.ActionSettingsEABWrite) {
		t.Fatalf("AllActions missing expected actions: %v", actions)
	}
	actions[0] = "mutated"
	if httpapi.AllActions()[0] == "mutated" {
		t.Fatal("AllActions returned aliased slice")
	}
}

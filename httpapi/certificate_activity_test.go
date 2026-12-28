package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

// Two managers share durable state but not event brokers. The first generation
// stays adopted/usable while the independent second operation changes state.
func TestRenewalListSeparatesServingAndScopedOperation(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	entered := make(chan struct{}, 1)
	finish := make(chan struct{})
	unblock := func() {
		select {
		case <-finish:
		default:
			close(finish)
		}
	}
	defer unblock()
	var deploys atomic.Int32
	writer, err := fastcert.New(fastcert.WithStore(s), fastcert.WithDeployHook(func(ctx context.Context, r fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
		if deploys.Add(1) == 2 {
			entered <- struct{}{}
			select {
			case <-finish:
				return fastcert.DeployReceipt{}, fmt.Errorf("test deployment refused")
			case <-ctx.Done():
				return fastcert.DeployReceipt{}, ctx.Err()
			}
		}
		return fastcert.DeployReceipt{OperationID: r.OperationID, Generation: r.Generation, SHA256Fingerprint: r.Bundle.Info.SHA256Fingerprint}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := fastcert.New(fastcert.WithStore(s))
	if err != nil {
		t.Fatal(err)
	}
	const id = "renewing"
	if _, err = writer.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: id, Domains: []string{"renewing.test"}, Enabled: true, CA: fastcert.CASelfSigned}); err != nil {
		t.Fatal(err)
	}
	op, err := writer.Issue(ctx, id, fastcert.IssueOptions{})
	if err != nil || op.State != fastcert.StateAdopted {
		t.Fatal("initial issuance", err)
	}
	var allow bool
	h := httpapi.NewHandler(httpapi.Config{Manager: reader, AuthHook: func(r *http.Request, action string) error {
		if action == "certificates.runs" && (!allow || r.Method != "GET" || r.Pattern != "GET /certificates/{id}/operations/{operationId}" || r.URL.Path != "/certificates/"+id+"/operations/"+r.PathValue("operationId") || r.PathValue("id") != id) {
			return fastcert.ErrForbidden
		}
		return nil
	}})
	check := func(generation float64, activity, state, run string) {
		t.Helper()
		for _, detailed := range []bool{false, true} {
			allow = detailed
			for _, path := range []string{"/certificates", "/certificates/" + id} {
				w := request(h, "GET", path, "", "")
				if w.Code != 200 {
					t.Fatalf("%s: %d", path, w.Code)
				}
				var row map[string]any
				if path == "/certificates" {
					var rows []map[string]any
					if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 1 {
						t.Fatal("decode list", err)
					}
					row = rows[0]
				} else if err := json.Unmarshal(w.Body.Bytes(), &row); err != nil {
					t.Fatal(err)
				}
				if row["current_generation"] != generation || row["status"] != "adopted" || row["operation_activity"] != activity {
					t.Fatalf("generation/status/activity: %v %v %v", row["current_generation"], row["status"], row["operation_activity"])
				}
				if detailed {
					if row["last_operation_state"] != state || row["last_operation_id"] != run {
						t.Fatal("wrong detailed operation", row["last_operation_state"])
					}
				} else if row["last_operation_state"] != nil || row["last_operation_id"] != nil || row["last_error"] != nil {
					t.Fatal("restricted detail leak")
				}
			}
		}
	}
	check(1, "idle", "adopted", op.OperationID)
	unprobed := request(httpapi.NewHandler(httpapi.Config{Manager: reader}), "GET", "/certificates/"+id, "", "")
	var coarse map[string]any
	if e := json.Unmarshal(unprobed.Body.Bytes(), &coarse); e != nil || coarse["operation_activity"] != "idle" || coarse["last_operation_id"] != nil || coarse["last_operation_state"] != nil {
		t.Fatal("unprobed host leaked run detail", e)
	}
	run, err := writer.IssueAsync(ctx, id, fastcert.IssueOptions{Force: true})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("deployment not entered")
	}
	check(1, "active", "deploying", run)
	unblock()
	waitRun(t, writer, run, fastcert.StateDeployFailed)
	check(1, "attention", "deploy_failed", run)
	next, err := writer.Issue(ctx, id, fastcert.IssueOptions{Force: true})
	if err != nil {
		t.Fatal(err)
	}
	check(2, "idle", "adopted", next.OperationID)
}

type countingLedger struct {
	objstore.Store
	gets, lists int
}

func (s *countingLedger) Get(ctx context.Context, key objstore.Key) (objstore.Object, error) {
	s.gets++
	return s.Store.Get(ctx, key)
}

func (s *countingLedger) List(ctx context.Context, r objstore.Range) ([]objstore.Object, error) {
	s.lists++
	return s.Store.List(ctx, r)
}

func TestBoundedLatestOperationLookup(t *testing.T) {
	ctx := t.Context()
	store := memory.New()
	const count = 202
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("c%03d", i)
		run := "r" + id
		rec, err := json.Marshal(fastcert.CertificateRecord{ID: id, ConfigVersion: "fixture", IssuanceVersion: "fixture", Enabled: true, Domains: []string{id + ".test"}, LastOperationID: run, Status: "adopted"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.Put(ctx, objstore.Object{Key: objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollCerts, Name: id}, Data: rec}); err != nil {
			t.Fatal(err)
		}
		if i == count-1 {
			continue
		} // absent operation
		certID := id
		if i == count-2 {
			certID = "different"
		} // record valid, owner does not match
		op, err := json.Marshal(fastcert.Operation{CertID: certID, OperationID: run, State: fastcert.StateAdopted})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.Put(ctx, objstore.Object{Key: objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollOperations, Name: run}, Data: op}); err != nil {
			t.Fatal(err)
		}
	}
	counted := &countingLedger{Store: store}
	m, err := fastcert.New(fastcert.WithStore(counted))
	if err != nil {
		t.Fatal(err)
	}
	w := request(httpapi.NewHandler(httpapi.Config{Manager: m}), "GET", "/certificates", "", "")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var rows []map[string]any
	if err = json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != count {
		t.Fatal("list", err)
	}
	for i, row := range rows {
		if row["id"] != fmt.Sprintf("c%03d", i) {
			t.Fatal("order changed")
		}
		if i >= count-2 && (row["operation_activity"] != fastcert.ActivityUnavailable || row["last_operation_state"] != nil || row["last_operation_id"] != nil) {
			t.Fatal("unverified operation displayed")
		}
	}
	// 202 certificates: 1 List for certs + 202 bounded operation lookups.
	if counted.lists != 1 || counted.gets != count {
		t.Fatalf("expected lists=1 gets=%d, got lists=%d gets=%d", count, counted.lists, counted.gets)
	}
}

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
	if _, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: certID, Domains: []string{"outer.example"}, CA: fastcert.CASelfSigned, Enabled: true}); err != nil {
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
	handler := httpapi.NewHandler(httpapi.Config{Manager: m})
	outer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/operations") && r.Header.Get("X-Local-Run-Grant") != "1" {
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
	for _, field := range []string{"last_operation_id", "last_operation_state", "last_error"} {
		if _, ok := cert[field]; ok {
			t.Fatalf("coarse DTO exposed %s", field)
		}
	}
	if w := call(path+"/operations", false); w.Code != 403 {
		t.Fatalf("without independent grant HTTP %d", w.Code)
	}
	w = call(path+"/operations", true)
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

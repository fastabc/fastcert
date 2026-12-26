package webapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/webapi"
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
	if _, err = writer.Configure(ctx, fastcert.CertificateRecord{ID: id, Domains: []string{"renewing.test"}, Enabled: true, CA: fastcert.CASelfSigned}); err != nil {
		t.Fatal(err)
	}
	op, err := writer.Issue(ctx, id, fastcert.IssueOptions{})
	if err != nil || op.State != fastcert.StateAdopted {
		t.Fatal("initial issuance", err)
	}
	var allow bool
	h := webapi.NewHandler(webapi.Config{Manager: reader, AuthHook: func(r *http.Request, action string) error {
		if action == "certificates.runs" && (!allow || r.Method != "GET" || r.Pattern != "GET /certificates/{id}/runs/{runId}" || r.URL.Path != "/certificates/"+id+"/runs/"+r.PathValue("runId") || r.PathValue("id") != id) {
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
					if row["last_run_state"] != state || row["last_run_id"] != run {
						t.Fatal("wrong detailed operation", row["last_run_state"])
					}
				} else if row["last_run_state"] != nil || row["last_run_id"] != nil || row["last_error"] != nil {
					t.Fatal("restricted detail leak")
				}
			}
		}
	}
	check(1, "idle", "adopted", op.OperationID)
	unprobed := request(webapi.NewHandler(webapi.Config{Manager: reader}), "GET", "/certificates/"+id, "", "")
	var coarse map[string]any
	if e := json.Unmarshal(unprobed.Body.Bytes(), &coarse); e != nil || coarse["operation_activity"] != "idle" || coarse["last_run_id"] != nil || coarse["last_run_state"] != nil {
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

type batchingLedger struct {
	*countingLedger
	batches int
}

func (s *batchingLedger) GetMany(ctx context.Context, keys []objstore.Key) ([]objstore.Object, error) {
	s.batches++
	if len(keys) > 100 {
		return nil, fmt.Errorf("unbounded batch")
	}
	out := make([]objstore.Object, 0, len(keys))
	for _, k := range keys {
		obj, err := s.Store.Get(ctx, k)
		if err != nil {
			continue
		}
		out = append(out, obj)
	}
	return out, nil
}
func TestBoundedLatestOperationLookupAndEquivalentFallback(t *testing.T) {
	ctx := t.Context()
	store := memory.New()
	const count = 202
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("c%03d", i)
		run := "r" + id
		rec, err := json.Marshal(fastcert.CertificateRecord{ID: id, ConfigVersion: "fixture", IssuanceVersion: "fixture", Enabled: true, Domains: []string{id + ".test"}, LastRunID: run, Status: "adopted"})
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
	single := &countingLedger{Store: store}
	batched := &batchingLedger{countingLedger: &countingLedger{Store: store}}
	var previous string
	for _, s := range []objstore.Store{single, batched} {
		m, err := fastcert.New(fastcert.WithStore(s))
		if err != nil {
			t.Fatal(err)
		}
		w := request(webapi.NewHandler(webapi.Config{Manager: m}), "GET", "/certificates", "", "")
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		// Compare semantic results separate from the Manager clock.
		var rows []map[string]any
		if err = json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != count {
			t.Fatal("list", err)
		}
		for i, row := range rows {
			delete(row, "renew_at")
			if row["id"] != fmt.Sprintf("c%03d", i) {
				t.Fatal("order changed")
			}
			if i >= count-2 && (row["operation_activity"] != "unavailable" || row["last_run_state"] != nil || row["last_run_id"] != nil) {
				t.Fatal("unverified operation displayed")
			}
		}
		data, _ := json.Marshal(rows)
		if previous != "" && previous != string(data) {
			t.Fatal("batch and fallback differ")
		}
		previous = string(data)
	}
	if batched.batches != 3 || batched.gets != 0 || batched.lists != 1 || single.lists != 1 || single.gets != count {
		t.Fatalf("batch=%d %d %d fallback=%d %d", batched.batches, batched.gets, batched.lists, single.gets, single.lists)
	}
}

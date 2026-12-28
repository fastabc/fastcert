package fastcert

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestStoredOperationNamesPreserveExistingLedger(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	old := []byte(`{"id":"leaf","config_version":"cfg","issuance_version":"spec","last_run_id":"op-a"}`)
	store := m.ledger()
	if err := store.Put(ctx, CollCerts, "leaf", old); err != nil {
		t.Fatal(err)
	}
	rec, err := m.GetCertificateRecord(ctx, "leaf")
	if err != nil || rec.LastOperationID != "op-a" {
		t.Fatalf("operation identity: %q, %v", rec.LastOperationID, err)
	}
	wire, err := json.Marshal(rec)
	if err != nil || !bytes.Contains(wire, []byte(`"last_operation_id":"op-a"`)) || bytes.Contains(wire, []byte(`"last_run_id"`)) {
		t.Fatal("incorrect wire identity", err)
	}
	ambiguous := append(append([]byte(nil), old[:len(old)-1]...), []byte(`,"last_operation_id":"op-b"}`)...)
	if err := store.Put(ctx, CollCerts, "leaf", ambiguous); err != nil {
		t.Fatal(err)
	}
	if _, err := m.GetCertificateRecord(ctx, "leaf"); err == nil {
		t.Fatal("conflicting identities accepted")
	}
	for _, tc := range []struct {
		history string
		want    int
	}{
		{`"max_runs_per_cert":7`, 7},
		{`"max_operations_per_cert":5`, 5},
		{`"max_runs_per_cert":7,"max_operations_per_cert":5`, -1},
	} {
		if err := store.Put(ctx, CollSettings, settingsRecordID, []byte(`{"config_version":"cfg","history":{"retain_days":9,`+tc.history+`}}`)); err != nil {
			t.Fatal(err)
		}
		s, err := m.GetSettings(ctx)
		if tc.want < 0 {
			if err == nil {
				t.Fatal("conflicting retention accepted")
			}
			continue
		}
		if err != nil || s.History.MaxOperations != tc.want || s.History.RetainDays != 9 {
			t.Fatalf("history = %+v, %v", s.History, err)
		}
	}
}

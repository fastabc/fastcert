package fastcert

import (
	"errors"
	"testing"
)

func TestStoredCertificateRequiresCurrentIdentityAndVersions(t *testing.T) {
	ctx := t.Context()
	for _, field := range []string{"identity", "config version", "issuance version"} {
		t.Run(field, func(t *testing.T) {
			m, e := New()
			if e != nil {
				t.Fatal(e)
			}
			rec, e := m.CreateCertificate(ctx, CertificateRecord{ID: "guard", Domains: []string{"guard.test"}, Enabled: true, CA: CASelfSigned}, nil)
			if e != nil {
				t.Fatal(e)
			}
			if rec.ConfigVersion == "" || rec.IssuanceVersion == "" {
				t.Fatal("new certificate missing tokens")
			}
			expected := rec.ConfigVersion
			switch field {
			case "identity":
				rec.ID = "wrong"
			case "config version":
				rec.ConfigVersion = ""
			case "issuance version":
				rec.IssuanceVersion = ""
			}
			if e = putJSON(ctx, m.ledger(), CollCerts, "guard", rec); e != nil {
				t.Fatal(e)
			}
			row, e := m.ledger().Get(ctx, CollCerts, "guard")
			if e != nil {
				t.Fatal(e)
			}
			for name, check := range map[string]func() error{
				"get":    func() error { _, e := m.GetCertificateRecord(ctx, "guard"); return e },
				"list":   func() error { _, e := m.ListCertificateRecords(ctx); return e },
				"upsert": func() error { r := rec; r.ID = "guard"; _, e := m.UpsertCertificate(ctx, r); return e },
				"update": func() error {
					r := rec
					r.ID = "guard"
					_, e := m.UpdateCertificateIfVersion(ctx, r, nil, expected)
					return e
				},
				"delete": func() error { return m.DeleteCertificate(ctx, "guard") },
				"issue":  func() error { _, e := m.Issue(ctx, "guard", IssueOptions{}); return e },
			} {
				if e := check(); e == nil || errors.Is(e, ErrNotFound) {
					t.Fatalf("%s silently accepted or ignored invalid persisted record: %v", name, e)
				}
				after, e := m.ledger().Get(ctx, CollCerts, "guard")
				if e != nil || after.Revision != row.Revision || string(after.Data) != string(row.Data) {
					t.Fatalf("%s rewrote malformed record", name)
				}
			}
		})
	}
}

func TestHistoryRejectsMismatchedOperationIdentity(t *testing.T) {
	ctx := t.Context()
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := putJSON(ctx, m.ledger(), CollOperations, "expected", Operation{
		OperationID: "different", CertID: "cert", State: StateAdopted,
	}); err != nil {
		t.Fatal(err)
	}
	if op, err := m.GetOperation(ctx, "expected"); err == nil || op.OperationID != "" {
		t.Fatalf("mismatched history lookup: run ID=%q, err=%v", op.OperationID, err)
	}
	if ops, err := m.ListOperations(ctx, "cert"); err == nil || len(ops) != 0 {
		t.Fatalf("mismatched history list: rows=%d err=%v", len(ops), err)
	}
	if err := m.Recover(ctx); err == nil {
		t.Fatal("recovery accepted an operation with inconsistent identity")
	}
}

package fastcert

import (
	"context"
	"errors"
	"testing"
	"time"
)

type cleanupCounter struct{ calls int }

func (*cleanupCounter) Present(context.Context, DNSTarget) error     { return nil }
func (*cleanupCounter) ExactCleanup() bool                           { return true }
func (*cleanupCounter) PrepareTarget(t DNSTarget) (DNSTarget, error) { return t, nil }
func (p *cleanupCounter) CleanUp(context.Context, DNSTarget) error {
	p.calls++
	return nil
}

func TestRecoverProtectsActiveOperationsAndCleansInterruptedDNS(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	m, _ := New(WithClock(func() time.Time { return now }))
	dns := &cleanupCounter{}
	if err := m.RegisterDNSProviderFactory("test", func(map[string]string) (DNSProvider, error) { return dns, nil }); err != nil {
		t.Fatal(err)
	}
	target := BuildDNSTarget("app.example.test", "synthetic.thumb", "example.test", "", 60)
	pending, _, err := prepareDNSRecord(resolvedDNSProvider{provider: dns, name: "test"}, "", target)
	if err != nil {
		t.Fatal(err)
	}
	op := Operation{
		CertID: "dns", OperationID: "run", State: StateIssuing, Deadline: now.Add(time.Minute),
		Order:      OrderCheckpoint{KeyPEM: []byte("unused")},
		DNSRecords: []PendingDNSRecord{pending},
	}
	rec := CertificateRecord{ID: op.CertID, ConfigVersion: "config", IssuanceVersion: "issuance", LastOperationID: op.OperationID, Status: StatePending}
	if err := putJSON(ctx, m.ledger(), CollCerts, rec.ID, rec); err != nil {
		t.Fatal(err)
	}
	if err := putJSON(ctx, m.ledger(), CollOperations, op.OperationID, op); err != nil {
		t.Fatal(err)
	}
	recoverOperation := func() Operation {
		t.Helper()
		if err := m.Recover(ctx); err != nil {
			t.Fatal(err)
		}
		var got Operation
		if err := getJSON(ctx, m.ledger(), CollOperations, op.OperationID, &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := recoverOperation(); got.State != StateIssuing || dns.calls != 0 || got.DNSRecords[0].CleanupStatus != "pending" {
		t.Fatal("recovery modified an unexpired remote run")
	}
	if err := m.broker.registerOperation(op.CertID, op.OperationID, nil); err != nil {
		t.Fatal(err)
	}
	if got := recoverOperation(); got.State != StateIssuing || dns.calls != 0 {
		t.Fatal("recovery modified an unexpired local run")
	}
	m.broker.unregisterOperation(op.CertID, op.OperationID)
	now = op.Deadline
	got := recoverOperation()
	if got.State != StateIssueFailed || got.ErrorCode != "interrupted" || !got.FinishedAt.Equal(now) || len(got.Order.KeyPEM) != 0 {
		t.Fatalf("interrupted run not finalized: state=%q code=%q", got.State, got.ErrorCode)
	}
	if got.DNSRecords[0].CleanupStatus != "cleaned" || dns.calls != 1 {
		t.Fatal("pending DNS record not cleaned")
	}
	saved, err := m.GetCertificateRecord(ctx, rec.ID)
	if err != nil || saved.Status != got.State || saved.LastError == "" || saved.LastError != got.ErrorDetail {
		t.Fatalf("certificate did not reflect interruption: %v", err)
	}
	recoverOperation()
	if dns.calls != 1 {
		t.Fatal("recovery repeated DNS cleanup")
	}
}

func TestRecoverUnconfirmedOrderDoesNotOverwriteNewOperation(t *testing.T) {
	ctx := t.Context()
	m, _ := New()
	configureTestCert(t, m, "newer", true)
	op, err := m.Issue(ctx, "newer", IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	old := Operation{OperationID: "old", CertID: "newer", State: StateIssuing, Order: OrderCheckpoint{Ordering: true}}
	if err := putJSON(ctx, m.ledger(), CollOperations, old.OperationID, old); err != nil {
		t.Fatal(err)
	}
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	prev, err := m.GetOperation(ctx, "old")
	if err != nil || prev.State != StateUnknown || prev.ErrorCode != "order_unconfirmed" {
		t.Fatalf("unconfirmed order not protected: %v", err)
	}
	rec, err := m.GetCertificateRecord(ctx, "newer")
	if err != nil || rec.LastOperationID != op.OperationID || rec.Status != StateAdopted || rec.LastError != "" {
		t.Fatalf("stale recovery changed newer certificate: state=%s err=%v", rec.Status, err)
	}
}

func TestRecoverInterruptedDeploymentReusesCandidate(t *testing.T) {
	ctx := t.Context()
	m, _ := New()
	domains := []string{"retry.example.test"}
	bundle, err := GenerateSelfSigned(domains, nil, KeyTypeEC256, 30, "")
	if err != nil {
		t.Fatal(err)
	}
	bundle.Generation = 1
	rec, err := m.UpsertCertificate(ctx, CertificateRecord{ID: "retry", Domains: domains, CA: CASelfSigned, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	settings, err := m.GetSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f := flight{manager: m, cert: rec, settings: settings}
	op := Operation{OperationID: "deploy", CertID: rec.ID, State: StateDeploying, Candidate: &bundle, Generation: 1, CandidateSpec: f.specID()}
	rec.LastOperationID = op.OperationID
	if err := putJSON(ctx, m.ledger(), CollCerts, rec.ID, rec); err != nil {
		t.Fatal(err)
	}
	if err := putJSON(ctx, m.ledger(), CollOperations, op.OperationID, op); err != nil {
		t.Fatal(err)
	}
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	prev, err := m.GetOperation(ctx, op.OperationID)
	if err != nil || prev.State != StateDeployFailed || prev.ErrorCode != "interrupted" {
		t.Fatalf("lost interrupted deployment: state=%q err=%v", prev.State, err)
	}
	// No receipt can reconcile the previous external effect while its hook
	// is unavailable. Refuse before transferring the candidate to a new run.
	if _, err := m.Issue(ctx, rec.ID, IssueOptions{}); !errors.Is(err, ErrCandidateNeedsReview) {
		t.Fatal("missing deployment hook treated as confirmation", err)
	}
	m.deployHook = func(_ context.Context, r DeployRequest) (DeployReceipt, error) { return exactReceipt(r), nil }
	// No issuer is configured, so adoption can only succeed by reusing the candidate.
	retry, err := m.Issue(ctx, rec.ID, IssueOptions{})
	if err != nil || retry.State != StateAdopted {
		t.Fatalf("retry failed: %v", err)
	}
	got, err := m.GetBundle(ctx, rec.ID, true)
	if err != nil || len(got.KeyPEM) == 0 || got.Info.SHA256Fingerprint != bundle.Info.SHA256Fingerprint {
		t.Fatalf("candidate was not reused: %v", err)
	}
}

func TestIssueAsyncRejectsUnconfirmedOrder(t *testing.T) {
	ctx := t.Context()
	m, _ := New()
	rec := CertificateRecord{ID: "unknown", ConfigVersion: "config", IssuanceVersion: "issuance", CA: CASelfSigned, Enabled: true, Domains: []string{"unknown.example.test"}, LastOperationID: "old"}
	op := Operation{OperationID: "old", CertID: rec.ID, State: StateIssuing, Order: OrderCheckpoint{Ordering: true}}
	if err := putJSON(ctx, m.ledger(), CollCerts, rec.ID, rec); err != nil {
		t.Fatal(err)
	}
	if err := putJSON(ctx, m.ledger(), CollOperations, op.OperationID, op); err != nil {
		t.Fatal(err)
	}
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if id, err := m.IssueAsync(ctx, rec.ID, IssueOptions{}); !errors.Is(err, ErrOrderUnconfirmed) || id != "" {
		t.Fatalf("unconfirmed order returned id=%q err=%v", id, err)
	}
	if err := m.ResetOperation(ctx, rec.ID, op.OperationID); err != nil {
		t.Fatal(err)
	}
	old, err := m.GetOperation(ctx, op.OperationID)
	if err != nil || old.State != StateSuperseded || !old.Order.Ordering || old.ErrorCode != "order_unconfirmed" {
		t.Fatal("explicit reset erased uncertain-order evidence", err)
	}
	if next, err := m.Issue(ctx, rec.ID, IssueOptions{}); err != nil || next.State != StateAdopted {
		t.Fatal("acknowledged previous ambiguity blocked subsequent issuance", err)
	}
}

func TestRecoverKnownFinalizationRetainsOrder(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	m, err := New(WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := m.UpsertCertificate(ctx, CertificateRecord{ID: "finalizing", CA: CACustom, CustomDirectoryURL: "https://ca.example.test/dir", Domains: []string{"app.example.test"}, Enabled: true, AutoRenew: true})
	if err != nil {
		t.Fatal(err)
	}
	op := Operation{
		CertID: rec.ID, OperationID: "run", State: StateIssuing, Deadline: now.Add(time.Minute),
		Generation: 1, Dispatch: 1, Owner: "run", Stage: "finalize",
		Order: OrderCheckpoint{Finalizing: true, Location: "https://ca.example.test/order/1", FinalizeURL: "https://ca.example.test/finalize/1", KeyPEM: []byte("synthetic-draft"), CSRDER: []byte("synthetic-csr")},
	}
	rec.LastOperationID = op.OperationID
	if err := putJSON(ctx, m.ledger(), CollCerts, rec.ID, rec); err != nil {
		t.Fatal(err)
	}
	if err := putJSON(ctx, m.ledger(), CollOperations, op.OperationID, op); err != nil {
		t.Fatal(err)
	}
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	var got Operation
	if err := getJSON(ctx, m.ledger(), CollOperations, op.OperationID, &got); err != nil || got.State != StateIssuing {
		t.Fatal("recovery touched live order", err)
	}
	now = op.Deadline
	if _, err := m.Issue(ctx, rec.ID, IssueOptions{Force: true}); !errors.Is(err, ErrOrderUnconfirmed) {
		t.Fatal("expired but not yet reconciled order allowed new issuance", err)
	}
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if err := getJSON(ctx, m.ledger(), CollOperations, op.OperationID, &got); err != nil || got.State != StateUnknown || got.ErrorCode != "order_unconfirmed" ||
		!got.Order.Finalizing || got.Order.Location != op.Order.Location || len(got.Order.KeyPEM) == 0 || len(got.Order.CSRDER) == 0 {
		t.Fatal("recovery lost finalized order evidence", err)
	}
	latest, err := m.GetCertificateRecord(ctx, rec.ID)
	if err != nil || latest.Status != StateUnknown {
		t.Fatal("certificate state did not reflect uncertain order", err)
	}
	if err := m.ResetOperation(ctx, rec.ID, op.OperationID); err != nil {
		t.Fatal(err)
	}
	got = Operation{}
	if err := getJSON(ctx, m.ledger(), CollOperations, op.OperationID, &got); err != nil || got.State != StateSuperseded || !got.Order.Finalizing ||
		got.Order.Location != op.Order.Location || len(got.Order.KeyPEM) != 0 || len(got.Order.CSRDER) != 0 {
		t.Fatal("operator reset did not preserve evidence while releasing draft", err)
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

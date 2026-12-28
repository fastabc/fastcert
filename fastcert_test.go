package fastcert_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestCertInfoAndRenewal(t *testing.T) {
	now := time.Now().UTC()
	bundle, err := fastcert.GenerateSelfSigned(
		[]string{"example.com", "*.example.com"},
		[]netip.Addr{netip.MustParseAddr("192.0.2.10")},
		fastcert.KeyTypeEC256,
		90,
		"Test CA",
	)
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	if bundle.Info.IssuerDisplayName == "" || bundle.Info.SubjectDisplayName == "" {
		t.Fatal("certificate display names missing")
	}
	body, err := json.Marshal(bundle.Info)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["issuer_display_name"] == nil || fields["subject_display_name"] == nil || fields["issue_by"] != nil || fields["issue_to"] != nil {
		t.Fatal("unexpected certificate display-name contract")
	}
	if !bundle.Info.MatchesHost("example.com") || !bundle.Info.MatchesHost("api.example.com") {
		t.Fatal("expected exact and single-label wildcard match")
	}
	if bundle.Info.MatchesHost("a.b.example.com") {
		t.Fatal("wildcard must not match multi-label subdomain")
	}
	if !bundle.Info.MatchesHost("[192.0.2.10]:443") {
		t.Fatal("expected IP SAN match")
	}
	if due, reason := fastcert.NeedsRenewal(bundle.Info, []string{"example.com", "*.example.com"}, []netip.Addr{netip.MustParseAddr("192.0.2.10")}, 30*24*time.Hour, now); due {
		t.Fatalf("unexpected renewal due: %s", reason)
	}
	if due, _ := fastcert.NeedsRenewal(bundle.Info, []string{"example.com", "new.example.com"}, nil, 0, now); !due {
		t.Fatal("expected renewal due on SAN drift")
	}
	if due, _ := fastcert.NeedsRenewal(bundle.Info, []string{"example.com", "*.example.com"}, []netip.Addr{netip.MustParseAddr("192.0.2.10")}, 0, now.Add(65*24*time.Hour)); !due {
		t.Fatal("expected renewal due inside 1/3 lifetime window")
	}
}

func TestTLSALPNDNSAndIPReverseARPA(t *testing.T) {
	v4 := netip.MustParseAddr("203.0.113.5")
	rev4 := fastcert.ReverseARPA(v4)
	if rev4 != "5.113.0.203.in-addr.arpa" {
		t.Fatalf("unexpected IPv4 reverse ARPA: %s", rev4)
	}
	if got, ok := fastcert.ParseReverseARPA(rev4); !ok || got != v4 {
		t.Fatalf("ParseReverseARPA(%s) = (%v, %v)", rev4, got, ok)
	}

	v6 := netip.MustParseAddr("2001:db8::1")
	rev6 := fastcert.ReverseARPA(v6)
	if got, ok := fastcert.ParseReverseARPA(rev6); !ok || got != v6 {
		t.Fatalf("ParseReverseARPA(%s) = (%v, %v)", rev6, got, ok)
	}

	for _, id := range []string{"app.example.test", "203.0.113.5", "2001:db8::1"} {
		certPEM, keyPEM, err := fastcert.GenerateTLSALPNCertificate(id, "token123456789012345678.thumbprint")
		if err != nil {
			t.Fatalf("GenerateTLSALPNCertificate(%s): %v", id, err)
		}
		if err := fastcert.ValidateTLSALPNCertificate(certPEM, keyPEM, id, "token123456789012345678.thumbprint"); err != nil {
			t.Fatalf("ValidateTLSALPNCertificate(%s): %v", id, err)
		}
		if err := fastcert.ValidateTLSALPNCertificate(certPEM, keyPEM, id, "wrong.thumbprint"); err == nil {
			t.Fatalf("expected validation failure for wrong keyAuth on %s", id)
		}
	}
}

func TestSanitizeDiagnosticDetail(t *testing.T) {
	raw := "request failed token=supersecret api_key: abcdef https://api.dns.test/zone?key=secretval Bearer xyz123 -----BEGIN EC PRIVATE KEY-----\nSECRET\n-----END EC PRIVATE KEY-----"
	got := fastcert.SanitizeDiagnosticDetail(raw)
	for _, leak := range []string{"supersecret", "abcdef", "secretval", "xyz123", "BEGIN EC PRIVATE KEY"} {
		if strings.Contains(got, leak) {
			t.Fatalf("SanitizeDiagnosticDetail leaked %q in %q", leak, got)
		}
	}
	for _, err := range []error{
		objstore.ErrFenceRejected,
		objstore.ErrReadOnly,
		objstore.ErrTransactionTooLarge,
		fastcert.ErrCommitPending,
		fastcert.ErrConflict,
		fastcert.ErrForbidden,
		fastcert.ErrCandidateNeedsReview,
	} {
		if detail := fastcert.FailureDetail(err); detail == "" {
			t.Fatalf("FailureDetail(%v) returned empty string", err)
		}
	}
}

func TestManagerStateMachineSafety(t *testing.T) {
	ctx := context.Background()

	// 1. Ambiguous NewOrder error marks StateUnknown (order_unconfirmed) and blocks blind re-order.
	sess := &mockSession{newOrderErr: errors.New("connection reset")}
	mgr, err := fastcert.New(fastcert.WithIssuer(&mockIssuer{openFn: func() fastcert.Session { return sess }}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID: "c-ambig", Domains: []string{"ambig.example.test"}, CA: fastcert.CACustom,
		CustomDirectoryURL: "https://ca.example.test/dir", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	op, err := mgr.Issue(ctx, "c-ambig", fastcert.IssueOptions{})
	if !errors.Is(err, fastcert.ErrOrderUnconfirmed) || op.State != fastcert.StateUnknown {
		t.Fatalf("expected StateUnknown + ErrOrderUnconfirmed, got state=%s err=%v", op.State, err)
	}
	if _, err := mgr.Issue(ctx, "c-ambig", fastcert.IssueOptions{}); !errors.Is(err, fastcert.ErrOrderUnconfirmed) {
		t.Fatalf("expected second issue blocked with ErrOrderUnconfirmed, got %v", err)
	}
	if sess.newOrders.Load() != 1 {
		t.Fatalf("expected blind re-order blocked (orders=%d)", sess.newOrders.Load())
	}

	// 2. DeployHook receipt mismatch preserves Candidate and next Issue retries deploy without re-issuing.
	var deployAttempts int
	mgr2, err := fastcert.New(fastcert.WithDeployHook(func(_ context.Context, req fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
		deployAttempts++
		if deployAttempts == 1 {
			return fastcert.DeployReceipt{OperationID: req.OperationID, Generation: req.Generation, SHA256Fingerprint: "WRONG"}, nil
		}
		return fastcert.DeployReceipt{
			OperationID:       req.OperationID,
			Generation:        req.Generation,
			SHA256Fingerprint: req.Bundle.Info.SHA256Fingerprint,
		}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr2.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID: "c-deploy", Domains: []string{"deploy.example.test"}, CA: fastcert.CASelfSigned, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	op1, err := mgr2.Issue(ctx, "c-deploy", fastcert.IssueOptions{})
	if err == nil || op1.State != fastcert.StateDeployFailed {
		t.Fatalf("expected StateDeployFailed on receipt mismatch, got state=%s err=%v", op1.State, err)
	}
	op2, err := mgr2.Issue(ctx, "c-deploy", fastcert.IssueOptions{})
	if err != nil || op2.State != fastcert.StateAdopted {
		t.Fatalf("expected deploy retry adoption, got state=%s err=%v", op2.State, err)
	}
	cert, err := mgr2.GetCertificate(&tls.ClientHelloInfo{ServerName: "deploy.example.test"})
	if err != nil || cert == nil {
		t.Fatalf("expected GetCertificate hit after adoption: err=%v", err)
	}

	// 3. HTTP-01 handler rejects query strings.
	validTok := "abcdefghijklmnopqrstuv1234"
	req := httptest.NewRequest(http.MethodGet, fastcert.HTTP01Prefix+validTok+"?x=1", nil)
	req.Host = "example.test"
	rec := httptest.NewRecorder()
	mgr2.HTTP01Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for query string, got %d", rec.Code)
	}
}

// An already-valid NewOrder is rejected without finalizing and keeps no
// reconciliation material. The uncertain download path is covered by
// TestFinalizeUnconfirmedRequiresReset.
func TestAlreadyValidOrderIsRejected(t *testing.T) {
	sess := &mockSession{alreadyValid: true}
	store := memory.New()
	m, err := fastcert.New(fastcert.WithStore(store), fastcert.WithIssuer(&mockIssuer{openFn: func() fastcert.Session { return sess }}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{
		ID: "order", Domains: []string{"order.example.test"}, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	op, err := m.Issue(t.Context(), "order", fastcert.IssueOptions{})
	if !errors.Is(err, fastcert.ErrInvalidOrder) || op.State != fastcert.StateIssueFailed || op.ErrorCode != "order_invalid" ||
		!strings.Contains(op.ErrorDetail, "already-valid order") || sess.finalized || sess.downloaded || op.Order.Location != "" {
		t.Fatalf("unexpected handling of valid order: state=%q code=%q finalized=%t downloaded=%t", op.State, op.ErrorCode, sess.finalized, sess.downloaded)
	}
	row, err := store.Get(t.Context(), objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollOperations, Name: op.OperationID})
	if err != nil || bytes.Contains(row.Data, []byte(`"key_pem"`)) {
		t.Errorf("failed operation retained reconciliation material: %v", err)
	}
}

package presentation_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
)

func TestDisplayURLAndDiagnosticRedaction(t *testing.T) {
	if got := presentation.DisplayURL(""); got != "" {
		t.Fatalf("empty URL: %q", got)
	}
	if got := presentation.DisplayURL("https://user:secret@ca.example.test:8443/dir?token=abc#frag"); got != "https://ca.example.test:8443" {
		t.Fatalf("DisplayURL leaked parts: %q", got)
	}
	if got := presentation.DisplayURL("file:///etc/passwd"); got != "[redacted]" {
		t.Fatalf("DisplayURL non-http scheme: %q", got)
	}
	diag := presentation.Diagnostic("failed calling https://admin:pw@ca.example.test/order?secret=1")
	if strings.Contains(diag, "admin") || strings.Contains(diag, "pw") || strings.Contains(diag, "secret=1") || !strings.Contains(diag, "https://ca.example.test") {
		t.Fatalf("Diagnostic did not sanitize URL: %q", diag)
	}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{fastcert.ErrCandidateNeedsReview, "candidate requires review"},
		{fastcert.ErrRenewalNotDue, "renewal is not due"},
		{fastcert.ErrCommitPending, "reconciliation"},
		{fastcert.ErrManagerClosed, "manager is closed"},
		{errors.New("opaque secret provider failure"), "operation failed"},
	} {
		got := presentation.ErrorDetail(tc.err)
		if tc.want == "" && got != "" {
			t.Fatalf("expected empty detail for nil, got %q", got)
		}
		if tc.want != "" && !strings.Contains(got, tc.want) {
			t.Fatalf("ErrorDetail(%v) = %q, want substring %q", tc.err, got, tc.want)
		}
	}
}

func TestProjectionsStripSecretsAndExposeSafeFields(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rec := fastcert.CertificateRecord{
		ID:                 "edge",
		ConfigVersion:      "v1",
		CustomDirectoryURL: "https://user:pass@acme.example.test/directory?secret=1",
		EAB:                fastcert.EABConfig{KID: "kid-1", HMACKey: "super-secret-hmac"},
		CurrentGeneration:  2,
		LastError:          "request to https://user:pass@acme.example.test/order?k=v failed",
	}
	certView := presentation.CertificateRecord(rec)
	raw, err := json.Marshal(certView)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, forbidden := range []string{"super-secret-hmac", "user:pass", "secret=1", "k=v"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("Certificate projection leaked %q: %s", forbidden, s)
		}
	}
	if !certView.EAB.Configured || certView.EAB.KID != "kid-1" || certView.Version != "v1" || certView.CustomDirectoryURL != "https://acme.example.test" {
		t.Fatalf("unexpected Certificate view: %+v", certView)
	}

	settingsView := presentation.SettingsRecord(fastcert.Settings{
		DefaultCA:     fastcert.CALetsEncrypt,
		ConfigVersion: "sv1",
		DefaultEAB:    fastcert.EABConfig{KID: "gkid", HMACKey: "global-secret"},
		History:       fastcert.HistoryConfig{MaxBundleVersions: 15},
	}, []string{fastcert.ChallengeHTTP01})
	sRaw, _ := json.Marshal(settingsView)
	if strings.Contains(string(sRaw), "global-secret") || !settingsView.DefaultEAB.Configured || settingsView.History.MaxBundleVersions != 15 {
		t.Fatalf("unexpected Settings view: %s", string(sRaw))
	}

	op := fastcert.Operation{
		OperationID: "op-1",
		CertID:      "edge",
		State:       fastcert.StateAdopted,
		DNSRecords: []fastcert.PendingDNSRecord{
			{CleanupStatus: "pending", CleanupMode: "exact", CleanupNextAt: now, Value: "secret-txt-value"},
			{CleanupStatus: "cleanup_pending", CleanupMode: "manual", CleanupAttempts: 3, CleanupError: "secret-err"},
		},
	}
	operationView := presentation.OperationRecord(op)
	rRaw, _ := json.Marshal(operationView)
	if strings.Contains(string(rRaw), "secret-txt-value") || strings.Contains(string(rRaw), "secret-err") {
		t.Fatalf("Run projection leaked DNS cleanup internals: %s", string(rRaw))
	}
	if operationView.DNSCleanup == nil || operationView.DNSCleanup.Pending != 2 || operationView.DNSCleanup.Exact != 1 || operationView.DNSCleanup.ManualRequired != 1 || operationView.DNSCleanup.MaxAttempts != 3 {
		t.Fatalf("unexpected DNSCleanup summary: %+v", operationView.DNSCleanup)
	}

	bundleView := presentation.PublicBundle(fastcert.CertificateBundle{
		Generation:   2,
		CertURL:      "https://acme.example.test/cert/secret-id",
		FullchainPEM: []byte("CERT"),
		KeyPEM:       []byte("PRIVATE-KEY-SECRET"),
	})
	bRaw, _ := json.Marshal(bundleView)
	if strings.Contains(string(bRaw), "PRIVATE-KEY-SECRET") || strings.Contains(string(bRaw), "secret-id") {
		t.Fatalf("PublicBundle leaked private key or cert URL: %s", string(bRaw))
	}

	verView := presentation.BundleVersionRecord(fastcert.BundleVersion{
		CertID:      "edge",
		Generation:  2,
		AdoptedAt:   now,
		AdoptedSpec: "spec-hash",
		Info:        fastcert.CertInfo{SHA256Fingerprint: "ABCDEF"},
		Current:     true,
	})
	if verView.CertID != "edge" || verView.Generation != 2 || !verView.Current || verView.Info.SHA256Fingerprint != "ABCDEF" {
		t.Fatalf("unexpected BundleVersion view: %+v", verView)
	}
}

func TestOperationObservationOmitsUnknownTimes(t *testing.T) {
	now := time.Date(2026, 12, 28, 1, 2, 3, 0, time.UTC)
	op := presentation.OperationRecord(fastcert.Operation{OperationID: "current", State: fastcert.StateIssuing, StartedAt: now, UpdatedAt: now})
	b, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(b, &wire); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"deadline", "retry_at", "finished_at"} {
		if _, present := wire[key]; present {
			t.Errorf("active operation advertised a %s: %s", key, wire[key])
		}
	}
	for _, key := range []string{"started_at", "updated_at"} {
		if string(wire[key]) != `"2026-12-28T01:02:03Z"` {
			t.Errorf("%s: %s", key, wire[key])
		}
	}
}

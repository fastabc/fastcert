package fastcert_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"path/filepath"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/objstore/encrypted"
	"github.com/fastabc/fastkit/objstore/file"
)

func TestBundleVersionArchivingDefault20AndRollback(t *testing.T) {
	ctx := t.Context()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	kr, err := cryptox.NewStaticKeyRing("v1", map[string][32]byte{"v1": key})
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Close()

	dir := filepath.Join(t.TempDir(), "state")
	openMgr := func(audit fastcert.AuditHook) (*fastcert.Manager, func()) {
		t.Helper()
		raw, err := file.Open(dir, file.Options{})
		if err != nil {
			t.Fatal(err)
		}
		enc, err := encrypted.Wrap(raw, encrypted.Policy{Scope: "fastcert/versions-test", ProtectAll: true, Keys: kr})
		if err != nil {
			_ = raw.Close()
			t.Fatal(err)
		}
		opts := []fastcert.Option{fastcert.WithStore(enc)}
		if audit != nil {
			opts = append(opts, fastcert.WithAuditHook(audit))
		}
		m, err := fastcert.New(opts...)
		if err != nil {
			_ = enc.Close()
			_ = raw.Close()
			t.Fatal(err)
		}
		return m, func() {
			_ = m.Shutdown(context.Background())
			_ = enc.Close()
			_ = raw.Close()
		}
	}

	var rollbackAudits int
	m, closeMgr := openMgr(func(_ context.Context, ev fastcert.AuditEvent) error {
		if ev.Action == "certificate.rollback" {
			rollbackAudits++
		}
		return nil
	})
	if _, err := m.Configure(ctx, fastcert.CertificateRecord{
		ID:      "web",
		Domains: []string{"web.example.test"},
		CA:      fastcert.CASelfSigned,
		Enabled: true,
	}); err != nil {
		closeMgr()
		t.Fatal(err)
	}

	// Issue 23 generations; default retention must keep exactly the latest 20 (generations 4..23).
	fps := make(map[uint64]string, 23)
	for gen := uint64(1); gen <= 23; gen++ {
		op, err := m.Issue(ctx, "web", fastcert.IssueOptions{Force: true})
		if err != nil || op.State != fastcert.StateAdopted || op.Generation != gen {
			closeMgr()
			t.Fatalf("issue gen %d: state=%s gen=%d err=%v", gen, op.State, op.Generation, err)
		}
		rec, err := m.Get(ctx, "web")
		if err != nil {
			closeMgr()
			t.Fatal(err)
		}
		fps[gen] = rec.CurrentInfo.SHA256Fingerprint
	}
	closeMgr()

	// Reopen persisted encrypted store and inspect archived versions.
	m2, closeMgr2 := openMgr(func(_ context.Context, ev fastcert.AuditEvent) error {
		if ev.Action == "certificate.rollback" {
			rollbackAudits++
		}
		return nil
	})
	defer closeMgr2()

	versions, err := m2.ListBundleVersions(ctx, "web")
	if err != nil {
		t.Fatalf("ListBundleVersions: %v", err)
	}
	if len(versions) != fastcert.DefaultMaxBundleVersions {
		t.Fatalf("retained versions = %d, want %d", len(versions), fastcert.DefaultMaxBundleVersions)
	}
	if versions[0].Generation != 23 || !versions[0].Current {
		t.Fatalf("newest version mismatch: %+v", versions[0])
	}
	if versions[len(versions)-1].Generation != 4 || versions[len(versions)-1].Current {
		t.Fatalf("oldest retained version mismatch: %+v", versions[len(versions)-1])
	}

	// Evicted generations return ErrNotFound.
	if _, err := m2.GetBundleVersion(ctx, "web", 3, false); !errors.Is(err, fastcert.ErrNotFound) {
		t.Fatalf("expected evicted gen 3 ErrNotFound, got %v", err)
	}

	// GetBundleVersion clears KeyPEM unless includeKey=true.
	pubGen10, err := m2.GetBundleVersion(ctx, "web", 10, false)
	if err != nil || len(pubGen10.KeyPEM) != 0 || pubGen10.Info.SHA256Fingerprint != fps[10] {
		t.Fatalf("GetBundleVersion(10, false) mismatch: fp=%q keyLen=%d err=%v", pubGen10.Info.SHA256Fingerprint, len(pubGen10.KeyPEM), err)
	}
	fullGen10, err := m2.GetBundleVersion(ctx, "web", 10, true)
	if err != nil || len(fullGen10.KeyPEM) == 0 {
		t.Fatalf("GetBundleVersion(10, true) missing key: err=%v", err)
	}

	// Rollback to generation 10 advances CurrentGeneration monotonically to 24 and updates live SNI serving.
	rolled, err := m2.RollbackBundleVersion(ctx, "web", 10)
	if err != nil {
		t.Fatalf("RollbackBundleVersion(10): %v", err)
	}
	if rolled.CurrentGeneration != 24 || rolled.CurrentInfo.SHA256Fingerprint != fps[10] || rollbackAudits != 1 {
		t.Fatalf("rollback result unexpected: gen=%d fp=%s audits=%d", rolled.CurrentGeneration, rolled.CurrentInfo.SHA256Fingerprint, rollbackAudits)
	}
	pair, err := m2.GetCertificate(&tls.ClientHelloInfo{ServerName: "web.example.test"})
	if err != nil || pair == nil {
		t.Fatalf("GetCertificate after rollback: %v", err)
	}
	activeBundle, err := m2.GetBundle(ctx, "web", true)
	if err != nil || !bytes.Equal(activeBundle.FullchainPEM, fullGen10.FullchainPEM) || activeBundle.Generation != 24 {
		t.Fatalf("active bundle after rollback mismatch: gen=%d err=%v", activeBundle.Generation, err)
	}

	// Deleting the certificate removes all archived bundle versions cleanly.
	if err := m2.Delete(ctx, "web"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	remaining, err := m2.ListBundleVersions(ctx, "web")
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected 0 archived versions after delete, got %d (err=%v)", len(remaining), err)
	}
}

func TestBundleVersionArchivingOptionAndSettings(t *testing.T) {
	ctx := t.Context()

	// Negative option fails validation.
	if _, err := fastcert.New(fastcert.WithMaxBundleVersions(-1)); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatalf("expected ErrValidation for negative max bundle versions, got %v", err)
	}

	// Explicitly disabled with 0 stores no versions.
	disabled, err := fastcert.New(fastcert.WithMaxBundleVersions(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := disabled.Configure(ctx, fastcert.CertificateRecord{ID: "off", Domains: []string{"off.test"}, CA: fastcert.CASelfSigned, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := disabled.Issue(ctx, "off", fastcert.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	if vs, err := disabled.ListBundleVersions(ctx, "off"); err != nil || len(vs) != 0 {
		t.Fatalf("disabled archiving retained %d versions (err=%v)", len(vs), err)
	}

	// Custom Settings.History.MaxBundleVersions controls retention when option isn't pinned.
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	s := fastcert.DefaultSettings()
	if s.History.MaxBundleVersions != fastcert.DefaultMaxBundleVersions {
		t.Fatalf("default settings MaxBundleVersions = %d, want %d", s.History.MaxBundleVersions, fastcert.DefaultMaxBundleVersions)
	}
	s.History.MaxBundleVersions = 3
	if _, err := m.UpdateSettings(ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Configure(ctx, fastcert.CertificateRecord{ID: "cfg", Domains: []string{"cfg.test"}, CA: fastcert.CASelfSigned, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if _, err := m.Issue(ctx, "cfg", fastcert.IssueOptions{Force: true}); err != nil {
			t.Fatal(err)
		}
	}
	vs, err := m.ListBundleVersions(ctx, "cfg")
	if err != nil || len(vs) != 3 || vs[0].Generation != 5 || vs[2].Generation != 3 {
		t.Fatalf("expected versions [5,4,3], got %+v (err=%v)", vs, err)
	}
}

package publisher_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/fastabc/fastcert/publisher"
	"github.com/fastabc/fastcert/tlsstore"
)

func TestFlatMirrorStrictAndBounded(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	p, err := publisher.NewFlatPublisher(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := bundle(t, 1)
	const host = "pub.test"
	dir := filepath.Join(root, host)
	// Ordinary strict input is accepted; the successful export is reused.
	revision, err := p.ExportCertificate(ctx, host, b.FullchainPEM, b.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := p.ExportCertificate(ctx, host, b.FullchainPEM, b.KeyPEM); err != nil || replay != revision {
		t.Fatal("idempotence", err)
	}
	if runtime.GOOS != "windows" {
		path := filepath.Join(dir, "fullchain.pem")
		if err := os.Chmod(path, 0666); err != nil {
			t.Fatal(err)
		}
		if replay, err := p.ExportCertificate(ctx, host, b.FullchainPEM, b.KeyPEM); err != nil || replay != revision {
			t.Fatal("cannot restore mirror file mode", err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0644 {
			t.Error("idempotence accepted unsafe file mode", err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.ExportCertificate(canceled, host, b.FullchainPEM, b.KeyPEM); !errors.Is(err, context.Canceled) {
		t.Error("canceled replay accepted", err)
	}
	// The PEM parser rejects extraneous trailing bytes rather than copying
	// unexpected material to the derived artifact.
	bad := append(bytes.Clone(b.KeyPEM), []byte("unexpected synthetic fixture")...)
	if _, err := p.ExportCertificate(ctx, host, b.FullchainPEM, bad); err == nil {
		t.Error("noncanonical key accepted")
	}
	clear(bad)
	meta := filepath.Join(dir, "revision")
	got, err := os.ReadFile(meta)
	if err != nil || string(got) != revision+"\n" {
		t.Error("failed preflight changed mirror", err)
	}
	// A corrupted existing file must not allocate without bounds or get
	// replaced as if its previous contents had been safely backed up.
	target := filepath.Join(dir, "privkey.pem")
	if err := os.Truncate(target, tlsstore.MaxPrivateKeyPEMBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ExportCertificate(ctx, host, b.FullchainPEM, b.KeyPEM); err == nil {
		t.Error("oversized incumbent accepted")
	}
	st, err := os.Stat(target)
	if err != nil || st.Size() != tlsstore.MaxPrivateKeyPEMBytes+1 {
		t.Error("failed backup changed incumbent", err)
	}
}

func TestFlatMirrorRejectsUnsafeDirectory(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "pub.test")); err != nil {
		t.Skip("fixture symlink unavailable")
	}
	p, err := publisher.NewFlatPublisher(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := bundle(t, 1)
	if _, err := p.ExportCertificate(t.Context(), "pub.test", b.FullchainPEM, b.KeyPEM); err == nil {
		t.Fatal("mirror accepted symbolic directory")
	}
	entries, err := os.ReadDir(outside)
	if err != nil || len(entries) != 0 {
		t.Fatal("rejected directory was changed", err)
	}
}

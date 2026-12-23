package publisher_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/publisher"
)

func TestVersionedAndFlatPublishers(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()

	b1, err := fastcert.GenerateSelfSigned([]string{"pub.example.test"}, nil, fastcert.KeyTypeEC256, 30, "pub")
	if err != nil {
		t.Fatal(err)
	}
	b1.Generation = 1
	b2, err := fastcert.GenerateSelfSigned([]string{"pub.example.test"}, nil, fastcert.KeyTypeEC256, 30, "pub")
	if err != nil {
		t.Fatal(err)
	}
	b2.Generation = 2
	b3, err := fastcert.GenerateSelfSigned([]string{"pub.example.test"}, nil, fastcert.KeyTypeEC256, 30, "pub")
	if err != nil {
		t.Fatal(err)
	}
	b3.Generation = 3

	vp, err := publisher.NewVersionedPublisher([]string{base}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vp.Publish(ctx, base, "cert1", b1, "echo bad"); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatalf("expected reload_cmd rejection, got %v", err)
	}
	if _, err := vp.Publish(ctx, base, "cert1", b1, ""); err != nil {
		t.Fatalf("Publish v1: %v", err)
	}
	if _, err := vp.Publish(ctx, base, "cert1", b2, ""); err != nil {
		t.Fatalf("Publish v2: %v", err)
	}
	if _, err := vp.Publish(ctx, base, "cert1", b3, ""); err != nil {
		t.Fatalf("Publish v3: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(base, "cert1", "versions"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected current + 1 predecessor retained (2 dirs), got %d", len(entries))
	}
	keyInfo, err := os.Stat(filepath.Join(base, "cert1", "current", "privkey.pem"))
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected privkey.pem mode 0600, got err=%v mode=%v", err, keyInfo.Mode().Perm())
	}

	// Fail-closed audit hook blocks publishing.
	blockedVP, err := publisher.NewVersionedPublisher([]string{base}, true, func(context.Context, fastcert.AuditEvent) error {
		return errors.New("audit down")
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blockedVP.Publish(ctx, base, "cert-blocked", b1, ""); err == nil {
		t.Fatal("expected fail-closed audit error")
	}

	// Flat publisher exports fullchain.pem, privkey.pem, and revision.
	flatDir := t.TempDir()
	fp, err := publisher.NewFlatPublisher(flatDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := fp.ExportCertificate(ctx, "pub.example.test", b3.FullchainPEM, b3.KeyPEM)
	if err != nil || digest == "" {
		t.Fatalf("ExportCertificate: digest=%q err=%v", digest, err)
	}
	revBytes, err := os.ReadFile(filepath.Join(flatDir, "pub.example.test", "revision"))
	if err != nil || strings.TrimSpace(string(revBytes)) != digest {
		t.Fatalf("unexpected revision file: %q err=%v", string(revBytes), err)
	}
}

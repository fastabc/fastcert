package publisher_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/publisher"
)

func bundle(t *testing.T, generation uint64) fastcert.CertificateBundle {
	t.Helper()
	b, err := fastcert.GenerateSelfSigned([]string{"pub.test"}, nil, fastcert.KeyTypeEC256, 30, "pub")
	if err != nil {
		t.Fatal(err)
	}
	b.Generation = generation
	return b
}
func TestVersionedPublishIdempotentAndCAS(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	p, err := publisher.NewVersionedPublisher([]string{root}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, b, c := bundle(t, 1), bundle(t, 2), bundle(t, 3)
	one, err := p.Publish(ctx, root, "svc", a)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := p.Stage(ctx, root, "svc", b)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := p.Current(ctx, root, "svc")
	if err != nil || cur != one {
		t.Fatal("stage changed current", err)
	}
	if _, err = p.Promote(ctx, stage, ""); !errors.Is(err, fastcert.ErrConflict) {
		t.Fatal("stale expected current accepted", err)
	}
	two, err := p.Promote(ctx, stage, one)
	if err != nil || !two.Durable || !two.Renamed || two.Previous != one {
		t.Fatalf("promotion failed: %+v %v", two, err)
	}
	// An operator editing a diagnostic or replaying the current generation
	// cannot accidentally discard the real predecessor.
	two.Previous = ""
	if err := p.Prune(ctx, two); err != nil {
		t.Fatal(err)
	}
	replay, err := p.Promote(ctx, stage, stage.Target())
	if err != nil || !replay.Durable || replay.Renamed {
		t.Fatal("unexpected replay result", err)
	}
	if err := p.Prune(ctx, replay); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatal("idempotent replay authorized pruning", err)
	}
	if _, err = p.Publish(ctx, root, "svc", b); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(root, "svc", one)); err != nil {
		t.Fatal("replay pruned true predecessor", err)
	}
	if _, err = p.Publish(ctx, root, "svc", a); !errors.Is(err, fastcert.ErrConflict) {
		t.Fatal("older generation accepted", err)
	}
	if _, err = p.Publish(ctx, root, "svc", c); err != nil {
		t.Fatal(err)
	}
	if err := p.Prune(ctx, two); !errors.Is(err, fastcert.ErrConflict) {
		t.Fatal("superseded transition authorized pruning", err)
	}
	entries, err := os.ReadDir(filepath.Join(root, "svc", "versions"))
	if err != nil || len(entries) != 2 {
		t.Fatalf("retention %d %v", len(entries), err)
	}
	if _, err = os.Stat(filepath.Join(root, "svc", stage.Target())); err != nil {
		t.Fatal("predecessor missing", err)
	}
	if _, err = p.Promote(ctx, stage, stage.Target()); !errors.Is(err, fastcert.ErrConflict) {
		t.Fatal("stale stage rolled current back", err)
	}
}
func TestVersionedPublishBoundaryAndPublicOnly(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "unauthorized")
	p, err := publisher.NewVersionedPublisher([]string{root}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := bundle(t, 1)
	b.KeyPEM = nil
	if _, err = p.Publish(ctx, outside, "", b); err == nil {
		t.Fatal("outside root accepted")
	}
	if _, err = os.Stat(outside); !os.IsNotExist(err) {
		t.Fatal("outside root side effect")
	}
	bad := b
	bad.Info.SHA256Fingerprint = "0123"
	if _, err = p.Publish(ctx, root, "bad", bad); !errors.Is(err, fastcert.ErrConflict) {
		t.Fatal("false fingerprint accepted", err)
	}
	bad = b
	bad.LeafPEM = bundle(t, 2).LeafPEM
	if _, err = p.Publish(ctx, root, "bad", bad); !errors.Is(err, fastcert.ErrConflict) {
		t.Fatal("false leaf accepted", err)
	}
	target, err := p.Publish(ctx, root, "public", b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(root, "public", target, "privkey.pem")); !os.IsNotExist(err) {
		t.Fatal("public export wrote key")
	}
	if _, err = p.Publish(ctx, root, "..", b); err == nil {
		t.Fatal("invalid id accepted")
	}
}
func TestConcurrentVersionedPublicationMonotonic(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	p, _ := publisher.NewVersionedPublisher([]string{root}, true, nil)
	q, _ := publisher.NewVersionedPublisher([]string{root}, true, nil)
	one, two := bundle(t, 1), bundle(t, 2)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Go(func() { _, err := p.Publish(ctx, root, "", one); errs <- err })
	wg.Go(func() { _, err := q.Publish(ctx, root, "", two); errs <- err })
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil && !errors.Is(err, fastcert.ErrConflict) {
			t.Fatal(err)
		}
	}
	cur, err := p.Current(ctx, root, "")
	if err != nil || filepath.Base(cur)[:8] != "00000002" {
		t.Fatalf("older generation selected: %q %v", cur, err)
	}
}

// Private keys are written owner-only, and a fail-closed audit hook blocks
// publication.
func TestVersionedKeyModeAndFailClosedAudit(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	p, err := publisher.NewVersionedPublisher([]string{root}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Publish(ctx, root, "svc", bundle(t, 1)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(root, "svc", "current", "privkey.pem"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected privkey.pem mode 0600: %v %v", info, err)
	}
	blocked, err := publisher.NewVersionedPublisher([]string{root}, true, func(context.Context, fastcert.AuditEvent) error {
		return errors.New("audit down")
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blocked.Publish(ctx, root, "blocked", bundle(t, 1)); err == nil {
		t.Fatal("expected fail-closed audit error")
	}
}

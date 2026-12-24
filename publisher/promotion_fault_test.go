package publisher

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/tlsstore"
	"github.com/fastabc/fastkit/fsx"
)

func TestPromotionAfterRenameFailure(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	p, err := NewVersionedPublisher([]string{dir}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := fastcert.GenerateSelfSigned([]string{"local.test"}, nil, fastcert.KeyTypeEC256, 30, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	b.Generation = 1
	one, err := p.Publish(ctx, dir, "", b, "")
	if err != nil {
		t.Fatal(err)
	}
	b.Generation = 2
	stage, err := p.Stage(ctx, dir, "", b)
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("fixture directory sync failure")
	p.promoteLink = func(root *os.Root, link, target, expected string) (fsx.PromoteResult, error) {
		r, e := fsx.PromoteLink(root, link, target, expected)
		if e != nil {
			return r, e
		}
		r.Durable = false
		return r, injected
	}
	got, err := p.Promote(ctx, stage, one)
	if !errors.Is(err, ErrPublishPending) || !got.Renamed || got.Durable || got.Target != stage.Target() || got.Previous != one {
		t.Fatalf("ambiguous commit misreported: %+v %v", got, err)
	}
	cur, err := p.Current(ctx, dir, "")
	if err != nil || cur != stage.Target() {
		t.Fatal("visible switch unexpectedly undone", err)
	}
	if _, err = os.Stat(filepath.Join(dir, one)); err != nil {
		t.Fatal("pending commit pruned predecessor", err)
	}
	p.promoteLink = fsx.PromoteLink
	got, err = p.Promote(ctx, stage, cur)
	if err != nil || !got.Durable || got.Renamed {
		t.Fatalf("retry failed: %+v %v", got, err)
	}
	if _, err = os.Stat(filepath.Join(dir, one)); err != nil {
		t.Fatal("replay pruned predecessor", err)
	}
}

// Stage can be arbitrarily far ahead of Publish. A no-longer-currently
// valid staged pair must not replace an active version.
func TestPromoteRevalidatesCertificateWindow(t *testing.T) {
	ctx, dir := t.Context(), t.TempDir()
	pub, err := NewVersionedPublisher([]string{dir}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	old, err := fastcert.GenerateSelfSigned([]string{"local.test"}, nil, fastcert.KeyTypeEC256, 60, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	old.Generation = 1
	first, err := pub.Publish(ctx, dir, "", old, "")
	if err != nil {
		t.Fatal(err)
	}
	next, err := fastcert.GenerateSelfSigned([]string{"local.test"}, nil, fastcert.KeyTypeEC256, 1, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	next.Generation = 2
	stage, err := pub.Stage(ctx, dir, "", next)
	if err != nil {
		t.Fatal(err)
	}
	// Independent validation clock, at the end of the leaf's validity window.
	pair, err := tlsstore.ParseKeyPairStrict(next.FullchainPEM, next.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pub.now = func() time.Time { return pair.Leaf.NotAfter }
	if result, err := pub.Promote(ctx, stage, first); err == nil || result.Renamed {
		t.Fatal("expired stage activated")
	}
	cur, err := pub.Current(ctx, dir, "")
	if err != nil || cur != first {
		t.Fatal("invalid promotion changed current", err)
	}
	// An already-visible (durably or ambiguously switched) version must
	// remain reconcilable without attempting another publication.
	pub.now = time.Now
	if _, err := pub.Promote(ctx, stage, first); err != nil {
		t.Fatal(err)
	}
	pub.now = func() time.Time { return pair.Leaf.NotAfter }
	result, err := pub.Promote(ctx, stage, stage.Target())
	if err != nil || result.Renamed || !result.Durable {
		t.Fatal("reconciliation attempted new activation", err)
	}
}

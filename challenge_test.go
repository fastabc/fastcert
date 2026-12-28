package fastcert

import (
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestHTTP01AndTLSALPNPruneRespectsExpiresAndLeavesNoFences(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	base := memory.New()
	m, err := New(WithStore(base), WithClock(func() time.Time { return now }), WithTLSALPNEnabled(true))
	if err != nil {
		t.Fatal(err)
	}
	tok := "token-12345678901234567890"
	if err := m.setHTTP01Token(ctx, "run-1", "a.example.test", tok, tok+".thumb"); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := generateTLSALPNCertificateAt("a.example.test", tok+".thumb", now)
	if err != nil {
		t.Fatal(err)
	}
	entry := tlsChallengeEntry{Host: "a.example.test", Operation: "run-1", Owner: "run-1", Dispatch: 1, Cert: certPEM, Key: keyPEM, Expires: now.Add(5 * time.Minute)}
	if err := m.setTLSALPNChallenge(ctx, entry); err != nil {
		t.Fatal(err)
	}
	// Pruning before Expires must retain active challenges even if store wall clock differs.
	if err := m.pruneHTTP01Tokens(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.pruneTLSALPNChallenges(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := base.Get(ctx, objstore.Key{Scope: objstore.DefaultScope, Kind: CollHTTP01, Name: tok}); err != nil {
		t.Fatalf("active HTTP-01 token prematurely pruned: %v", err)
	}
	if _, err := base.Get(ctx, objstore.Key{Scope: objstore.DefaultScope, Kind: CollTLSALPN01, Name: tlsChallengeID("a.example.test")}); err != nil {
		t.Fatalf("active TLS-ALPN-01 challenge prematurely pruned: %v", err)
	}

	// Advancing clock past Expires prunes both cleanly and leaves 0 CollFences.
	now = now.Add(6 * time.Minute)
	if err := m.pruneHTTP01Tokens(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.pruneTLSALPNChallenges(ctx); err != nil {
		t.Fatal(err)
	}
	if rows, err := base.List(ctx, objstore.Range{Scope: objstore.DefaultScope, Kind: CollHTTP01}); err != nil || len(rows) != 0 {
		t.Fatalf("expired HTTP-01 token remained: %d err=%v", len(rows), err)
	}
	if rows, err := base.List(ctx, objstore.Range{Scope: objstore.DefaultScope, Kind: CollTLSALPN01}); err != nil || len(rows) != 0 {
		t.Fatalf("expired TLS-ALPN challenge remained: %d err=%v", len(rows), err)
	}
	if fences, err := base.List(ctx, objstore.Range{Scope: objstore.DefaultScope, Kind: CollFences}); err != nil || len(fences) != 0 {
		t.Fatalf("single-key challenge ops leaked CollFences: %d err=%v", len(fences), err)
	}
}

func TestACMEChallengeWithoutHandshakeContext(t *testing.T) {
	m, _ := New(WithTLSALPNEnabled(true))
	_, err := m.ACMEChallenge(&tls.ClientHelloInfo{ServerName: "a.example.test", SupportedProtos: []string{ACMEProtocol}})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("unexpected challenge lookup error: %v", err)
	}
}

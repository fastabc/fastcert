package consumer

import (
	"context"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/tlsstore"
)

// This consumer imports only the public root. It performs local, synthetic
// certificate generation and strict material parsing, never talks to a CA.
func TestRootCertificateConsumer(t *testing.T) {
	ctx := context.Background()
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := m.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	}()
	if _, err := m.Configure(ctx, fastcert.CertificateRecord{
		ID: "fixture", Domains: []string{"root.example.test"},
		CA: fastcert.CASelfSigned, KeyType: fastcert.KeyTypeEC256, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Issue(ctx, "fixture", fastcert.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	bundle, err := fastcert.GenerateSelfSigned([]string{"root.example.test"}, nil,
		fastcert.KeyTypeEC256, 1, "Synthetic consumer")
	if err != nil {
		t.Fatal(err)
	}
	if !bundle.Info.MatchesHost("root.example.test") || bundle.Info.MatchesHost("other.example.test") {
		t.Fatal("unexpected certificate identity")
	}
	if _, err := tlsstore.ParseCertificatePEM([]byte("not PEM")); err == nil {
		t.Fatal("invalid material accepted")
	}
}

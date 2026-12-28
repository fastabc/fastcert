package fastcert_test

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestManagerWithWatchSyncSubSecondUpdates(t *testing.T) {
	ctx := t.Context()
	st := memory.New()
	writer, err := fastcert.New(fastcert.WithStore(st))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := fastcert.New(
		fastcert.WithStore(st),
		fastcert.WithWatchSync(true),
		fastcert.WithSyncInterval(time.Hour),
		fastcert.WithRenewInterval(time.Hour),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Start(ctx); err != nil {
		t.Fatalf("reader.Start: %v", err)
	}
	defer func() { _ = reader.Shutdown(context.Background()) }()

	if _, err := writer.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID:      "watched",
		Domains: []string{"watched.example.test"},
		CA:      fastcert.CASelfSigned,
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Issue(ctx, "watched", fastcert.IssueOptions{}); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		if cert, err := reader.LookupCertificate(&tls.ClientHelloInfo{ServerName: "watched.example.test"}); err == nil && cert != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("watch sync did not propagate newly adopted certificate in time")
		}
		time.Sleep(15 * time.Millisecond)
	}

	rec, err := writer.GetCertificateRecord(ctx, "watched")
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.DeleteCertificateIfVersion(ctx, "watched", rec.ConfigVersion); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		if _, err := reader.LookupCertificate(&tls.ClientHelloInfo{ServerName: "watched.example.test"}); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("watch sync did not remove deleted certificate in time")
		}
		time.Sleep(15 * time.Millisecond)
	}
}

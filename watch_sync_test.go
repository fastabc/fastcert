package fastcert_test

import (
	"context"
	"crypto/tls"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/objstore"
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

// silentWatchStore keeps the authoritative memory store real, but withholds
// events to model writes made while a reader's subscription is disconnected.
type silentWatchStore struct {
	objstore.Store
	stream chan objstore.RevisionBatch
}

func (s *silentWatchStore) Watch(context.Context, ...objstore.Range) (<-chan objstore.RevisionBatch, error) {
	s.stream = make(chan objstore.RevisionBatch)
	return s.stream, nil
}

func TestManagerWatchReconnectRebuildsServingSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		source := memory.New()
		// synctest starts in 2000; issuance requires a plausible certificate clock.
		clock := fastcert.WithClock(func() time.Time { return time.Now().AddDate(26, 0, 0) })
		writer, err := fastcert.New(fastcert.WithStore(source), clock)
		if err != nil {
			t.Fatal(err)
		}
		issue := func(id string) {
			t.Helper()
			_, err := writer.UpsertCertificate(ctx, fastcert.CertificateRecord{
				ID: id, Domains: []string{id + ".example.test"}, CA: fastcert.CASelfSigned, Enabled: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Issue(ctx, id, fastcert.IssueOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		issue("withdrawn")
		sub := &silentWatchStore{Store: source}
		reader, err := fastcert.New(fastcert.WithStore(sub), clock, fastcert.WithWatchSync(true),
			fastcert.WithSyncInterval(time.Hour), fastcert.WithRenewInterval(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if err := reader.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = reader.Shutdown(context.Background()) }()
		synctest.Wait()
		first := sub.stream
		if first == nil {
			t.Fatal("reader did not subscribe")
		}
		check := func(id string, present bool) {
			t.Helper()
			cert, err := reader.LookupCertificateForID(id, id+".example.test")
			if (cert != nil) != present || (err == nil) != present {
				t.Fatalf("certificate %s: present=%v, err=%v; want present=%v", id, cert != nil, err, present)
			}
		}
		check("withdrawn", true)
		if err := writer.DeleteCertificate(ctx, "withdrawn"); err != nil {
			t.Fatal(err)
		}
		issue("replacement")
		check("withdrawn", true)
		check("replacement", false)
		close(first)
		// No events and no hourly fallback: only a new coherent baseline can
		// publish the replacement and remove the old record at this point.
		time.Sleep(time.Second)
		synctest.Wait()
		if sub.stream == first {
			t.Fatal("reader did not reconnect")
		}
		check("withdrawn", false)
		check("replacement", true)
	})
}

// External-consumer microbenchmarks. Setup, key generation and parsing are
// excluded. Snapshot sizes represent route counts, not unique key pairs.
package sni_test

import (
	"crypto/tls"
	"fmt"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/tlsstore"
)

func BenchmarkSNI(b *testing.B) {
	bundle, err := fastcert.GenerateSelfSigned([]string{"bench.example.test"}, nil, fastcert.KeyTypeEC256, 30, "bench")
	if err != nil {
		b.Fatal(err)
	}
	pair, err := tls.X509KeyPair(bundle.FullchainPEM, bundle.KeyPEM)
	if err != nil {
		b.Fatal(err)
	}
	slot, err := tlsstore.NewSlot(&pair, tlsstore.SlotOptions{})
	if err != nil {
		b.Fatal(err)
	}
	entries := []tlsstore.Entry{{DNSNames: []string{"bench.example.test", "*.wild.example.test"}, Slot: slot}}
	store := tlsstore.NewStore()
	store.Replace(entries, nil)
	for _, tt := range []struct {
		name, sni string
		found     bool
	}{{"Exact", "bench.example.test", true}, {"Wildcard", "one.wild.example.test", true}, {"Miss", "unknown.example.test", false}} {
		b.Run(tt.name, func(b *testing.B) {
			hello := &tls.ClientHelloInfo{ServerName: tt.sni}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				c, e := store.GetCertificate(hello)
				if (e == nil) != tt.found || (c != nil) != tt.found {
					b.Fatal(e)
				}
			}
		})
	}
	b.Run("ConcurrentRotate", func(b *testing.B) {
		stop, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			tick := time.NewTicker(time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
					store.Replace(entries, nil)
				}
			}
		}()
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			hello := &tls.ClientHelloInfo{ServerName: "bench.example.test"}
			for pb.Next() {
				if _, err := store.GetCertificate(hello); err != nil {
					b.Error(err)
					return
				}
			}
		})
		close(stop)
		<-done
	})
	for _, n := range []int{10, 1000, 10000} {
		routes := make([]tlsstore.Entry, n)
		for i := range routes {
			routes[i] = tlsstore.Entry{DNSNames: []string{fmt.Sprintf("node-%d.example.test", i)}, Slot: slot}
		}
		b.Run(fmt.Sprintf("Snapshot-%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				store.Replace(routes, nil)
			}
		})
	}
}

package sqlstore_integration_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	sqlstore "github.com/fastabc/fastcert/store/sql"
)

// The benchmark reads the same records with the same projection twice: the
// optional batch capability is visible in one case and hidden in the other.
// N is only latest run IDs (not all history). Each stored row uses real AAD.
type activitySealer struct {
	fastcert.Sealer
	reads atomic.Uint64
}

func (s *activitySealer) Open(v string, aad []byte) ([]byte, error) {
	s.reads.Add(1)
	return s.Sealer.Open(v, aad)
}

type singleReadStore struct{ fastcert.Store }

func BenchmarkLatestActivities(b *testing.B) {
	for _, kind := range []string{"sqlite", "file"} {
		for _, count := range []int{10, 100, 1000} {
			histories := []int{1, 50}
			for _, history := range histories {
				name := fmt.Sprintf("%s/certs=%d/history=%d", kind, count, history)
				b.Run(name, func(b *testing.B) {
					var key [32]byte
					if _, err := rand.Read(key[:]); err != nil {
						b.Fatal(err)
					}
					base, err := fastcert.NewSecretBoxSealer("bench", map[string][]byte{"bench": key[:]})
					if err != nil {
						b.Fatal(err)
					}
					defer base.Close()
					sealer := &activitySealer{Sealer: base}
					var store fastcert.Store
					if kind == "sqlite" {
						db, e := sql.Open("sqlite", filepath.Join(b.TempDir(), "bench.db"))
						if e != nil {
							b.Fatal(e)
						}
						defer db.Close()
						s, e := sqlstore.New(db, sealer)
						if e != nil {
							b.Fatal(e)
						}
						if e = s.Migrate(b.Context()); e != nil {
							b.Fatal(e)
						}
						store = s
					} else {
						s, e := fastcert.NewFileStore(b.TempDir(), sealer)
						if e != nil {
							b.Fatal(e)
						}
						store = s
					}
					for lo := 0; lo < count; lo += 100 {
						err := store.WithTx(b.Context(), func(tx fastcert.Tx) error {
							for i := lo; i < min(lo+100, count); i++ {
								id := fmt.Sprintf("c%04d", i)
								for j := range history {
									run := fmt.Sprintf("%s-r%03d", id, j)
									data, e := json.Marshal(fastcert.Operation{CertID: id, OperationID: run, State: fastcert.StateAdopted, Generation: uint64(j + 1)})
									if e != nil {
										return e
									}
									if e = tx.Put(b.Context(), fastcert.CollOperations, run, data); e != nil {
										return e
									}
									if j+1 == history {
										row, e := json.Marshal(fastcert.CertificateRecord{ID: id, ConfigVersion: "bench", IssuanceVersion: "bench", Domains: []string{id + ".test"}, LastRunID: run, Enabled: true, AutoRenew: true, CA: fastcert.CASelfSigned})
										if e != nil {
											return e
										}
										if e = tx.Put(b.Context(), fastcert.CollCerts, id, row); e != nil {
											return e
										}
									}
								}
							}
							return nil
						})
						if err != nil {
							b.Fatal(err)
						}
					}
					// A per-certificate history request still scans the ledger today.
					// Measure it separately, not in the bounded list benchmark.
					if os.Getenv("FASTCERT_MEASURE_HISTORY") == "1" {
						manager, e := fastcert.New(fastcert.WithStore(store))
						if e != nil {
							b.Fatal(e)
						}
						b.Run("single-cert-history", func(b *testing.B) {
							samples := make([]time.Duration, 0, b.N)
							sealer.reads.Store(0)
							b.ReportAllocs()
							b.ResetTimer()
							for range b.N {
								start := time.Now()
								runs, e := manager.ListRuns(b.Context(), "c0000")
								if e != nil || len(runs) != history {
									b.Fatal("history read failed", e)
								}
								samples = append(samples, time.Since(start))
							}
							b.StopTimer()
							slices.Sort(samples)
							b.ReportMetric(float64(samples[(95*len(samples)-1)/100].Microseconds()), "p95-us")
							b.ReportMetric(float64(sealer.reads.Load())/float64(b.N), "decrypts/op")
						})
					}
					for _, batch := range []bool{false, true} {
						var reader fastcert.Store = store
						if !batch {
							reader = singleReadStore{store}
						}
						m, e := fastcert.New(fastcert.WithStore(reader))
						if e != nil {
							b.Fatal(e)
						}
						b.Run(fmt.Sprintf("batch=%t", batch), func(b *testing.B) {
							samples := make([]time.Duration, 0, b.N)
							sealer.reads.Store(0)
							ctx := context.Background()
							b.ReportAllocs()
							b.ResetTimer()
							for range b.N {
								start := time.Now()
								records, e := m.List(ctx)
								if e != nil {
									b.Fatal(e)
								}
								out, e := m.LatestActivities(ctx, records)
								if e != nil || len(out) != count || out[0].RunState != fastcert.StateAdopted {
									b.Fatal("activity read failed", e)
								}
								samples = append(samples, time.Since(start))
							}
							b.StopTimer()
							slices.Sort(samples)
							b.ReportMetric(float64(samples[(95*len(samples)-1)/100].Microseconds()), "p95-us")
							b.ReportMetric(float64(sealer.reads.Load())/float64(b.N), "decrypts/op")
						})
					}
				})
			}
		}
	}
}

func checkBatchOnExistingRow(t *testing.T, s *sqlstore.Store, id, value string, revision uint64) {
	t.Helper()
	rows, err := s.GetMany(t.Context(), fastcert.CollCerts, []string{"missing", id})
	if err != nil || len(rows) != 1 || rows[0].ID != id || rows[0].Collection != fastcert.CollCerts || rows[0].Revision != revision || string(rows[0].Data) != value {
		t.Fatal("scoped batch lookup differs from single lookup", err)
	}
	rows, err = s.GetMany(t.Context(), fastcert.CollOperations, []string{id})
	if err != nil || len(rows) != 0 {
		t.Fatal("collection not isolated", err)
	}
}

// Observe rather than require N rebuilt slots: a future proven safe cache
// may reduce this cost without changing the public result.
func TestMeasureRefreshWithOneChange(t *testing.T) {
	if os.Getenv("FASTCERT_MEASURE_REFRESH") != "1" {
		t.Skip("opt-in measurement")
	}
	const n = 100
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "refresh.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var key [32]byte
	if _, err = rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	sb, err := fastcert.NewSecretBoxSealer("bench", map[string][]byte{"bench": key[:]})
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()
	sealer := &activitySealer{Sealer: sb}
	s, err := sqlstore.New(db, sealer)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err = s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	put := func(i int, g uint64) {
		id := fmt.Sprintf("c%03d", i)
		name := id + ".test"
		b, e := fastcert.GenerateSelfSigned([]string{name}, nil, "ec256", 30, "fixture")
		if e != nil {
			t.Fatal(e)
		}
		b.Generation = g
		raw, e := json.Marshal(b)
		if e != nil {
			t.Fatal(e)
		}
		record, e := json.Marshal(fastcert.CertificateRecord{ID: id, ConfigVersion: "bench", IssuanceVersion: "bench", Domains: []string{name}, CurrentInfo: b.Info, CurrentGeneration: g, Enabled: true, Status: fastcert.StateAdopted})
		if e != nil {
			t.Fatal(e)
		}
		if e = s.WithTx(ctx, func(tx fastcert.Tx) error {
			if e := tx.Put(ctx, fastcert.CollCerts, id, record); e != nil {
				return e
			}
			return tx.Put(ctx, fastcert.CollBundles, id, raw)
		}); e != nil {
			t.Fatal(e)
		}
	}
	for i := range n {
		put(i, 1)
	}
	m, e := fastcert.New(fastcert.WithStore(s))
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Refresh(ctx); e != nil {
		t.Fatal(e)
	}
	probe := func(i int) *tls.Certificate {
		got, e := m.GetCertificate(&tls.ClientHelloInfo{ServerName: fmt.Sprintf("c%03d.test", i)})
		if e != nil || got == nil {
			t.Fatal("fixture certificate unavailable", e)
		}
		return got
	}
	var old [n]*tls.Certificate
	for i := range n {
		old[i] = probe(i)
	}
	put(0, 2)
	sealer.reads.Store(0)
	start := time.Now()
	if e = m.Refresh(ctx); e != nil {
		t.Fatal(e)
	}
	elapsed := time.Since(start)
	rebuilt := 0
	for i := range n {
		got := probe(i)
		if got != old[i] {
			rebuilt++
		}
		if (i == 0) == bytes.Equal(got.Certificate[0], old[i].Certificate[0]) {
			t.Fatalf("unexpected adopted leaf at %d", i)
		}
	}
	t.Logf("SQLite, %d certs, one changed: Refresh=%s decryptions=%d rebuilt serving pairs=%d", n, elapsed, sealer.reads.Load(), rebuilt)
}
